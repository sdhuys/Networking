#include "window_helpers.h"
#include "byte_ring_buffers.h"
#include "tcp_conn_socket.h"
#include <stdio.h>

// call when writing to receive buffer, and when app reads from buffer
// caller must hold lock
uint16_t calc_rcv_wnd_sws(struct tcp_ipv4_conn *conn)
{
	/* only consider the contiguous bytes as occupied, not ooo bytes. to avoid order of segments
	arriving impacting acceptance decision.

	Consider the following scenario:

	rcv_nxt = 1
	rcv_wndw = 100
	incoming segment: [50, 80) : 30 ooo bytes stored
	--------------------------
	rcv_next = 1
	rcv_wndw = 70
	incoming segment: [80, 100) : OUTSIDE OF RECEIVE WINDOW, NOT STORED


	Alternative arrival order:

	rcv_next = 1
	rcv_wndw = 100
	incoming segment: [80, 100) : 20 ooo bytes stored
	-------------------------
	rcv_next = 1
	rcv_wndw = 80
	incoming segment: [50, 80) : 30 ooo bytes stored
	*/
	struct byte_reassembly_rcv_buffer *rb = &conn->rcv_buffer;
	size_t occupied = rb->contiguous_bytes;
	if (occupied >= rb->capacity)
		return 0;

	size_t current_free = rb->capacity - occupied;

	// silly window syndrome avoidance, check if potential increase is > threshold worth
	// mentioning
	uint32_t last_adv_bytes = (uint32_t)rb->rcv_wnd << rb->rcv_wscale;

	// if buffer is tiny, don't wait for mss
	size_t threshold = (conn->rcv_mss < (rb->capacity / 2)) ? conn->rcv_mss
								: (rb->capacity / 2);

	// either no worthwhile increase OR decrease
	if (current_free < last_adv_bytes + threshold) {
		uint32_t stagnant_wnd;
		if (last_adv_bytes > current_free) {
			// decrease! scale down and clamp safely to 16 bits
			stagnant_wnd = current_free >> rb->rcv_wscale;
			if (stagnant_wnd > TCP_WND_FIELD_MAX) {
				stagnant_wnd = TCP_WND_FIELD_MAX;
			}
		} else {
			stagnant_wnd = rb->rcv_wnd;
		}
		return (uint16_t)stagnant_wnd;
	}

	// worthwhile increase
	uint32_t scaled_wnd = current_free >> rb->rcv_wscale;
	if (scaled_wnd > TCP_WND_FIELD_MAX) {
		scaled_wnd = TCP_WND_FIELD_MAX;
	}
	return (uint16_t)scaled_wnd;
}

uint8_t tcp_calc_wndw_scale(size_t buff_capacity)
{
	uint8_t scale = 0;
	uint32_t max_window = TCP_WND_FIELD_MAX;

	while (max_window < buff_capacity && scale < TCP_MAX_WND_SCALE) {
		max_window <<= 1;
		scale++;
	}

	return scale;
}

// RFC 6675 IsLost: SACK based loss detection, any hole counts as lost once more than 2 MSS above it
// is SACKed: three segments arrived after it, the same evidence as three duplicate ACKs (DupThresh
// = 3).
bool sack_says_lost(struct tcp_ipv4_conn *conn, uint32_t seq)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	if (!conn->sack_enabled)
		return false;
	uint32_t sacked_above = 0;
	for (size_t i = 0; i < sb->sack_blocks_count; i++) {
		struct ooo_seg *blk = &sb->sack_blocks[i];
		if (tcp_seq_before_eq(blk->end_seq, seq))
			continue;
		uint32_t from = tcp_seq_after(blk->start_seq, seq) ? blk->start_seq : seq;
		sacked_above += blk->end_seq - from;
	}
	return sacked_above > 2 * conn->snd_mss;
}

// How many bytes of the hole [from, from + len) count as lost. All bytes of a hole have the
// same SACKed data above them, so the RTO and SACK rules cover the whole hole; the ACKs
// pointing at snd_una only prove its first segment lost
static uint32_t tcp_hole_lost_bytes(struct tcp_ipv4_conn *conn, uint32_t from, uint32_t len)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	if (sb->c_state != FAST_RECOVERY && tcp_seq_before(from, sb->recover))
		return len; // after an RTO: everything sent before it
	if (sack_says_lost(conn, from))
		return len; // RFC 6675 IsLost
	if (sb->c_state == FAST_RECOVERY && from == sb->snd_una)
		return len < conn->snd_mss ? len : conn->snd_mss;
	return 0;
}

bool tcp_seq_is_lost(struct tcp_ipv4_conn *conn, uint32_t seq)
{
	return tcp_hole_lost_bytes(conn, seq, 1) > 0;
}

uint32_t tcp_rxt_limit(struct tcp_ipv4_conn *conn)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	return conn->sack_enabled ? sb->snd_nxt : sb->recover;
}

// RFC 6675 pipe: bytes we consider still in the network =>
// sent and not ACKed - (minus SACKED bytes + holes we consider lost not yet retransmitted)
// (from the cursor to recover; holes before the cursor were retransmitted, so they count)
uint32_t tcp_pipe(struct tcp_ipv4_conn *conn)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	uint32_t flight = sb->snd_nxt - sb->snd_una;
	uint32_t sacked = (uint32_t)get_sacked_bytes_count(sb);
	uint32_t pipe = flight > sacked ? flight - sacked : 0;
	if (!sndbuf_in_recovery(sb))
		return pipe;

	// start at the cursor, or at snd_una if ACKs overtook it (the TX path clamps rxt_nxt too,
	// but pipe can be asked first, right after the ACK)
	uint32_t from = tcp_seq_after(sb->rxt_nxt, sb->snd_una) ? sb->rxt_nxt : sb->snd_una;

	// SACKs arriving after the cursor moved can lie behind it (skip) or cover it (step past)
	// => check against FROM
	size_t i = 0;
	for (; i < sb->sack_blocks_count; i++) {
		struct ooo_seg *blk = &sb->sack_blocks[i];
		if (tcp_seq_before_eq(blk->end_seq, from))
			continue;
		if (tcp_seq_before_eq(blk->start_seq, from)) {
			from = blk->end_seq;
			i++;
		}
		break;
	}

	// now all blocks i.. start strictly after `from` (sorted, and insert_ooo_segment merges
	// blocks that overlap or touch): each hole is [from, next block's start or limit).
	// With SACK the walk goes up to snd_nxt: data sent after the loss can be lost too
	uint32_t limit = tcp_rxt_limit(conn);
	uint32_t lost = 0;
	while (tcp_seq_before(from, limit)) {
		bool have_blk = i < sb->sack_blocks_count;
		uint32_t hole_end = limit;
		if (have_blk && tcp_seq_before(sb->sack_blocks[i].start_seq, limit))
			hole_end =
			    sb->sack_blocks[i].start_seq; // a block past limit doesn't bound it

		uint32_t len = hole_end - from; // > 0 by the invariant

		lost += tcp_hole_lost_bytes(conn, from, len);

		from = have_blk ? sb->sack_blocks[i].end_seq : limit;
		i++;
	}
	return pipe > lost ? pipe - lost : 0;
}

// how much more cwnd allows in the network right now
uint32_t tcp_cwnd_room(struct tcp_ipv4_conn *conn)
{
	uint32_t pipe = tcp_pipe(conn);
	return conn->snd_buffer.cwnd > pipe ? conn->snd_buffer.cwnd - pipe : 0;
}

// room for new data, limited by peer's window and cwnd
uint32_t usable_window(struct tcp_ipv4_conn *conn, uint32_t *peer_wnd_out)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	*peer_wnd_out = sb->snd_wnd;

	uint32_t sent_unacked = sb->snd_nxt - sb->snd_una;
	uint32_t wnd_room = sb->snd_wnd > sent_unacked ? sb->snd_wnd - sent_unacked : 0;
	uint32_t cwnd_room = tcp_cwnd_room(conn);
	return wnd_room < cwnd_room ? wnd_room : cwnd_room;
}
