#include "tcp_loss_recovery.h"
#include "byte_ring_buffers.h"
#include "tcp_conn_socket.h"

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

// Halves the sending rate and marks data sent (snd_nxt) when loss happened
// Used for the loss that starts fast recovery, and again for a loss found in data sent
// during fast recovery (above recover), which went out at the reduced rate => a new event.
// - First loss: ssthresh = max(FlightSize / 2, 2 MSS), RFC 5681 (eq. 4). Not cwnd: it can
//   be far above what was actually sent (app-limited, small peer window).
// - During fast recovery: FlightSize still counts the old window's SACKed data, so it
//   doesn't measure the reduced rate; cwnd does. Halve that (as Linux does for every loss).
// !!! Call before changing c_state: it decides which case this is !!!
void tcp_loss_event(struct tcp_ipv4_conn *conn)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	uint32_t base = sb->c_state == FAST_RECOVERY ? sb->cwnd : sb->snd_nxt - sb->snd_una;
	sb->ssthresh = base / 2 > 2 * conn->snd_mss ? base / 2 : 2 * conn->snd_mss;
	sb->cwnd = sb->ssthresh;
	sb->ca_bytes_acked = 0;
	sb->recover = sb->snd_nxt;
}

void fast_recovery(struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	tcp_loss_event(conn);
	sb->c_state = FAST_RECOVERY;
	if (!conn->sack_enabled)
		sb->cwnd += 3 * conn->snd_mss; // Reno: the 3 segments that left the network
	sb->rxt_nxt = sb->snd_una;
	d->notify_TX_snd = true;
}

// RFC 6675 NextSeg, find next lost hole to retransmit, if any
// starts at the cursor (never before snd_una), skips SACKed data, and stops at the next
// SACKed block, at recover or at one MSS
bool tcp_next_retransmission(struct tcp_ipv4_conn *conn, uint32_t *seq_out, uint32_t *len_out)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	if (!sndbuf_in_recovery(sb))
		return false;
	// if ACKs coming in overtook the cursor
	if (tcp_seq_before(sb->rxt_nxt, sb->snd_una))
		sb->rxt_nxt = sb->snd_una; // skip ACKd data

	// skip SACKED data (blocks are sorted)
	uint32_t start = sb->rxt_nxt;
	size_t i = 0;
	for (; i < sb->sack_blocks_count; i++) {
		struct ooo_seg *blk = &sb->sack_blocks[i];
		if (tcp_seq_before_eq(blk->end_seq, start))
			continue;
		if (tcp_seq_after(blk->start_seq, start))
			break;
		start = blk->end_seq;
	}
	sb->rxt_nxt = start;

	// nothing (known) lost from here on: wait for ACKs to end recovery, or for more SACK
	// blocks to confirm a loss.
	// With SACK we look up to snd_nxt: data sent after the loss (above recover) can be lost
	// too (RFC 6675 NextSeg). Without SACK only the hole at snd_una is known: up to recover
	uint32_t limit = tcp_rxt_limit(conn);
	if (!tcp_seq_before(start, limit) || !tcp_seq_is_lost(conn, start))
		return false;

	uint32_t end = limit;
	if (i < sb->sack_blocks_count && tcp_seq_before(sb->sack_blocks[i].start_seq, end))
		end = sb->sack_blocks[i].start_seq;
	uint32_t len = end - start;
	*seq_out = start;
	*len_out = len > conn->snd_mss ? conn->snd_mss : len;
	return true;
}
