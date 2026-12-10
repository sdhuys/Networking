#include "byte_ring_buffers.h"
#include "container_of.h"
#include "tcp_conn_socket.h"
#include "tcp_segment.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int init_byte_rcv_buffer(struct byte_reassembly_rcv_buffer *b, size_t capacity)
{
	// enforce only power of 2 sizes
	if (capacity == 0 || (capacity & (capacity - 1)) != 0)
		return -1;

	b->data = malloc(capacity);
	if (!b->data)
		return -1;

	if (pthread_cond_init(&b->cond, NULL) != 0) {
		free(b->data);
		return -1;
	}

	b->capacity = capacity;
	b->ooo_count = 0;
	b->ooo_capacity = MAX_OOO_RCV_SEG_STORED;
	b->fin_received = false;
	b->fin_consumed = false;
	b->contiguous_bytes = 0;
	b->head = 0;
	b->tail = 0;
	b->rcv_wscale = 0;
	b->dsack_pending = false;
	return 0;
}

void destroy_byte_rcv_buffer(struct byte_reassembly_rcv_buffer *b)
{
	if (!b)
		return;

	pthread_cond_destroy(&b->cond);
	free(b->data);
}

int init_byte_snd_buffer(struct byte_snd_buffer *b, size_t capacity)
{
	// enforce only power of 2 sizes
	if (capacity == 0 || (capacity & (capacity - 1)) != 0)
		return -1;

	b->data = malloc(capacity);
	if (!b->data)
		return -1;
	b->capacity = capacity;

	if (pthread_cond_init(&b->cond, NULL) != 0) {
		free(b->data);
		return -1;
	}

	b->shutdown = false;
	b->recover = 0;
	b->rxt_nxt = 0;
	b->sack_blocks_count = 0;
	b->sack_capacity = MAX_SACK_TRACKED;
	memset(b->sack_blocks, 0, sizeof(b->sack_blocks));
	b->sacked_bytes = 0;

	b->head = 0;
	b->tail = 0;
	b->used_bytes = 0;
	memset(b->ctrl, 0, sizeof(b->ctrl));
	b->ctrl_count = 0;
	b->ssthresh = UINT32_MAX;
	b->ca_bytes_acked = 0;
	return 0;
}

void destroy_byte_snd_buffer(struct byte_snd_buffer *b)
{
	if (!b)
		return;

	pthread_cond_destroy(&b->cond);
	free(b->data);
}

// caller must hold conn lock
size_t write_to_snd_buff(struct byte_snd_buffer *b, unsigned char *data, size_t len)
{
	if (!b || !data || len == 0)
		return 0;

	size_t available = sndbuff_available_space(b);
	if (len > available)
		len = available;

	// if writing would cross the end of the buffer, split into two parts.
	size_t first_part = len;
	if (b->tail + len > b->capacity) {
		first_part = b->capacity - b->tail;
	}
	if (first_part < len) {
		memcpy(b->data + b->tail, data, first_part);
		memcpy(b->data, data + first_part, len - first_part);
	} else {
		memcpy(b->data + b->tail, data, len);
	}

	b->tail = (b->tail + len) & (b->capacity - 1);
	b->used_bytes += len;

	return len;
}

// copy len bytes of data, starting at sequence number data_seq, from b into buffer.
// used for new data and retransmissions.
// caller must make sure not to provide len > available bytes to read
void read_from_snd_buff(struct byte_snd_buffer *b,
			uint32_t data_seq,
			unsigned char *buffer,
			size_t len)
{
	if (!b || !buffer || len == 0)
		return;

	// head = snd_una (+ 1 if our SYN not acked yet)
	uint32_t head_seq = b->snd_una;
	if (b->ctrl_count > 0 && b->ctrl[0].flags == TCP_SYN && b->ctrl[0].seq == b->snd_una)
		head_seq++;
	size_t snd_i = (b->head + (data_seq - head_seq)) & (b->capacity - 1);
	size_t first_part = len;
	if (snd_i + len > b->capacity) {
		first_part = b->capacity - snd_i;
	}
	if (first_part < len) {
		memcpy(buffer, b->data + snd_i, first_part);
		memcpy(buffer + first_part, b->data, len - first_part);
	} else {
		memcpy(buffer, b->data + snd_i, len);
	}
}

// called once the peer's FIN is in order (fin_seq == rcv_nxt)
void rcv_buff_accept_fin(struct byte_reassembly_rcv_buffer *b)
{
	b->rcv_nxt++; // FIN occupies one sequence number
	b->fin_consumed = true;
	pthread_cond_broadcast(&b->cond); // a blocked reader can now return EOF
}

// writes raw bytes into receive buffer at a physical index.
// does not update any metadata fields (head, contiguous_bytes, rcv_nxt, ...)
static size_t write_to_rcv_buff(struct byte_reassembly_rcv_buffer *b,
				size_t start_index,
				const unsigned char *data,
				size_t len)
{
	if (!b || !data || len == 0 || len > b->capacity)
		return 0;

	size_t first_part = len;
	if (start_index + len > b->capacity) {
		first_part = b->capacity - start_index;
	}
	if (first_part < len) {
		memcpy(b->data + start_index, data, first_part);
		memcpy(b->data, data + first_part, len - first_part);
	} else {
		memcpy(b->data + start_index, data, len);
	}

	return len;
}

// returns index of first element in ooo_segs whose .seq is equal to or comes after seq
size_t bin_search_seq_after_eq_indx(uint32_t seq, struct ooo_seg *segs, size_t count)
{
	size_t lo = 0;
	size_t hi = count;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if (tcp_seq_after_eq(segs[mid].start_seq, seq))
			hi = mid;
		else
			lo = mid + 1;
	}
	return lo;
}

// writes data to rcv buff, not overwriting already written ooo segments
// "first arrival wins"
// when inserting ooo segment, provide ooo_i so we can use it afterwards to insert ooo_seg
// caller must hold conn lock
static size_t write_unwritten_bytes(struct byte_reassembly_rcv_buffer *b,
				    uint32_t seq_start,
				    uint32_t seq_end,
				    const unsigned char *data,
				    size_t *ooo_i)
{
	size_t written = 0;

	uint32_t current_start = seq_start;

	size_t data_offset;
	size_t data_len;

	size_t i = bin_search_seq_after_eq_indx(seq_start, b->ooo_segs, b->ooo_count);

	// if ooo_segment
	if (ooo_i)
		*ooo_i = i;

	// check for overlap with previous ooo_seg
	if (i != 0) {
		uint32_t ooo_end = b->ooo_segs[i - 1].end_seq;
		if (tcp_seq_before_eq(seq_end, ooo_end))
			return 0;

		// trim left
		if (tcp_seq_before_eq(current_start, ooo_end))
			current_start = ooo_end;
	}

	// check for overlap with next ooo_segs
	// both for new ooo_seg as well as for in order data
	// go through all ooo segs up until seq_end
	for (; i < b->ooo_count && tcp_seq_before(b->ooo_segs[i].start_seq, seq_end); i++) {
		// trim right
		uint32_t current_end = b->ooo_segs[i].start_seq;
		data_offset = current_start - seq_start;
		data_len = current_end - current_start;
		if (data_len > 0) {
			size_t physical_idx = seq_to_index(b, current_start);
			written += write_to_rcv_buff(b, physical_idx, data + data_offset, data_len);
		}
		// new writing start after current ooo block
		current_start = b->ooo_segs[i].end_seq;
		// new writing start overshoots new data's end, all done
		if (tcp_seq_after_eq(current_start, seq_end))
			return written;
	}

	// write all remaining new bytes
	data_offset = current_start - seq_start;
	data_len = seq_end - current_start;
	size_t physical_idx = seq_to_index(b, current_start);
	written += write_to_rcv_buff(b, physical_idx, data + data_offset, data_len);
	return written;
}

// finds the stored out-of-order block that contains seq
// returns false if seq isn't inside any block
static bool find_ooo_block(struct byte_reassembly_rcv_buffer *b, uint32_t seq, size_t *idx)
{
	size_t i = bin_search_seq_after_eq_indx(seq + 1, b->ooo_segs, b->ooo_count);
	if (i == 0)
		return false; // every block starts after seq
	i--;
	if (!tcp_seq_before(seq, b->ooo_segs[i].end_seq))
		return false; // seq lies in gap between two blocks
	*idx = i;
	return true;
}

// records new ooo arrival in the SACK recency list
// called after ooo_seg is inserted and possibly merged with earlier ooo segs
// also called on duplicate ooo arrival so that block will be the first reported sack block (after
// the dsack)
static void note_ooo_arrival(struct byte_reassembly_rcv_buffer *b, uint32_t seq)
{
	size_t blk;
	if (!find_ooo_block(b, seq, &blk))
		return; // segment wasn't stored (block array full?)

	uint32_t s = b->ooo_segs[blk].start_seq;
	uint32_t e = b->ooo_segs[blk].end_seq;

	uint32_t out[TCP_HEADER_MAX_SACK];
	size_t n = 0;
	out[n++] = seq; // newest first
	for (size_t i = 0; i < b->sack_recent_count && n < TCP_HEADER_MAX_SACK; i++) {
		uint32_t r = b->sack_recent[i];
		if (!(tcp_seq_before_eq(s, r)
		      && tcp_seq_before(r, e))) // not in the new block, not merged earlier
			out[n++] = r;		// keep in array, after earlier ones
	}
	memcpy(b->sack_recent, out, n * sizeof(out[0]));
	b->sack_recent_count = n;
}

// drops recency entries whose blocks became contiguous data when rcv_nxt advanced
static void purge_sack_recent(struct byte_reassembly_rcv_buffer *b)
{
	size_t keep = 0;
	for (size_t i = 0; i < b->sack_recent_count; i++)
		if (tcp_seq_after_eq(b->sack_recent[i], b->rcv_nxt))
			b->sack_recent[keep++] = b->sack_recent[i];
	b->sack_recent_count = keep;
}

static bool sack_already_chosen(const struct ooo_seg *out, size_t count, const struct ooo_seg *blk)
{
	for (size_t j = 0; j < count; j++)
		if (out[j].start_seq == blk->start_seq)
			return true;
	return false;
}

// chooses the SACK blocks to report and writes them to out[] per (RFC 2018, 4):
// most recently arrived SACK blocks first
// then if slots remain, the highest stored blocks not already chosen
// Returns the number of blocks written, at most max
size_t rcv_buff_choose_sack_blocks(struct byte_reassembly_rcv_buffer *b,
				   struct ooo_seg *out,
				   size_t max)
{
	size_t count = 0;

	// most recently arrived blocks first
	for (size_t i = 0; i < b->sack_recent_count && count < max; i++) {
		size_t blk;
		if (!find_ooo_block(b, b->sack_recent[i], &blk))
			continue; // block no longer exists (overtaken by rcv_nxt, or evicted)
		if (!sack_already_chosen(out, count, &b->ooo_segs[blk]))
			out[count++] = b->ooo_segs[blk];
	}

	// fill remaining slots from the highest blocks down
	for (size_t i = b->ooo_count; i > 0 && count < max; i--) {
		const struct ooo_seg *blk = &b->ooo_segs[i - 1];
		if (!sack_already_chosen(out, count, blk))
			out[count++] = *blk;
	}
	return count;
}

// only called when segment is (partly) within receive buffer
// writes a tcp segment into the receive buffer, either contigously or leaves appropriate gap space
// if segment is out of order keeps track of ooo_segments metadata, merges if possible "first
// arrival wins", bytes are never overwritten returns the number of bytes written
size_t rcv_buffer_write_tcp_segment(struct byte_reassembly_rcv_buffer *b,
				    struct tcp_segment *seg,
				    bool *immediate_ack)
{
	if (!b || !seg || seg->payload_len == 0)
		return 0;
	printf("\n WRITING TO RCV BUFFER!!!!! \n\n");
	uint32_t seg_seq = ntohl(seg->header->seq_num);
	uint32_t data_seq = seg_seq + ((seg->header->flags & TCP_SYN) ? 1 : 0);
	uint32_t rcv_nxt = b->rcv_nxt;
	size_t data_len = seg->payload_len;
	const unsigned char *data = seg->payload;
	size_t written = 0;

	// left-trim any part of the payload that is before rcv_nxt
	if (tcp_seq_before(data_seq, rcv_nxt)) {
		b->dsack_pending = true;
		b->dsack = (struct ooo_seg){.start_seq = data_seq, .end_seq = rcv_nxt};
		*immediate_ack = true;
		uint32_t delta = rcv_nxt - data_seq;
		data += delta;
		data_len -= delta;
		data_seq = rcv_nxt;
	}

	// right-trim any part of the payload exceeding right edge of receive window
	uint32_t wndw_right_edge = rcv_nxt + (b->rcv_wnd << b->rcv_wscale);
	if (tcp_seq_after_eq(data_seq + data_len, wndw_right_edge)) {
		uint32_t delta = (data_seq + data_len) - wndw_right_edge;
		data_len -= delta;
	}

	// in order data
	if (data_seq == rcv_nxt) {
		// Fill all gaps in [rcv_nxt, rcv_nxt + min(data_len, available)) that
		// are not already covered by OOO
		written += write_unwritten_bytes(b, data_seq, data_seq + data_len, data, NULL);
		update_rcv_nxt_tail(b, data_len);
		// check if OOO ranges have become fully or partly overtaken by contiguous data
		while (b->ooo_count > 0) {
			uint32_t seg_start = b->ooo_segs[0].start_seq;
			uint32_t seg_end = b->ooo_segs[0].end_seq;

			// still a gap
			if (tcp_seq_after(seg_start, b->rcv_nxt))
				break;

			// rcv_next now falls within an ooo seg
			// this ooo seg now also contiguous, adjust rcv_next
			if (tcp_seq_after(seg_end, b->rcv_nxt)
			    && tcp_seq_before_eq(seg_start, b->rcv_nxt)) {
				uint32_t delta = b->rcv_nxt - seg_start;
				size_t seg_len = seg_end - seg_start;
				update_rcv_nxt_tail(b, seg_len - delta);
				*immediate_ack = true;
			}

			// drop obsolete metadata //
			memmove(&b->ooo_segs[0],
				&b->ooo_segs[1],
				(b->ooo_count - 1) * sizeof(b->ooo_segs[0]));
			b->ooo_count--;
		}
		purge_sack_recent(b);
		pthread_cond_broadcast(&b->cond);
	} else {
		*immediate_ack = true;
		// out-of-order segment (data_seq > rcv_nxt)

		// only process if there's free space in ooo_segs, OR if current segment is not a
		// separate ooo_seg after the last stored one. We
		// prioritise storing earlier segs over later ones
		if (b->ooo_count != b->ooo_capacity
		    || tcp_seq_before_eq(data_seq, b->ooo_segs[b->ooo_capacity - 1].end_seq)) {
			size_t ooo_i;
			written += write_unwritten_bytes(
			    b, data_seq, data_seq + data_len, data, &ooo_i);

			if (written == 0 && data_len > 0) { // every byte already held
				b->dsack = (struct ooo_seg){.start_seq = data_seq,
							    .end_seq = data_seq + data_len};
				b->dsack_pending = true;
			}

			struct ooo_seg seg = {.start_seq = data_seq,
					      .end_seq = data_seq + data_len};
			insert_ooo_segment(b->ooo_segs, &b->ooo_count, b->ooo_capacity, seg, ooo_i);
			note_ooo_arrival(b, seg.start_seq);
		}
	}

	return written;
}

static void merge_next_ooo_segs(struct ooo_seg *segs, size_t *count, size_t idx)
{
	if (idx == *count - 1)
		return;

	while (*count > 0 && idx + 1 < *count) {
		uint32_t cur_end = segs[idx].end_seq;
		uint32_t nxt_start = segs[idx + 1].start_seq;
		uint32_t nxt_end = segs[idx + 1].end_seq;

		// can merge
		if (tcp_seq_before_eq(nxt_start, cur_end)) {
			if (tcp_seq_after(nxt_end, cur_end))
				segs[idx].end_seq = nxt_end;

			memmove(&segs[idx + 1],
				&segs[idx + 2],
				(*count - (idx + 2)) * sizeof(struct ooo_seg));
			(*count)--;
		} else
			break;
	}
	return;
}

// insert ooo into ordered array at index, caller must hold lock
void insert_ooo_segment(
    struct ooo_seg *segs, size_t *count, size_t capacity, struct ooo_seg seg, size_t idx)
{
	if (idx >= capacity)
		return;

	uint32_t new_start = seg.start_seq;
	uint32_t new_end = seg.end_seq;

	if (idx > 0) {
		uint32_t prev_end = segs[idx - 1].end_seq;

		// merge into the previous segment if overlaps or touches (modulo 32-bit)
		if (tcp_seq_before_eq(new_start, prev_end)) {
			// ooo_segs = [1, 4), [5, 8)
			// insert [4, 6) at index 1
			if (tcp_seq_after(new_end, prev_end)) {
				// => [1, 6), [5, 8)
				segs[idx - 1].end_seq = new_end;
				// then merge [5, 8) into [1, 6)
				merge_next_ooo_segs(segs, count, idx - 1);
			}
			return;
		}
	}

	if (idx < *count) {
		uint32_t next_start = segs[idx].start_seq;
		uint32_t next_end = segs[idx].end_seq;
		// merge into next element if overlaps or touches next
		if (tcp_seq_after_eq(new_end, next_start)) {
			// ooo_segs = [1, 4), [8, 10), ...
			// insert [7, 12) at index => [1, 4), [7, x), ...
			segs[idx].start_seq = new_start;
			if (tcp_seq_after(new_end, next_end)) {
				// => [1, 4), [7, 12), ...
				segs[idx].end_seq = new_end;
				// then merge nexts into [7, 12)
				merge_next_ooo_segs(segs, count, idx);
			}
			return;
		}
	}

	// no merging with prev or next, insert fully new block
	size_t shifts = *count - idx;
	if (*count == capacity && shifts != 0)
		shifts--;
	if (shifts > 0)
		memmove(&segs[idx + 1], &segs[idx], shifts * sizeof(struct ooo_seg));

	*count += *count == capacity ? 0 : 1;
	segs[idx] = seg;
}

// blocking write - waits until space is available or connection closes
// returns number of bytes written, or -1 if shutdown or aborted
ssize_t blocking_write_to_snd_buff(struct byte_snd_buffer *b,
				   unsigned char *data,
				   size_t len,
				   struct tcp_ipv4_conn *conn)
{
	if (!b || !data || len == 0)
		return 0;

	// wait for room, unless the connection is reset or our side already sent its FIN.
	// All three are in the condition, so they're checked before every wait, not only after.
	size_t available;
	while ((available = sndbuff_available_space(b)) == 0 && !tcp_conn_is_aborted(conn)
	       && !b->shutdown)
		pthread_cond_wait(&b->cond, &conn->lock);

	if (tcp_conn_is_aborted(conn) || b->shutdown) {
		return -1; // reset, or FIN already queued
	}
	size_t to_write = len;

	// write what we can fit
	if (to_write > available)
		to_write = available;
	write_to_snd_buff(b, data, to_write);

	return (ssize_t)to_write;
}

// blocks until ALL data is written or connection closes
ssize_t blocking_write_all_to_snd_buff(struct byte_snd_buffer *b, unsigned char *data, size_t len)
{
	if (!b || !data || len == 0)
		return 0;

	struct tcp_ipv4_conn *conn = CONTAINER_OF(b, struct tcp_ipv4_conn, snd_buffer);
	size_t total_written = 0;
	unsigned char *current = data;

	while (total_written < len) {
		ssize_t written = blocking_write_to_snd_buff(b, current, len - total_written, conn);

		if (written == -1)
			return -1; // conn closed

		total_written += written;
		current += written;
	}

	return (ssize_t)total_written;
}

// caller must hold lock
ssize_t blocking_read_from_rcv_buff(struct byte_reassembly_rcv_buffer *b,
				    unsigned char *buffer,
				    size_t len)
{
	if (!b || !buffer || len == 0)
		return -1;
	printf("       START BLOCKING READ \n");
	struct tcp_ipv4_conn *conn = CONTAINER_OF(b, struct tcp_ipv4_conn, rcv_buffer);

	// wait for data, the peer's FIN, or a reset. All three are in the condition, so
	// they're checked before every wait, not only after one.
	while (b->contiguous_bytes == 0 && !b->fin_consumed && !tcp_conn_is_aborted(conn))
		pthread_cond_wait(&b->cond, &conn->lock);

	if (tcp_conn_is_aborted(conn))
		return -1;

	// FIN received AND we've read everything up to the FIN
	if (b->contiguous_bytes == 0 && b->fin_consumed)
		return 0; // EOF

	// read what's avialable
	size_t to_read = len;
	if (to_read > b->contiguous_bytes)
		to_read = b->contiguous_bytes;

	// copy data, handling wraparound
	size_t first_part = to_read;
	if (b->head + to_read > b->capacity) {
		first_part = b->capacity - b->head;
	}
	if (first_part < to_read) {
		memcpy(buffer, b->data + b->head, first_part);
		memcpy(buffer + first_part, b->data, to_read - first_part);
	} else {
		memcpy(buffer, b->data + b->head, to_read);
	}

	// update metadata
	b->head = (b->head + to_read) & (b->capacity - 1);
	b->contiguous_bytes -= to_read;

	return (ssize_t)to_read;
}