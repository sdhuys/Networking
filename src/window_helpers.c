#include "window_helpers.h"
#include "byte_ring_buffers.h"
#include "tcp_conn_socket.h"
#include "tcp_loss_recovery.h"
#include <stdio.h>

// call when writing to receive buffer, and when app reads from buffer
// caller must hold lock
// returns the window in bytes, exact
uint32_t calc_rcv_wnd_sws(struct tcp_ipv4_conn *conn)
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
	size_t max_wnd = (size_t)TCP_WND_FIELD_MAX << rb->rcv_wscale; // the most the field can say
	if (current_free > max_wnd)
		current_free = max_wnd;

	// silly window syndrome avoidance: announce an increase only once it's worth it. 
	// If the buffer is tiny, don't wait for mss
	size_t threshold = (conn->rcv_mss < (rb->capacity / 2)) ? conn->rcv_mss
								: (rb->capacity / 2);

	// a decrease, or an increase too small to announce
	if (current_free < rb->rcv_wnd + threshold)
		return current_free < rb->rcv_wnd ? (uint32_t)current_free : rb->rcv_wnd;

	// worthwhile increase
	return (uint32_t)current_free;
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
