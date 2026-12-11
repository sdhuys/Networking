#pragma once
#include "tcp_common_types.h"
#include "tcp_segment.h"
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct tcp_ipv4_conn;

#ifdef __cplusplus
extern "C" {
#endif

uint8_t tcp_calc_wndw_scale(size_t buff_capacity);
uint16_t calc_rcv_wnd_sws(struct tcp_ipv4_conn *conn);
bool sack_says_lost(struct tcp_ipv4_conn *conn, uint32_t seq);
bool tcp_seq_is_lost(struct tcp_ipv4_conn *conn, uint32_t seq);
uint32_t tcp_rxt_limit(struct tcp_ipv4_conn *conn);
uint32_t tcp_pipe(struct tcp_ipv4_conn *conn);
uint32_t tcp_cwnd_room(struct tcp_ipv4_conn *conn);
uint32_t usable_window(struct tcp_ipv4_conn *conn, uint32_t *peer_wndw_out);

static inline uint32_t tcp_seg_wnd_bytes(const struct tcp_segment *seg, uint8_t snd_wscale)
{
	uint32_t wnd = ntohs(seg->header->window);
	return (seg->header->flags & TCP_SYN) ? wnd : wnd << snd_wscale;
}

#ifdef __cplusplus
}
#endif
