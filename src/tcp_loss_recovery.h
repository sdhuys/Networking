#pragma once
#include <stdbool.h>
#include <stdint.h>

struct tcp_ipv4_conn;
struct tcp_deferred_work;

#ifdef __cplusplus
extern "C" {
#endif

bool sack_says_lost(struct tcp_ipv4_conn *conn, uint32_t seq);
bool tcp_seq_is_lost(struct tcp_ipv4_conn *conn, uint32_t seq);
uint32_t tcp_rxt_limit(struct tcp_ipv4_conn *conn);
uint32_t tcp_pipe(struct tcp_ipv4_conn *conn);
bool tcp_next_retransmission(struct tcp_ipv4_conn *conn, uint32_t *seq_out, uint32_t *len_out);
void tcp_loss_event(struct tcp_ipv4_conn *conn);
void fast_recovery(struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d);

#ifdef __cplusplus
}
#endif
