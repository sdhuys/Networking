#pragma once
#include "address_types.h"
#include "pkt_result.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TCP_LSTNR_BACKLOG_DEFAULT 128

extern const struct socket_ops tcp_listener_ops;

struct stack;
struct nw_layer;
struct pkt;
struct queue;
struct tcp_segment;

// A TCP socket that isn't connected: open_socket makes one, bind gives it an address and puts
// it in the listener table, listen makes it accept connections, and connect replaces it with
// a connection.
typedef enum {
	TCP_SOCK_UNBOUND,
	TCP_SOCK_BOUND,
	TCP_SOCK_LISTENING,
	TCP_SOCK_CLOSED, // closed, or replaced by its connection
} tcp_sock_state;

struct tcp_ipv4_listener {
	ipv4_address_t local_addr; // 0.0.0.0: any local address
	uint16_t local_port;
	atomic_int state;  // tcp_sock_state, changed under socket_manager.bind_lock
	atomic_bool nagle; // for the connection it makes, or the ones it accepts

	size_t half_open_limit;
	atomic_uint half_open_count;
	atomic_uint_least64_t last_cookie_block; // block number (now_s() >> 6) of the last cookie
						 // sent, + 1 so that 0 means "never".

	struct queue *ready_q; // accepted connections; NULL until it listens

	atomic_uint ref_count;
	struct nw_layer *tcp_layer;
};

#ifdef __cplusplus
extern "C" {
#endif

struct tcp_ipv4_listener *create_tcp_listener(struct stack *stack);
void destroy_tcp_listener(struct tcp_ipv4_listener *listener);
void retain_tcp_listener(struct tcp_ipv4_listener *listener);
void release_tcp_listener(struct tcp_ipv4_listener *listener);
void tcp_close_listener(struct stack *stack, void *s);
void tcp_retain_listener(void *s);
void tcp_release_listener(void *s);

pkt_result tcp_server_open_new_connection(struct tcp_ipv4_listener *lis,
					  struct pkt *pkt,
					  struct tcp_segment *seg);
struct tcp_ipv4_conn *tcp_lstnr_accept_conn(void *s);
bool tcp_listener_closed(void *s);
int tcp_sock_bind(struct stack *stack, void *s, const unsigned char *addr, uint16_t port);
int tcp_sock_listen(struct stack *stack, void *s, int backlog);
void tcp_sock_set_nagle(void *s, bool enabled);
int tcp_sock_connect(struct stack *stack,
		     void *s,
		     const unsigned char *addr,
		     uint16_t port,
		     struct tcp_ipv4_conn **conn_out);

#ifdef __cplusplus
}
#endif
