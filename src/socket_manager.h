#pragma once
#include "address_types.h"
#include "pkt_result.h"
#include "socket_types.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

// ports that bind with port 0, autobinding and connect pick from (RFC 6335's dynamic range)
#define EPHEMERAL_PORT_MIN 49152
#define EPHEMERAL_PORT_COUNT 16384 // 49152-65535

struct tcp_ipv4_listener_htable;
struct tcp_ipv4_conn_htable;
struct udp_ipv4_sckt_htable;
struct socket_h_q;
struct sockfd_manager;
struct stack;
struct send_request;
struct route;

struct socket_handle {
	void *sock;
	const struct socket_ops *ops; // should contain all type-specific actions
};

struct socket_ops {
	bool (*is_snd_queued)(void *sock);
	void (*set_snd_queued)(void *sock, bool);

	void (*retain)(void *sock);
	void (*release)(void *sock);

	ssize_t (*write_to_snd_buffer)(struct stack *stack, void *sock, struct send_request *req);
	ssize_t (*read_rcv_buffer)(void *sock, size_t len, unsigned char *buff);
	int (*read_rcv_buffer_from)(void *sock,
				    size_t len,
				    unsigned char *buff,
				    ipv4_address_t addr_out,
				    uint16_t *port_out);

	void (*unlock)(void *sock);
	void (*lock)(void *sock);

	struct pkt *(*try_get_pkt)(void *sock);
	pkt_result (*send_pkt)(struct stack *stack, struct pkt *p);

	void (*close)(struct stack *stack, void *sock);
	struct tcp_ipv4_conn *(*accept)(void *sock);
	void (*end_snd)(void *sock);
	void (*set_nagle)(void *sock, bool enabled); // TCP

	// sockets that aren't bound or connected yet (see api.h). addr: NULL for any address
	int (*bind)(struct stack *stack, void *sock, const unsigned char *addr, uint16_t port);
	int (*listen)(struct stack *stack, void *sock, int backlog);
	// starts connecting: the connection is returned with two references, the fd table's
	// and the caller's
	int (*connect)(struct stack *stack,
		       void *sock,
		       const unsigned char *addr,
		       uint16_t port,
		       struct tcp_ipv4_conn **conn_out);
};

struct socket_manager {
	struct tcp_ipv4_listener_htable *tcp_ipv4_listener_htable;
	struct tcp_ipv4_conn_htable *tcp_ipv4_conn_htable;
	struct tcp_ipv4_conn_htable *tcp_ipv4_conn_time_wait_htable;
	struct udp_ipv4_sckt_htable *udp_ipv4_sckt_htable;
	struct udp_ipv4_sckt_htable *icmp_ipv4_sckt_htable; // ping sockets, by echo identifier
	struct socket_h_q *send_down_sock_q;		    // app writes, stack reads
	struct sockfd_manager *sockfd_manager;

	// held while binding, listening, starting a connect and closing an unconnected socket,
	// so that a port is checked and taken in one step
	pthread_mutex_t bind_lock;
	uint32_t next_ephemeral; // under bind_lock: moves the ephemeral port search on
};

struct socket_h_q {
	struct socket_h_q_node *head;
	struct socket_h_q_node *tail;
	pthread_mutex_t lock;
	pthread_cond_t cond;
	size_t len;
};

struct socket_h_q_node {
	struct socket_handle socket;
	struct socket_h_q_node *next;
};

#ifdef __cplusplus
extern "C" {
#endif

void notify_socket_readable_snd(struct socket_manager *mgr,
				void *sock,
				const struct socket_ops *ops);
struct socket_handle dequeue_sock_snd_down_q(struct socket_manager *mgr);
void release_socket(struct socket_handle sock);
struct socket_h_q_node *dequeue_q_node(struct socket_h_q *q);
void enqueue_socket_node(struct socket_h_q *q, struct socket_h_q_node *node);
int create_socket_handle(struct stack *stack, socket_type type, struct socket_handle *out);
struct socket_handle create_conn_sock_h(struct tcp_ipv4_conn *conn);
uint16_t pick_ephemeral_port(struct socket_manager *mgr,
			     const unsigned char *dest,
			     uint16_t dest_port,
			     bool (*port_free)(void *ctx, uint16_t port),
			     void *ctx);
bool pick_source_addr(struct stack *stack,
		      const struct route *route,
		      const unsigned char *dest,
		      const unsigned char *local_addr,
		      ipv4_address_t out);
bool is_wildcard_addr(const unsigned char *addr);

#ifdef __cplusplus
}
#endif
