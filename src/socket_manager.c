#include "socket_manager.h"
#include "hash.h"
#include "icmp_socket.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "routing_table.h"
#include "send_request.h"
#include "stack.h"
#include "tcp_conn_socket.h"
#include "tcp_listener_socket.h"
#include "udp_socket.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void notify_socket_readable_snd(struct socket_manager *mgr,
				void *sock,
				const struct socket_ops *ops)
{
	ops->retain(sock); // q's reference, handed over to the TX thread
	ops->lock(sock);
	if (ops->is_snd_queued(sock)) {
		ops->unlock(sock);
		ops->release(sock); // already queued => already hold reference
		return;
	}

	// if this malloc fails, notification is lost
	// will need to wait for next one
	// FIX => embed queue node intrusively in socket, no more malloc
	struct socket_h_q_node *node = malloc(sizeof(*node));
	if (!node) {
		ops->unlock(sock);
		ops->release(sock);
		return;
	}
	ops->set_snd_queued(sock, true);
	ops->unlock(sock);

	node->socket = (struct socket_handle){.sock = sock, .ops = ops};
	node->next = NULL;
	enqueue_socket_node(mgr->send_down_sock_q, node);
}

// CONSUMER: Stack side (TX)
struct socket_handle dequeue_sock_snd_down_q(struct socket_manager *mgr)
{
	struct socket_h_q_node *node = dequeue_q_node(mgr->send_down_sock_q);
	struct socket_handle sock = {0};
	if (node) {
		sock = node->socket;
		sock.ops->lock(sock.sock);
		sock.ops->set_snd_queued(sock.sock, false);
		sock.ops->unlock(sock.sock);
		free(node);
	}

	return sock;
}

void release_socket(struct socket_handle sock)
{
	sock.ops->release(sock.sock);
}

struct socket_h_q_node *dequeue_q_node(struct socket_h_q *q)
{
	pthread_mutex_lock(&q->lock);
	if (!q->head) {
		pthread_mutex_unlock(&q->lock);
		return NULL;
	}

	struct socket_h_q_node *node = q->head;
	q->head = node->next;
	if (!q->head)
		q->tail = NULL;
	node->next = NULL;
	--q->len;
	pthread_mutex_unlock(&q->lock);
	return node;
}

// links an already-allocated node into the queue; cannot fail
void enqueue_socket_node(struct socket_h_q *q, struct socket_h_q_node *node)
{
	pthread_mutex_lock(&q->lock);
	if (!q->head) {
		q->head = node;
		q->tail = node;
	} else {
		q->tail->next = node;
		q->tail = node;
	}
	if (q->len++ == 0)
		pthread_cond_broadcast(&q->cond);
	pthread_mutex_unlock(&q->lock);
}

// a new socket, not bound to an address yet and in no table: bind, listen, connect, or for
// UDP and ping sockets a first send, put it in one
int create_socket_handle(struct stack *stack, socket_type type, struct socket_handle *out)
{
	switch (type) {
	case SOCK_UDP:
	case SOCK_ICMP: {
		// a ping socket is a UDP socket object whose port is its echo identifier, in a
		// table of its own
		struct socket_manager *mgr = stack->sock_manager;
		struct udp_ipv4_socket *sock = create_udp_socket(
		    type == SOCK_UDP ? mgr->udp_ipv4_sckt_htable : mgr->icmp_ipv4_sckt_htable);
		if (!sock)
			return -ENOMEM;
		retain_udp_socket(sock);
		out->sock = sock;
		out->ops = type == SOCK_UDP ? &udp_socket_ops : &icmp_socket_ops;
		return 0;
	}
	case SOCK_TCP: {
		// a listener object until it connects (see tcp_listener_socket.h)
		struct tcp_ipv4_listener *listener = create_tcp_listener(stack);
		if (!listener)
			return -ENOMEM;
		retain_tcp_listener(listener);
		out->sock = listener;
		out->ops = &tcp_listener_ops;
		return 0;
	}
	default:
		return -EINVAL; // not a socket type
	}
}

struct socket_handle create_conn_sock_h(struct tcp_ipv4_conn *conn)
{
	struct socket_handle h = {.sock = conn, .ops = &tcp_conn_ops};
	return h;
}

// RFC 6056's algorithm 3: a keyed hash of the destination picks where the search starts, so
// that ports can't be guessed, and a counter moves it on for every port handed out.
// port_free says which ports can be used. Caller holds mgr->bind_lock. 0 if none is free.
uint16_t pick_ephemeral_port(struct socket_manager *mgr,
			     const unsigned char *dest,
			     uint16_t dest_port,
			     bool (*port_free)(void *ctx, uint16_t port),
			     void *ctx)
{
	struct {
		ipv4_address_t addr;
		uint16_t port;
	} __attribute__((packed)) key = {.port = dest_port};
	if (dest)
		memcpy(key.addr, dest, IPV4_ADDR_LEN);
	uint32_t offset = hash_table(&key, sizeof(key));

	for (uint32_t i = 0; i < EPHEMERAL_PORT_COUNT; i++) {
		uint16_t port = EPHEMERAL_PORT_MIN
				+ (offset + mgr->next_ephemeral + i) % EPHEMERAL_PORT_COUNT;
		if (port_free(ctx, port)) {
			mgr->next_ephemeral += i + 1;
			return port;
		}
	}
	return 0;
}

// The source address of a packet to dest that leaves through route: the socket's own address
// (local_addr), or for a socket bound to any address (0.0.0.0), dest itself on a local route
// (which only leads to our own addresses), and the outgoing interface's otherwise. False if
// the socket's address can't be used on that route: a loopback address never leaves through
// another interface.
bool pick_source_addr(struct stack *stack,
		      const struct route *route,
		      const unsigned char *dest,
		      const unsigned char *local_addr,
		      ipv4_address_t out)
{
	struct interface_context *ic = stack->if_layer->context;
	const struct nw_interface *nif = &ic->interfaces[route->nw_if_id];

	if (!is_wildcard_addr(local_addr)) {
		if (local_addr[0] == 127 && !(nif->flags & IF_LOOPBACK))
			return false;
		memcpy(out, local_addr, IPV4_ADDR_LEN);
	} else if (route->type == ROUTE_LOCAL) {
		memcpy(out, dest, IPV4_ADDR_LEN); // talking to ourselves: src = dst
	} else {
		memcpy(out, nif->ipv4_addr, IPV4_ADDR_LEN);
	}
	return true;
}

bool is_wildcard_addr(const unsigned char *addr)
{
	static const ipv4_address_t any = {0};
	return !addr || memcmp(addr, any, IPV4_ADDR_LEN) == 0;
}
