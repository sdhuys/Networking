#include "tcp_listener_socket.h"
#include "container_of.h"
#include "nw_layer.h"
#include "pkt.h"
#include "queue.h"
#include "routing_table.h"
#include "socket_manager.h"
#include "stack.h"
#include "tcp.h"
#include "tcp_conn_htable.h"
#include "tcp_conn_socket.h"
#include "tcp_listener_htable.h"
#include "tcp_segment.h"
#include "time.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define TCP_LSTNR_HALF_OPENS_BCKT_COUNT 1024
#define TCP_LSTNR_HALF_OPENS_LIMIT 256

const struct socket_ops tcp_listener_ops = {.is_snd_queued = NULL,
					    .set_snd_queued = NULL,
					    .retain = tcp_retain_listener,
					    .release = tcp_release_listener,
					    .write_to_snd_buffer = NULL,
					    .read_rcv_buffer = NULL,
					    .unlock = NULL,
					    .lock = NULL,
					    .try_get_pkt = NULL,
					    .send_pkt = NULL,
					    .close = tcp_close_listener,
					    .accept = tcp_lstnr_accept_conn,
					    .end_snd = NULL,
					    .set_nagle = tcp_sock_set_nagle,
					    .bind = tcp_sock_bind,
					    .listen = tcp_sock_listen,
					    .connect = tcp_sock_connect};

pkt_result tcp_server_open_new_connection(struct tcp_ipv4_listener *lstnr,
					  struct pkt *pkt,
					  struct tcp_segment *seg)
{
	struct tcp_conn_id id = {.loc_port = lstnr->local_port,
				 .extern_port = ntohs(seg->header->src_port)};
	memcpy(id.extern_addr, pkt->meta.src_ip, IPV4_ADDR_LEN);
	memcpy(id.loc_addr, pkt->meta.dest_ip, IPV4_ADDR_LEN);

	struct tcp_context *ctx = (struct tcp_context *)lstnr->tcp_layer->context;
	struct route *route;
	get_route(ctx->routing_tbl, id.extern_addr, &route); // set to NULL if no route

	struct tcp_ipv4_conn *conn = create_init_tcp_connection(&id, lstnr->tcp_layer, route);
	if (conn == NULL)
		return TCP_CONN_CREATION_ERROR;
	conn->nagle = atomic_load(&lstnr->nagle);

	retain_tcp_conn(conn);
	conn->lstnr = lstnr;
	retain_tcp_listener(lstnr);
	server_init_tcp_connection(conn, seg);

	struct tcp_ipv4_conn_htable *htable =
	    ((struct tcp_context *)lstnr->tcp_layer->context)->socket_manager->tcp_ipv4_conn_htable;
	if (!add_to_tcp_conn_hashtable(htable, conn)) {
		tcp_transition_to_state(conn, CLOSED);
		release_tcp_conn(conn); // last reference: destroys the connection
		return TCP_CONN_HTABLE_ADD_FAILED;
	}
	atomic_fetch_add(&lstnr->half_open_count, 1);
	tcp_transition_to_state(conn, SYN_RECEIVED);
	tcp_syn_to_snd_buff(conn);
	release_tcp_conn(conn);
	return CONN_CREATED_SYN_ACK_TO_SND_BUFFER;
}

// a TCP socket that isn't bound yet (see tcp_listener_socket.h)
struct tcp_ipv4_listener *create_tcp_listener(struct stack *stack)
{
	struct tcp_ipv4_listener *listener = malloc(sizeof(struct tcp_ipv4_listener));
	if (listener == NULL)
		return NULL;

	listener->ready_q = NULL; // made by listen
	listener->ref_count = 0;
	listener->half_open_count = 0;
	listener->half_open_limit = TCP_LSTNR_HALF_OPENS_LIMIT;
	atomic_init(&listener->last_cookie_block, 0);
	atomic_init(&listener->state, TCP_SOCK_UNBOUND);
	atomic_init(&listener->nagle, false);
	listener->local_port = 0;
	memset(listener->local_addr, 0, IPV4_ADDR_LEN);
	listener->tcp_layer = stack->tcp_layer;
	return listener;
}

void retain_tcp_listener(struct tcp_ipv4_listener *listener)
{
	atomic_fetch_add(&listener->ref_count, 1);
}

void release_tcp_listener(struct tcp_ipv4_listener *listener)
{
	if (atomic_fetch_sub(&listener->ref_count, 1) == 1)
		destroy_tcp_listener(listener);
}

void destroy_tcp_listener(struct tcp_ipv4_listener *listener)
{
	destroy_q(listener->ready_q);
	free(listener);
}

void tcp_release_listener(void *s)
{
	struct tcp_ipv4_listener *listener = (struct tcp_ipv4_listener *)s;
	release_tcp_listener(listener);
}

void tcp_retain_listener(void *s)
{
	struct tcp_ipv4_listener *listener = (struct tcp_ipv4_listener *)s;
	retain_tcp_listener(listener);
}

void tcp_close_listener(struct stack *stack, void *s)
{
	struct tcp_ipv4_listener *listener = (struct tcp_ipv4_listener *)s;
	struct socket_manager *mgr = stack->sock_manager;
	pthread_mutex_lock(&mgr->bind_lock);
	atomic_store(&listener->state, TCP_SOCK_CLOSED);
	remove_from_tcp_listener_hashtable(mgr->tcp_ipv4_listener_htable, listener);
	pthread_mutex_unlock(&mgr->bind_lock);
	// mark q closed
	if (!listener->ready_q)
		return; // never listened: no connections to abort
	struct queue_node *node = close_q(listener->ready_q);
	// abort and release all connections from the q
	while (node) {
		struct queue_node *nxt = node->nxt;
		node->nxt = Q_NODE_UNLINKED;

		struct tcp_ipv4_conn *c = CONTAINER_OF(node, struct tcp_ipv4_conn, q_node);
		abort_tcp_conn(c, true); // never accepted, but the peer thinks it's connected
		release_tcp_conn(c);
		node = nxt;
	}
}

bool tcp_listener_closed(void *s)
{
	return atomic_load(&((struct tcp_ipv4_listener *)s)->state) == TCP_SOCK_CLOSED;
}

struct tcp_ipv4_conn *tcp_lstnr_accept_conn(void *s)
{
	struct tcp_ipv4_listener *listener = (struct tcp_ipv4_listener *)s;
	if (atomic_load(&listener->state) != TCP_SOCK_LISTENING)
		return NULL; // not listening
	struct queue_node *n = pop_q_blocking(listener->ready_q);
	if (!n)
		return NULL;

	return CONTAINER_OF(n, struct tcp_ipv4_conn, q_node);
}

////  bind, listen and connect: all under socket_manager.bind_lock  ////

static bool listener_port_free(void *htable, uint16_t port)
{
	return !tcp_listener_port_used(htable, port);
}

static int tcp_bind_locked(struct stack *stack,
			   struct tcp_ipv4_listener *l,
			   const unsigned char *addr,
			   uint16_t port)
{
	struct socket_manager *mgr = stack->sock_manager;
	int state = atomic_load(&l->state);
	if (state == TCP_SOCK_CLOSED)
		return -EBADF; // closed meanwhile
	if (state != TCP_SOCK_UNBOUND)
		return -EINVAL; // already bound

	if (addr)
		memcpy(l->local_addr, addr, IPV4_ADDR_LEN);
	if (!port)
		port = pick_ephemeral_port(
		    mgr, NULL, 0, listener_port_free, mgr->tcp_ipv4_listener_htable);
	l->local_port = port;
	if (!port || !add_to_tcp_listener_hashtable(mgr->tcp_ipv4_listener_htable, l)) {
		memset(l->local_addr, 0, IPV4_ADDR_LEN); // still unbound, on any address
		return -EADDRINUSE;			 // address in use, or no free port
	}
	atomic_store(&l->state, TCP_SOCK_BOUND);
	return 0;
}

int tcp_sock_bind(struct stack *stack, void *s, const unsigned char *addr, uint16_t port)
{
	pthread_mutex_t *lock = &stack->sock_manager->bind_lock;
	pthread_mutex_lock(lock);
	int r = tcp_bind_locked(stack, s, addr, port);
	pthread_mutex_unlock(lock);
	return r;
}

// backlog: how many connections can wait for accept, <= 0 for the default. Listening again
// only changes it. An unbound socket gets any address and a free port, as in Linux.
// The accept queue is made here, before the state says LISTENING: whoever sees LISTENING
// (ingress, accept, close) sees the queue too.
int tcp_sock_listen(struct stack *stack, void *s, int backlog)
{
	struct tcp_ipv4_listener *l = s;
	size_t cap = backlog > 0 ? (size_t)backlog : TCP_LSTNR_BACKLOG_DEFAULT;
	pthread_mutex_t *lock = &stack->sock_manager->bind_lock;
	pthread_mutex_lock(lock);
	int state = atomic_load(&l->state);
	int r = 0;
	if (state == TCP_SOCK_CLOSED)
		r = -EBADF; // closed meanwhile
	else if (state == TCP_SOCK_UNBOUND)
		r = tcp_bind_locked(stack, l, NULL, 0);

	if (r == 0 && !l->ready_q
	    && !(l->ready_q = create_q(q_release_tcp_conn, q_retain_tcp_conn, cap)))
		r = -ENOMEM; // the socket stays bound
	if (r == 0) {
		set_q_cap(l->ready_q, cap);
		atomic_store(&l->state, TCP_SOCK_LISTENING);
	}
	pthread_mutex_unlock(lock);
	return r;
}

// before connect or listen: the connection it makes, or the ones it accepts, start with it
void tcp_sock_set_nagle(void *s, bool enabled)
{
	struct tcp_ipv4_listener *l = s;
	atomic_store(&l->nagle, enabled);
}

static bool tcp_conn_id_used(struct socket_manager *mgr, struct tcp_conn_id *id)
{
	struct tcp_ipv4_conn *c = query_tcp_conn_hashtable(mgr->tcp_ipv4_conn_htable, id);
	if (!c)
		c = query_tcp_conn_hashtable(mgr->tcp_ipv4_conn_time_wait_htable, id);
	if (c)
		release_tcp_conn(c);
	return c != NULL;
}

struct connect_port_ctx {
	struct socket_manager *mgr;
	struct tcp_conn_id *id;
};

// a port to connect from: no socket is bound to it, and no connection (TIME_WAIT included)
// already goes from it to the same destination. Leaves the port in id
static bool connect_port_free(void *c, uint16_t port)
{
	struct connect_port_ctx *ctx = c;
	if (tcp_listener_port_used(ctx->mgr->tcp_ipv4_listener_htable, port))
		return false;
	ctx->id->loc_port = port;
	return !tcp_conn_id_used(ctx->mgr, ctx->id);
}

static int tcp_connect_locked(struct stack *stack,
			      struct tcp_ipv4_listener *l,
			      const unsigned char *addr,
			      uint16_t port,
			      struct tcp_ipv4_conn **conn_out)
{
	struct socket_manager *mgr = stack->sock_manager;
	int state = atomic_load(&l->state);
	if (state == TCP_SOCK_CLOSED)
		return -EBADF; // closed meanwhile
	if (state == TCP_SOCK_LISTENING)
		return -EISCONN; // a listening socket doesn't connect (as in Linux)

	struct tcp_conn_id id = {.extern_port = port};
	memcpy(id.extern_addr, addr, IPV4_ADDR_LEN);
	struct route *route = NULL;
	if (!get_route(stack->routing_table, id.extern_addr, &route))
		return -ENETUNREACH;

	// an unbound socket's address is 0.0.0.0, as for one bound to any address
	if (!pick_source_addr(stack, route, addr, l->local_addr, id.loc_addr))
		return -EINVAL; // the bound address can't reach it (127.x off loopback)

	bool bound = state == TCP_SOCK_BOUND;
	if (bound) {
		id.loc_port = l->local_port;
		if (tcp_conn_id_used(mgr, &id))
			return -EADDRNOTAVAIL; // already connected there from this port
	} else {
		struct connect_port_ctx ctx = {.mgr = mgr, .id = &id};
		if (!pick_ephemeral_port(mgr, addr, port, connect_port_free, &ctx))
			return -EADDRNOTAVAIL; // no free port
	}

	struct tcp_ipv4_conn *conn = create_init_tcp_connection(&id, stack->tcp_layer, route);
	if (!conn)
		return -ENOMEM;

	conn->nagle = atomic_load(&l->nagle);
	retain_tcp_conn(conn); // the fd table's
	client_init_tcp_connection(conn);
	if (!add_to_tcp_conn_hashtable(mgr->tcp_ipv4_conn_htable, conn)) {
		tcp_transition_to_state(conn, CLOSED);
		release_tcp_conn(conn);
		return -EADDRNOTAVAIL; // taken meanwhile (or out of memory)
	}
	retain_tcp_conn(conn); // the caller's

	// the connection owns the port now: the socket leaves the table, and its fd moves to the
	// connection (api.c)
	if (bound)
		remove_from_tcp_listener_hashtable(mgr->tcp_ipv4_listener_htable, l);
	atomic_store(&l->state, TCP_SOCK_CLOSED);
	*conn_out = conn;
	return 0;
}

// Starts connecting to addr:port, from the bound address or else from the outgoing
// interface's address and a free port. The SYN is on its way when it returns.
int tcp_sock_connect(struct stack *stack,
		     void *s,
		     const unsigned char *addr,
		     uint16_t port,
		     struct tcp_ipv4_conn **conn_out)
{
	pthread_mutex_t *lock = &stack->sock_manager->bind_lock;
	pthread_mutex_lock(lock);
	int r = tcp_connect_locked(stack, s, addr, port, conn_out);
	pthread_mutex_unlock(lock);
	if (r < 0)
		return r;

	tcp_transition_to_state(*conn_out, SYN_SENT);
	tcp_syn_to_snd_buff(*conn_out);
	return 0;
}
