#include "udp_socket.h"
#include "buffer_pool.h"
#include "ethernet.h"
#include "ipv4.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "pkt.h"
#include "pkt_ring_buffer.h"
#include "routing_table.h"
#include "send_request.h"
#include "socket_manager.h"
#include "stack.h"
#include "udp.h"
#include "udp_hashtable.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const struct socket_ops udp_socket_ops = {.is_snd_queued = udp_is_snd_queued,
					  .set_snd_queued = udp_set_snd_queued,
					  .retain = udp_retain,
					  .release = udp_release,
					  .write_to_snd_buffer = udp_write_to_snd_buffer,
					  .read_rcv_buffer = udp_read_rcv_buffer,
					  .read_rcv_buffer_from = udp_read_rcv_buffer_from,
					  .unlock = unlock_socket,
					  .lock = lock_socket,
					  .try_get_pkt = udp_try_get_pkt,
					  .send_pkt = udp_send_pkt,
					  .close = udp_close_sock,
					  .accept = NULL,
					  .end_snd = NULL,
					  .set_nagle = NULL,
					  .bind = udp_bind,
					  .listen = NULL,
					  .connect = NULL};

// not bound yet: bind, or the first send, puts it in htable
struct udp_ipv4_socket *create_udp_socket(struct udp_ipv4_sckt_htable *htable)
{
	struct udp_ipv4_socket *socket = malloc(sizeof(struct udp_ipv4_socket));
	if (socket == NULL)
		return NULL;

	socket->local_port = 0;
	memset(socket->local_addr, 0, IPV4_ADDR_LEN);
	atomic_init(&socket->bound, false);
	socket->htable = htable;
	socket->ref_count = 0;
	socket->queued_for_snd = false;
	socket->rcv_buffer = create_init_pkt_ring_buffer(UDP_RING_BUFF_SIZE);
	socket->snd_buffer = create_init_pkt_ring_buffer(UDP_RING_BUFF_SIZE);
	if (!socket->rcv_buffer || !socket->snd_buffer) {
		destroy_pkt_ring_buffer(socket->rcv_buffer); // NULL is fine
		destroy_pkt_ring_buffer(socket->snd_buffer);
		free(socket);
		return NULL;
	}
	pthread_mutex_init(&socket->lock, NULL);
	socket->state = UDP_LISTEN;
	return socket;
}

void broadcast_udp_rcv_readable(struct udp_ipv4_socket *socket)
{
	pthread_cond_broadcast(&socket->rcv_buffer->cond);
}

// releases the packets still in a buffer
static void release_queued_pkts(struct pkt_ring_buffer *b)
{
	struct pkt *p;
	while ((p = read_pkt_buffer(b)))
		release_pkt(p);
}

void destroy_udp_socket(struct udp_ipv4_socket *socket)
{
	release_queued_pkts(socket->rcv_buffer);
	release_queued_pkts(socket->snd_buffer);
	pthread_mutex_destroy(&socket->lock);
	destroy_pkt_ring_buffer(socket->rcv_buffer);
	destroy_pkt_ring_buffer(socket->snd_buffer);
	free(socket);
}

void retain_udp_socket(struct udp_ipv4_socket *socket)
{
	pthread_mutex_t *lock = &(socket->lock);
	pthread_mutex_lock(lock);
	socket->ref_count++;
	pthread_mutex_unlock(lock);
}

void release_udp_socket(struct udp_ipv4_socket *socket)
{
	bool should_destroy = false;
	pthread_mutex_t *lock = &(socket->lock);
	pthread_mutex_lock(lock);

	socket->ref_count--;
	if (socket->ref_count <= 0)
		should_destroy = true;

	pthread_mutex_unlock(lock);
	if (should_destroy)
		destroy_udp_socket(socket);
}

pkt_result write_up_to_rcv_buffer(struct udp_ipv4_socket *socket, struct pkt *packet)
{
	pthread_mutex_lock(&(socket->lock));
	if (socket->state == UDP_CLOSED) {
		pthread_mutex_unlock(&(socket->lock));
		return UDP_SOCKET_CLOSED;
	}
	pthread_mutex_unlock(&(socket->lock));

	retain_pkt(packet);
	if (!write_to_pkt_buffer(socket->rcv_buffer, packet)) {
		release_pkt(packet);
		return RING_BUFFER_FULL;
	}

	broadcast_udp_rcv_readable(socket);
	return UDP_WRITTEN_TO_RCV_BUFF;
}

////  socket handle operations (app side) ////

// caller must hold lock!
bool udp_is_snd_queued(void *s)
{
	return ((struct udp_ipv4_socket *)s)->queued_for_snd;
}

// caller must hold lock!
void udp_set_snd_queued(void *s, bool v)
{
	((struct udp_ipv4_socket *)s)->queued_for_snd = v;
}

void udp_retain(void *s)
{
	retain_udp_socket((struct udp_ipv4_socket *)s);
}

void udp_release(void *s)
{
	release_udp_socket((struct udp_ipv4_socket *)s);
}

ssize_t udp_write_to_snd_buffer(struct stack *stack, void *s, struct send_request *req)
{
	struct udp_ipv4_socket *socket = (struct udp_ipv4_socket *)s;
	struct udp_context *cntxt = (struct udp_context *)stack->udp_layer->context;

	pthread_mutex_lock(&socket->lock);
	if (socket->state == UDP_CLOSED) {
		pthread_mutex_unlock(&socket->lock);
		return -EBADF; // closed meanwhile
	}
	pthread_mutex_unlock(&socket->lock);

	if (!req->data || req->len < 1)
		return -EINVAL;
	if (req->len > UDP_MAX_PAYLOAD)
		return -EMSGSIZE; // one datagram must fit one packet: no fragmentation

	int b = udp_autobind(stack, socket);
	if (b < 0)
		return b == -EBADF ? b : -EAGAIN; // closed meanwhile, or no free port (as in Linux)

	struct pkt_ring_buffer *buffer = socket->snd_buffer;

	struct pkt *packet = allocate_pkt(); // caller ownership
	if (packet == NULL)
		return -ENOBUFS; // packet pool empty

	packet->len = req->len;
	if (!get_route(cntxt->routing_table, req->dest_ip, &packet->meta.route)) {
		release_pkt(packet);
		return -ENETUNREACH;
	}

	if (!pick_source_addr(
		stack, packet->meta.route, req->dest_ip, socket->local_addr, packet->meta.src_ip)) {
		release_pkt(packet);
		return -EINVAL; // the bound address can't reach it (127.x off loopback)
	}

	memcpy(packet->meta.dest_ip, req->dest_ip, IPV4_ADDR_LEN);
	packet->meta.dest_port = req->dest_port;
	packet->meta.src_port = socket->local_port;
	packet->offset = PKT_SIZE - req->len;
	packet->meta.protocol = P_UDP;
	memcpy((packet->data + packet->offset), req->data, req->len);
	packet->len += sizeof(struct udp_header);
	packet->offset -= sizeof(struct udp_header);

	if (!write_to_pkt_buffer(buffer, packet)) {
		release_pkt(packet); // failure, buffer releases ownership
		return -EAGAIN;	     // the socket's send ring is full
	}
	notify_socket_readable_snd(stack->sock_manager, socket, &udp_socket_ops);
	return req->len;
}

ssize_t udp_read_rcv_buffer(void *s, size_t len, unsigned char *buff)
{
	struct udp_ipv4_socket *socket = (struct udp_ipv4_socket *)s;
	struct pkt_ring_buffer *rcv_buffer = socket->rcv_buffer;
	struct pkt *pkt = read_pkt_buffer_blocking(rcv_buffer);
	if (!pkt)
		return -EBADF; // closed meanwhile
	size_t copy_len = pkt->len > len ? len : pkt->len;
	memcpy(buff, (pkt->data + pkt->offset), copy_len);
	release_pkt(pkt);
	return copy_len;
}

ssize_t udp_read_rcv_buffer_from(
    void *s, size_t len, unsigned char *buff, ipv4_address_t addr_out, uint16_t *port_out)
{
	struct udp_ipv4_socket *socket = (struct udp_ipv4_socket *)s;
	struct pkt_ring_buffer *rcv_buffer = socket->rcv_buffer;
	struct pkt *pkt = read_pkt_buffer_blocking(rcv_buffer);
	if (!pkt)
		return -EBADF; // closed meanwhile
	size_t copy_len = pkt->len > len ? len : pkt->len;
	memcpy(buff, (pkt->data + pkt->offset), copy_len);
	memcpy(addr_out, pkt->meta.src_ip, IPV4_ADDR_LEN);
	memcpy(port_out, &pkt->meta.src_port, sizeof(uint16_t));
	release_pkt(pkt);
	return copy_len;
}

void lock_socket(void *s)
{
	struct udp_ipv4_socket *socket = (struct udp_ipv4_socket *)s;
	pthread_mutex_lock(&socket->lock);
}

void unlock_socket(void *s)
{
	struct udp_ipv4_socket *socket = (struct udp_ipv4_socket *)s;
	pthread_mutex_unlock(&socket->lock);
}

struct pkt *udp_try_get_pkt(void *s)
{
	struct udp_ipv4_socket *sock = s;
	return read_pkt_buffer(sock->snd_buffer);
}

pkt_result udp_send_pkt(struct stack *stack, struct pkt *p)
{
	return stack->udp_layer->send_down(stack->udp_layer, p);
}

// Under bind_lock, so that a bind on another thread can't put it back in the table. Threads
// blocked in receive wake up and get -1, and datagrams nobody read are dropped.
void udp_close_sock(struct stack *stack, void *s)
{
	struct udp_ipv4_socket *socket = s;
	pthread_mutex_t *lock = &stack->sock_manager->bind_lock;
	pthread_mutex_lock(lock);
	pthread_mutex_lock(&socket->lock);
	socket->state = UDP_CLOSED;
	pthread_mutex_unlock(&socket->lock);
	remove_from_udp_hashtable(socket->htable, socket);
	pthread_mutex_unlock(lock);

	close_pkt_buffer(socket->rcv_buffer);
	release_queued_pkts(socket->rcv_buffer);
}

static bool udp_port_free(void *htable, uint16_t port)
{
	return !udp_port_used(htable, port);
}

// caller holds socket_manager.bind_lock (which close takes too)
static int udp_bind_locked(struct stack *stack,
			   struct udp_ipv4_socket *socket,
			   const unsigned char *addr,
			   uint16_t port)
{
	if (socket->state == UDP_CLOSED)
		return -EBADF; // closed meanwhile
	if (atomic_load(&socket->bound))
		return -EINVAL; // already bound

	if (addr)
		memcpy(socket->local_addr, addr, IPV4_ADDR_LEN);
	if (!port)
		port = pick_ephemeral_port(
		    stack->sock_manager, NULL, 0, udp_port_free, socket->htable);
	socket->local_port = port;
	if (!port || !add_to_udp_hashtable(socket->htable, socket)) {
		memset(socket->local_addr, 0, IPV4_ADDR_LEN); // still unbound, on any address
		return -EADDRINUSE;			      // address in use, or no free port
	}
	atomic_store(&socket->bound, true);
	return 0;
}

// addr NULL or 0.0.0.0: any local address. port 0: a free one (for a ping socket, a free
// identifier)
int udp_bind(struct stack *stack, void *s, const unsigned char *addr, uint16_t port)
{
	pthread_mutex_t *lock = &stack->sock_manager->bind_lock;
	pthread_mutex_lock(lock);
	int r = udp_bind_locked(stack, s, addr, port);
	pthread_mutex_unlock(lock);
	return r;
}

// before a socket's first send: binds it to any address and a free port, if it isn't bound
int udp_autobind(struct stack *stack, struct udp_ipv4_socket *socket)
{
	if (atomic_load(&socket->bound))
		return 0;

	pthread_mutex_t *lock = &stack->sock_manager->bind_lock;
	pthread_mutex_lock(lock);
	int r = atomic_load(&socket->bound) ? 0 : udp_bind_locked(stack, socket, NULL, 0);
	pthread_mutex_unlock(lock);
	return r;
}
