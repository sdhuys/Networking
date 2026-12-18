// Ping sockets (SOCK_ICMP): an app sends ICMP echo requests and receives the replies, as with
// Linux's ping sockets. A ping socket is a datagram socket whose "port" is its echo
// identifier, so it is a UDP socket object, kept in a table of its own
// (socket_manager.icmp_ipv4_sckt_htable). Only sending and closing differ from UDP.

#include "icmp_socket.h"
#include "buffer_pool.h"
#include "checksum.h"
#include "ethernet.h"
#include "icmp.h"
#include "ipv4.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "pkt.h"
#include "pkt_ring_buffer.h"
#include "routing_table.h"
#include "send_request.h"
#include "socket_manager.h"
#include "stack.h"
#include "udp_hashtable.h"
#include "udp_socket.h"
#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

// the longest message that fits a packet buffer behind the IPv4 and Ethernet headers
#define ICMP_MAX_MESSAGE (PKT_SIZE - sizeof(struct ipv4_header) - sizeof(struct ethernet_header))

static ssize_t icmp_write_to_snd_buffer(struct stack *stack, void *s, struct send_request *req);
static pkt_result icmp_send_pkt(struct stack *stack, struct pkt *p);

const struct socket_ops icmp_socket_ops = {.is_snd_queued = udp_is_snd_queued,
					   .set_snd_queued = udp_set_snd_queued,
					   .retain = udp_retain,
					   .release = udp_release,
					   .write_to_snd_buffer = icmp_write_to_snd_buffer,
					   .read_rcv_buffer = udp_read_rcv_buffer,
					   .read_rcv_buffer_from = udp_read_rcv_buffer_from,
					   .unlock = unlock_socket,
					   .lock = lock_socket,
					   .try_get_pkt = udp_try_get_pkt,
					   .send_pkt = icmp_send_pkt,
					   .close = udp_close_sock,
					   .accept = NULL,
					   .end_snd = NULL,
					   .set_nagle = NULL,
					   .bind = udp_bind,
					   .listen = NULL,
					   .connect = NULL};

// req->data is a whole echo request, header first. The stack writes the socket's identifier
// and the checksum into it.
static ssize_t icmp_write_to_snd_buffer(struct stack *stack, void *s, struct send_request *req)
{
	struct udp_ipv4_socket *socket = s;
	pthread_mutex_lock(&socket->lock);
	bool closed = socket->state == UDP_CLOSED;
	pthread_mutex_unlock(&socket->lock);
	if (closed)
		return -EBADF; // closed meanwhile

	const unsigned char *msg = req->data;
	if (msg && req->len > ICMP_MAX_MESSAGE)
		return -EMSGSIZE;
	if (!msg || req->len < sizeof(struct icmp_header) || msg[0] != ECHO_REQUEST || msg[1] != 0)
		return -EINVAL; // only whole echo requests

	int b = udp_autobind(stack, socket);
	if (b < 0)
		return b == -EBADF ? b : -EAGAIN; // closed meanwhile, or no free identifier

	struct pkt *p = allocate_pkt();
	if (!p)
		return -ENOBUFS; // packet pool empty
	if (!get_route(stack->routing_table, req->dest_ip, &p->meta.route)) {
		release_pkt(p);
		return -ENETUNREACH;
	}

	if (!pick_source_addr(
		stack, p->meta.route, req->dest_ip, socket->local_addr, p->meta.src_ip)) {
		release_pkt(p);
		return -EINVAL; // the bound address can't reach it (127.x off loopback)
	}
	memcpy(p->meta.dest_ip, req->dest_ip, IPV4_ADDR_LEN);
	p->meta.protocol = P_ICMP;
	p->len = req->len;
	p->offset = PKT_SIZE - req->len;

	unsigned char *out = p->data + p->offset;
	memcpy(out, msg, req->len);
	uint16_t id = htons(socket->local_port);
	memcpy(out + 4, &id, sizeof(id));
	struct icmp_header *header = (struct icmp_header *)out;
	header->checksum = 0;
	struct checksum_chunk chunk = {.data = out, .len = p->len};
	header->checksum = htons(calc_checksum(&chunk, 1));

	if (!write_to_pkt_buffer(socket->snd_buffer, p)) {
		release_pkt(p);
		return -EAGAIN; // the socket's send ring is full
	}
	notify_socket_readable_snd(stack->sock_manager, socket, &icmp_socket_ops);
	return req->len;
}

static pkt_result icmp_send_pkt(struct stack *stack, struct pkt *p)
{
	return stack->icmp_layer->send_down(stack->icmp_layer, p);
}
