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
#include <string.h>

// the longest message that fits a packet buffer behind the IPv4 and Ethernet headers
#define ICMP_MAX_MESSAGE (PKT_SIZE - sizeof(struct ipv4_header) - sizeof(struct ethernet_header))

static ssize_t icmp_write_to_snd_buffer(struct stack *stack, void *s, struct send_request *req);
static pkt_result icmp_send_pkt(struct stack *stack, struct pkt *p);
static void icmp_close_sock(struct stack *stack, void *s);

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
					   .close = icmp_close_sock,
					   .accept = NULL,
					   .end_snd = NULL,
					   .set_nagle = NULL};

// req->data is a whole echo request, header first. The stack writes the socket's identifier
// and the checksum into it.
static ssize_t icmp_write_to_snd_buffer(struct stack *stack, void *s, struct send_request *req)
{
	struct udp_ipv4_socket *socket = s;
	pthread_mutex_lock(&socket->lock);
	bool closed = socket->state == UDP_CLOSED;
	pthread_mutex_unlock(&socket->lock);
	if (closed)
		return -1; // SOCKET CLOSED

	const unsigned char *msg = req->data;
	if (!msg || req->len < sizeof(struct icmp_header) || req->len > ICMP_MAX_MESSAGE
	    || msg[0] != ECHO_REQUEST || msg[1] != 0)
		return -2; // INVALID DATA: only whole echo requests

	struct pkt *p = allocate_pkt();
	if (!p)
		return -3; // PKT POOL EXHAUSTED
	if (!get_route(stack->routing_table, req->dest_ip, &p->route)) {
		release_pkt(p);
		return -5; // UNROUTABLE
	}

	// the source address, as udp_write_to_snd_buffer picks it
	struct interface_context *ic = stack->if_layer->context;
	if (p->route->type == ROUTE_LOCAL
	    && is_local_ipv4_addr(ic->interfaces, ic->if_amount, req->dest_ip))
		memcpy(p->src_ip, req->dest_ip, IPV4_ADDR_LEN); // talking to ourselves: src = dst
	else
		memcpy(p->src_ip, ic->interfaces[p->route->nw_if_id].ipv4_addr, IPV4_ADDR_LEN);
	memcpy(p->dest_ip, req->dest_ip, IPV4_ADDR_LEN);
	p->protocol = P_ICMP;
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
		return -4; // PKT BUFFER FULL
	}
	notify_socket_readable_snd(stack->sock_manager, socket, &icmp_socket_ops);
	return req->len;
}

static pkt_result icmp_send_pkt(struct stack *stack, struct pkt *p)
{
	return stack->icmp_layer->send_down(stack->icmp_layer, p);
}

static void icmp_close_sock(struct stack *stack, void *s)
{
	remove_from_udp_hashtable(stack->sock_manager->icmp_ipv4_sckt_htable, s);
}
