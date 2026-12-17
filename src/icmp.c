#include "icmp.h"
#include "checksum.h"
#include "ipv4.h"
#include "layer_router.h"
#include "nw_layer.h"
#include "pkt.h"
#include "socket_manager.h"
#include "udp_hashtable.h"
#include "udp_socket.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

pkt_result send_icmp_down(struct nw_layer *self, struct pkt *packet)
{
	packet->offset -= sizeof(struct ipv4_header);
	packet->len += sizeof(struct ipv4_header);
	return self->downs[0]->send_down(self->downs[0], packet);
}

// An echo reply goes to the ping socket whose identifier it carries, header and all.
static pkt_result deliver_echo_reply(struct nw_layer *self, struct pkt *packet)
{
	struct icmp_context *ctx = self->context;
	const unsigned char *msg = packet->data + packet->offset;
	uint16_t id = (uint16_t)(msg[4] << 8 | msg[5]);
	struct udp_ipv4_socket *sock = query_udp_hashtable(
	    ctx->sock_manager->icmp_ipv4_sckt_htable, id, packet->meta.dest_ip);
	if (!sock)
		return ICMP_ECHO_REPLY_NO_SOCKET;

	packet->meta.src_port = id; // what receive_from reports as the port
	pkt_result r = write_up_to_rcv_buffer(sock, packet);
	release_udp_socket(sock);
	return r == UDP_WRITTEN_TO_RCV_BUFF ? ICMP_ECHO_REPLY_RCVD : r;
}

pkt_result receive_icmp_up(struct nw_layer *self, struct pkt *packet)
{
	if (packet->len < sizeof(struct icmp_header))
		return ICMP_HEADER_MALFORMED;

	struct icmp_header *header = (struct icmp_header *)(packet->data + packet->offset);
	struct checksum_chunk chunk = {.data = header, .len = packet->len};

	uint16_t checksum = calc_checksum(&chunk, 1);

	// allow 0 instead of 0xFFFF
	if (!(checksum == 0xFFFF && header->checksum == 0) && calc_checksum(&chunk, 1) != 0)
		return ICMP_CHECKSUM_ERROR;

	switch (header->type) {
	case ECHO_REPLY:
		return deliver_echo_reply(self, packet);
	case ECHO_REQUEST:
		echo_request_to_reply(packet, header);
		return send_icmp_down(self, packet);
	default:
		return ICMP_TYPE_NOT_SUPPORTED;
	}
}

void echo_request_to_reply(struct pkt *packet, struct icmp_header *header)
{
	ipv4_address_t temp;
	memcpy(temp, packet->meta.dest_ip, IPV4_ADDR_LEN);
	memcpy(packet->meta.dest_ip, packet->meta.src_ip, IPV4_ADDR_LEN);
	memcpy(packet->meta.src_ip, temp, IPV4_ADDR_LEN);
	packet->meta.protocol = P_ICMP;
	header->type = 0;
	header->code = 0;
	header->checksum = 0;
	struct checksum_chunk chunk = {.data = header, .len = packet->len};
	header->checksum = htons(calc_checksum(&chunk, 1));
}
