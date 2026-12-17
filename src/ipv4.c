#include "ipv4.h"
#include "arp.h"
#include "buffer_pool.h"
#include "checksum.h"
#include "constants.h"
#include "ethernet.h"
#include "layer_router.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "pkt.h"
#include "routing_table.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

static bool martian_source(const ipv4_address_t src,
			   const ipv4_address_t dest,
			   struct nw_layer *self,
			   size_t nw_if_indx);

pkt_result receive_ipv4_up(struct nw_layer *self, struct pkt *packet)
{
	if (packet->len < sizeof(struct ipv4_header))
		return IP_HEADER_MALFORMED;

	struct ipv4_header *header = (struct ipv4_header *)(packet->data + packet->offset);

	if (header->version_ihl >> 4 != IPV4_V)
		return IP_VERSION_MISMATCH;

	size_t header_len = (header->version_ihl & 0x0F) * 4;
	size_t frame_len = packet->len;
	uint16_t total_len = ntohs(header->total_length);

	if (header_len < sizeof(struct ipv4_header) || total_len > frame_len
	    || total_len < header_len)
		return IP_HEADER_MALFORMED;

	if (calc_ipv4_checksum(header, header_len / 4) != 0)
		return IP_CHECKSUM_ERROR;

	// dscp_ecn ignored

	uint16_t flags_fragment_offset = ntohs(header->flags_fragment_offset);
	bool more_fragments = (flags_fragment_offset >> 13) & 0x1;
	uint16_t offset = flags_fragment_offset & 0x1FFF;
	if (more_fragments || (offset != 0))
		return IP_FRAGMENTATION_NOT_SUPPORTED;

	if (!relevant_destination_ip(header->dest_ip, self, packet->meta.if_index))
		return IP_DEST_NOT_RELEVANT;
	if (martian_source(header->src_ip, header->dest_ip, self, packet->meta.if_index))
		return IP_MARTIAN_SOURCE;

	// limited broadcast for UDP only
	if (memcmp(header->dest_ip, IPV4_BROADCAST_IP, IPV4_ADDR_LEN) == 0
	    && header->protocol != P_UDP)
		return IP_BROADCAST_NOT_UDP;

	memcpy(packet->meta.src_ip, header->src_ip, IPV4_ADDR_LEN);
	memcpy(packet->meta.dest_ip, header->dest_ip, IPV4_ADDR_LEN);
	packet->offset += header_len;
	packet->len = total_len - header_len;
	packet->meta.protocol = header->protocol;
	switch (header->protocol) {
	case P_ICMP:
		return pass_up_to_layer(self, ICMP_NAME, packet);
	case P_TCP:
		return pass_up_to_layer(self, TCP_NAME, packet);
	case P_UDP:
		return pass_up_to_layer(self, UDP_NAME, packet);
	default:
		return IP_HDR_TRANSPORT_PROT_NOT_SUPPORTED;
	};
}

pkt_result send_ipv4_down(struct nw_layer *self, struct pkt *packet)
{
	packet->meta.ethertype = htons(IPV4);

	struct ipv4_context *ipv4_cntxt = (struct ipv4_context *)self->context;
	struct nw_layer *arp_layer = ipv4_cntxt->arp_layer;
	struct arp_context *arp_cntxt = arp_layer->context;
	struct arp_table *arp_tbl = arp_cntxt->arp_table;
	struct routing_table *route_tbl = ipv4_cntxt->routing_table;

	// TCP connections store its own route and copy it to pkt metadata
	// to avoid route lookups for every tcp segment sent out
	if (!packet->meta.route) {
		if (!get_route(route_tbl, packet->meta.dest_ip, &packet->meta.route)) {
			// should relay ICMP Destination Unreachable to UDP or TCP
			return IP_NO_ROUTE_FOUND;
		}
	}

	packet->meta.if_index = packet->meta.route->nw_if_id;
	struct nw_interface *nw_if = &ipv4_cntxt->nw_ifs[packet->meta.if_index];

	// Write header
	struct ipv4_header *header = (struct ipv4_header *)(packet->data + packet->offset);
	write_ipv4_header(header, packet);

	// Prepare offset/length for lower layer (HAS TO HAPPEN BEFORE QUEUING!)
	packet->offset -= sizeof(struct ethernet_header);
	packet->len += sizeof(struct ethernet_header);

	// Loopback!
	if (nw_if->flags & IF_NOARP) {
		memcpy(packet->meta.dest_mac, nw_if->mac_addr, MAC_ADDR_LEN);
		return self->downs[0]->send_down(self->downs[0], packet);
	}

	// Prepare MAC metadata for lower layer
	unsigned char *next_hop = (packet->meta.route->type == ROUTE_VIA)
				      ? (unsigned char *)&packet->meta.route->gateway
				      : packet->meta.dest_ip;

	pthread_mutex_lock(&arp_tbl->lock);
	struct arp_table_node *n = query_arp_table(arp_tbl, next_hop);
	bool send_request = false;
	if (!n) {
		n = insert_incomplete_for_ip(arp_tbl, next_hop, packet->meta.if_index);
		send_request = n != NULL; // if insertion failed, don't send request
	}
	pkt_result r;
	bool send_now = false;
	if (!n)
		r = ARP_TABLE_FULL; // at the moment arp table unbounded, reached on malloc failure
	else if (n->status == ARP_REACHABLE) {
		memcpy(packet->meta.dest_mac, n->mac_addr, MAC_ADDR_LEN); // copy while protected
		send_now = true;
	} else {
		r = add_pkt_to_q(arp_tbl, n, packet);
	}
	if (send_request)
		start_timer(
		    arp_cntxt->timer_mgr, n->retry_timer, ARP_RETRY_MS); // start timer under lock!

	pthread_mutex_unlock(&arp_tbl->lock);

	if (send_request) {
		struct pkt *arp_req_pkt = create_arp_request_for(
		    arp_layer, next_hop, packet->meta.route->nw_if_id);
		if (arp_req_pkt) {
			send_arp_down(arp_layer, arp_req_pkt);
			release_pkt(arp_req_pkt);
		}
	}
	if (send_now)
		r = self->downs[0]->send_down(self->downs[0], packet);
	return r;
}

void write_ipv4_header(struct ipv4_header *header, struct pkt *packet)
{
	header->version_ihl = (IPV4_V << 4) + IPV4_HEADER_NO_OPTIONS_LEN;
	header->dscp_ecn = 0; // could be set by metadata provided by application socket call
	header->total_length = htons(packet->len);
	header->id = 0; // can be 0 since we don't allow fragmentation
	header->flags_fragment_offset = htons(1 << 14); // DO NOT FRAGMENT
	header->ttl = IPV4_TTL_DEFAULT;
	header->protocol = packet->meta.protocol;
	memcpy(header->src_ip, packet->meta.src_ip, IPV4_ADDR_LEN);
	memcpy(header->dest_ip, packet->meta.dest_ip, IPV4_ADDR_LEN);
	header->header_checksum = 0;
	header->header_checksum = calc_ipv4_checksum(header, IPV4_HEADER_NO_OPTIONS_LEN);
}

// RFC 1122 3.2.1.3: drop, silently, a packet whose source can't be a real sender. Answering it
// would send the reply to a broadcast or multicast address, or to ourselves
static bool martian_source(const ipv4_address_t src,
			   const ipv4_address_t dest,
			   struct nw_layer *self,
			   size_t nw_if_indx)
{
	struct ipv4_context *cntx = (struct ipv4_context *)self->context;
	struct nw_interface *nw_if = &cntx->nw_ifs[nw_if_indx];

	// 0/8, never a real sender, except 0.0.0.0 to the limited broadcast
	// address is a host that doesn't know its address yet (a DHCP client)
	if (src[0] == 0)
		return !(src[1] == 0 && src[2] == 0 && src[3] == 0
			 && memcmp(dest, IPV4_BROADCAST_IP, IPV4_ADDR_LEN) == 0);

	// multicast (224/4), reserved (240/4) and the limited broadcast address
	if (src[0] >= 224)
		return true;

	if (nw_if->flags & IF_LOOPBACK)
		return false; // loopback carries our own addresses, as both source and destination

	// from the wire: never one of our own addresses, nor the loopback range (127/8)
	if (is_own_ipv4_addr(cntx->nw_ifs, cntx->if_count, src))
		return true;

	// nor this interface's subnet broadcast address (= the address
	// whose network part matches the interface's and whose host part is all ones)
	// (not on a /31 or /32: no broadcast there)
	uint32_t a, net, mask;
	memcpy(&a, src, IPV4_ADDR_LEN);
	memcpy(&net, nw_if->ipv4_addr, IPV4_ADDR_LEN);
	memcpy(&mask, nw_if->subnet_mask, IPV4_ADDR_LEN);
	return ntohl(mask) < 0xFFFFFFFE && (a & mask) == (net & mask) && (a | mask) == 0xFFFFFFFF;
}

// strong host model, interface only accepts packets addressed to its own ip address
bool relevant_destination_ip(ipv4_address_t dest_ip, struct nw_layer *self, size_t nw_if_indx)
{
	struct ipv4_context *cntx = (struct ipv4_context *)self->context;
	struct nw_interface *nw_if = &cntx->nw_ifs[nw_if_indx];

	if (memcmp(dest_ip, IPV4_BROADCAST_IP, IPV4_ADDR_LEN) == 0
	    || memcmp(dest_ip, &nw_if->ipv4_addr, IPV4_ADDR_LEN) == 0)
		return true;

	// loopback accepts the whole loopback range and any interface's address
	if (nw_if->flags & IF_LOOPBACK)
		return is_own_ipv4_addr(cntx->nw_ifs, cntx->if_count, dest_ip);

	return false;
}
