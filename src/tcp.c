#include "tcp.h"
#include "buffer_pool.h"
#include "checksum.h"
#include "ipv4.h"
#include "layer_router.h"
#include "log.h"
#include "nw_layer.h"
#include "pkt.h"
#include "pkt_result.h"
#include "queue.h"
#ifdef STACK_FAULT_INJECTION
#include "fault_inject.h"
#endif
#include "routing_table.h"
#include "socket_manager.h"
#include "syn_cookie.h"
#include "tcp_common_types.h"
#include "tcp_conn_htable.h"
#include "tcp_conn_socket.h"
#include "tcp_listener_htable.h"
#include "tcp_listener_socket.h"
#include "tcp_options.h"
#include "tcp_segment.h"
#include "time_now.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

pkt_result send_tcp_down(struct nw_layer *self, struct pkt *packet)
{
#ifdef STACK_FAULT_INJECTION
	if (fault_drop_tx()) {
		LOG_DEBUG("tcp", "fault injection: dropped seq=%u", packet->meta.tcp_seq);
		return SENT;
	}
#endif

	struct tcp_header_no_options *header = (struct tcp_header_no_options *)(packet->data
										+ packet->offset);

	// write timestamp here so we don't include time packet was in TX queue
	// still incorrectly times ARP resolution time (write value at ETH layer?)
	if (packet->meta.tcp_options.ts_present) {
		packet->meta.tcp_options.tsval = now_ms_32();
	}

	if (packet->meta.tcp_options.length > 0) {
		unsigned char *opt_buff = (unsigned char *)(header) + sizeof(*header);
		tcp_serialize_options(opt_buff, &packet->meta.tcp_options);
	}

	header->dest_port = htons(packet->meta.dest_port);
	header->src_port = htons(packet->meta.src_port);
	header->seq_num = htonl(packet->meta.tcp_seq);
	header->ack_num = htonl(packet->meta.tcp_ack);
	header->window = htons(packet->meta.rcv_window);
	header->flags = packet->meta.tcp_flags;
	header->data_offset = ((sizeof(*header) + packet->meta.tcp_options.length) / 4) << 4;
	header->checksum = 0;
	header->checksum = htons(calc_tcp_checksum(packet));

	packet->offset -= sizeof(struct ipv4_header);
	packet->len += sizeof(struct ipv4_header);

	return self->downs[0]->send_down(self->downs[0], packet);
}

pkt_result receive_tcp_up(struct nw_layer *self, struct pkt *packet)
{
	if (packet->len < sizeof(struct tcp_header_no_options))
		return TCP_HEADER_MALFORMED;

	struct tcp_header_no_options *header = (struct tcp_header_no_options *)(packet->data
										+ packet->offset);

	size_t tcp_header_len = (header->data_offset >> 4) * 4; // in bytes
	if (tcp_header_len < sizeof(struct tcp_header_no_options) || tcp_header_len > packet->len)
		return TCP_HEADER_MALFORMED;

	if (bogus_flags_any(header->flags))
		return TCP_BOGUS_FLAGS;

	if (calc_tcp_checksum(packet) != 0)
		return TCP_CHECKSUM_ERROR;

	size_t options_len = tcp_header_len - sizeof(struct tcp_header_no_options);
	unsigned char *options_start = packet->data + packet->offset
				       + sizeof(struct tcp_header_no_options);
	struct tcp_options options;

	bool valid_options = parse_tcp_options(options_start, options_len, &options);
	if (!valid_options)
		return TCP_OPTIONS_MALFORMED;

	struct tcp_context *context = (struct tcp_context *)self->context;
	struct socket_manager *mgr = context->socket_manager;
	packet->meta.dest_port = ntohs(header->dest_port);
	packet->meta.src_port = ntohs(header->src_port);
	packet->offset += tcp_header_len;
	packet->len -= tcp_header_len;

	struct tcp_segment seg = {.header = header,
				  .options = &options,
				  .options_len = options_len,
				  .payload = packet->data + packet->offset,
				  .payload_len = packet->len};

	struct tcp_conn_id id = {.extern_port = packet->meta.src_port,
				 .loc_port = packet->meta.dest_port};
	memcpy(id.extern_addr, packet->meta.src_ip, IPV4_ADDR_LEN);
	memcpy(id.loc_addr, packet->meta.dest_ip, IPV4_ADDR_LEN);

	// query established connections (including half-opens)
	struct tcp_ipv4_conn *conn = query_tcp_conn_hashtable(mgr->tcp_ipv4_conn_htable, &id);
	// if not established, try time_wait connections
	if (conn == NULL)
		conn = query_tcp_conn_hashtable(mgr->tcp_ipv4_conn_time_wait_htable, &id);

	if (conn != NULL) {
		pthread_mutex_lock(&conn->lock);
		struct tcp_deferred_work d = {0};
		pkt_result r = process_tcp_segment(packet, &seg, conn, &d);
		pthread_mutex_unlock(&conn->lock);
		tcp_execute_deffered_work(conn, &d);
		release_tcp_conn(conn);
		return r;
	}

	// if neither, find listener
	struct tcp_ipv4_listener *lstnr = query_tcp_listener_hashtable(
	    mgr->tcp_ipv4_listener_htable, packet->meta.dest_port, packet->meta.dest_ip);

	if (lstnr != NULL) {
		// NO TCP_CONNECTION_SOCKET OBJECT EXISTS YET:
		// if proper SYN without ACK, open new connection
		// can include ECE, CWR
		if ((header->flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
			if (q_full(lstnr->ready_q)) {
				release_tcp_listener(lstnr);
				return TCP_LSTNR_READY_Q_FULL;
			}

			// syn cookie open
			if (lstnr->half_open_count >= lstnr->half_open_limit) {
				pkt_result r = tcp_fast_reply_syn_cookie(lstnr, packet, &seg);
				if (r == SENT) {
					release_tcp_listener(lstnr);
					return SYN_COOKIE_SENT;
				}
				release_tcp_listener(lstnr);
				return r;
			}
			// regular open
			pkt_result r = tcp_server_open_new_connection(lstnr, packet, &seg);
			release_tcp_listener(lstnr);
			return r;
		}

		// if ACK, check for valid SYN cookie
		if ((header->flags & TCP_ACK) && !(header->flags & TCP_RST)
		    && syn_cookie_recently_sent(lstnr)) {
			pkt_result r = syn_cookie_check_ack(lstnr, &seg, packet);
			release_tcp_listener(lstnr);
			// RST only for a bad cookie
			// for internal failures simply drop (queue full, out of memory, hashtable):
			// peer can retransmits while cookie still valid
			if (r == TCP_SYN_COOKIE_EXPIRED || r == TCP_SYN_COOKIE_INVALID) {
				tcp_build_rst_reply(packet, &seg);
				self->send_down(self, packet);
			}
			return r;
		}

		if (!(header->flags & TCP_ACK)) {
			release_tcp_listener(lstnr);
			return TCP_LSTNR_SEG_DROPPED;
		}
		release_tcp_listener(lstnr); // falling through to the RST below
	}

	// no connection, not a listener SYN, nor RST
	if ((header->flags & TCP_RST) == 0) {
		tcp_build_rst_reply(packet, &seg);
		self->send_down(self, packet);
	}
	return TCP_NO_CONNECTION;
}

// fast SYN ACK reply bypassing send buffer
pkt_result tcp_fast_reply_syn_cookie(struct tcp_ipv4_listener *listener,
				     struct pkt *packet,
				     struct tcp_segment *seg)
{
	if (seg->options->mss_present && !syn_cookie_can_encode_mss(seg->options->mss))
		return COOKIE_CANNOT_ENCODE_MSS;

	struct nw_layer *tcp = listener->tcp_layer;
	packet->meta.tcp_seq = generate_syn_cookie_iss(listener, seg, packet);
	uint32_t incoming_seq = ntohl(seg->header->seq_num);

	init_reply_packet_from_incoming(packet, seg);
	packet->meta.tcp_flags = TCP_SYN | TCP_ACK;
	packet->meta.tcp_ack = incoming_seq + 1; // drop data in SYN, peer will resend
	packet->meta.rcv_window = 0xFFFF;

	// options: MSS and SACK encoded in cookie, can be used
	packet->meta.tcp_options.mss_present = true;
	struct routing_table *table = ((struct tcp_context *)(tcp->context))->routing_tbl;
	if (!get_route(table, packet->meta.dest_ip, &packet->meta.route))
		return SYN_COOKIE_UNROUTABLE;
	packet->meta.tcp_options.mss = tcp_calc_rcv_mss(packet->meta.route);

	packet->meta.tcp_options.sack_permitted = seg->options->sack_permitted;

	// wscale and timestamps lost
	packet->meta.tcp_options.wscale_present = false;
	packet->meta.tcp_options.ts_present = false;

	packet->len = sizeof(*seg->header) + calc_tcp_options_len(&packet->meta.tcp_options);
	packet->offset = PKT_SIZE - packet->len;
	LOG_DEBUG("tcp",
		  "listen queue full on port %u, SYN cookie to " IPV4_FMT ":%u",
		  packet->meta.src_port,
		  IPV4_ARGS(packet->meta.dest_ip),
		  packet->meta.dest_port);
	return tcp->send_down(tcp, packet);
}

// fast send RST reply bypassing send buffer
void tcp_build_rst_reply(struct pkt *packet, struct tcp_segment *seg)
{
	uint32_t incoming_seq = ntohl(seg->header->seq_num);
	uint32_t incoming_ack = ntohl(seg->header->ack_num);

	init_reply_packet_from_incoming(packet, seg);

	packet->len = sizeof(*seg->header);
	packet->offset = PKT_SIZE - sizeof(*seg->header);

	if (seg->header->flags & TCP_ACK) {
		packet->meta.tcp_flags = TCP_RST;
		packet->meta.tcp_seq = incoming_ack;
		packet->meta.tcp_ack = 0;
	} else {
		packet->meta.tcp_flags = TCP_RST | TCP_ACK;
		packet->meta.tcp_seq = 0;
		packet->meta.tcp_ack = incoming_seq + seg_seq_len(seg);
	}
}

// recycle incoming packet
void init_reply_packet_from_incoming(struct pkt *pkt, const struct tcp_segment *seg)
{
	pkt->meta.dest_port = ntohs(seg->header->src_port);
	pkt->meta.src_port = ntohs(seg->header->dest_port);

	ipv4_address_t tmp;
	memcpy(tmp, pkt->meta.dest_ip, IPV4_ADDR_LEN);
	memcpy(pkt->meta.dest_ip, pkt->meta.src_ip, IPV4_ADDR_LEN);
	memcpy(pkt->meta.src_ip, tmp, IPV4_ADDR_LEN);
}

// nonsonsical combinations regardsless of listener or connection state
bool bogus_flags_any(uint16_t flags)
{
	if (flags == 0)
		return true;

	if ((flags & TCP_SYN) == 0)
		return false;
	if ((flags & TCP_FIN) != 0)
		return true;
	if ((flags & TCP_RST) != 0)
		return true;
	return false;
}

// assuming:
// - packet->len is tcp header + payload length
// - packet->data + packet->offset is tcp header start
uint16_t calc_tcp_checksum(struct pkt *packet)
{
	struct ipv4_pseudo_header pseudo_h = {
	    .len = htons(packet->len), .padding = 0, .protocol = P_TCP};
	memcpy(pseudo_h.dest_ip, packet->meta.dest_ip, IPV4_ADDR_LEN);
	memcpy(pseudo_h.src_ip, packet->meta.src_ip, IPV4_ADDR_LEN);

	struct checksum_chunk chunks[2] = {
	    {.data = &pseudo_h, .len = sizeof(pseudo_h)},
	    {.data = packet->data + packet->offset, .len = packet->len}};

	return calc_checksum(chunks, 2);
}