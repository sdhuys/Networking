#include "syn_cookie.h"
#include "hash.h"
#include "ipv4.h"
#include "nw_layer.h"
#include "pkt.h"
#include "queue.h"
#include "routing_table.h"
#include "socket_manager.h"
#include "tcp.h"
#include "tcp_common_types.h"
#include "tcp_conn_htable.h"
#include "tcp_conn_socket.h"
#include "tcp_listener_socket.h"
#include "tcp_options.h"
#include "tcp_segment.h"
#include "time_now.h"
#include "window_helpers.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <string.h>

#define COOKIE_MSS_VAL_COUNT 4
#define SYN_COOKIE_BLOCK_SHIFT 6  // time in 64-second blocks
#define SYN_COOKIE_VALID_BLOCKS 3 // accepted in its own block and the 2 after (128-192 s)
#define SYN_COOKIE_T_MASK 0x1F	  // the cookie carries 5 bits of the block number

static const uint16_t mss_enc_table[] = {TCP_MSS_DEFAULT_FALLBACK, 1300, 1440, TCP_MSS_MAX};
uint8_t mss_encode(uint16_t mss);
uint16_t mss_decode(uint8_t enc);

static inline uint64_t syn_cookie_block_now(void)
{
	return now_s() >> SYN_COOKIE_BLOCK_SHIFT;
}

uint32_t generate_syn_cookie_iss(struct tcp_ipv4_listener *listener,
				 struct tcp_segment *seg,
				 struct pkt *p)
{
	uint32_t mss = seg->options->mss_present ? seg->options->mss : TCP_MSS_DEFAULT_FALLBACK;
	mss = mss_encode(mss);
	uint8_t mss_sack = (mss << 1) | seg->options->sack_permitted;

	uint64_t block = syn_cookie_block_now();
	uint32_t hash = hash_syncookie(
	    p->meta.dest_ip, p->meta.src_ip, listener->local_port, seg->header->src_port, block);

	// remember when we last sent a cookie (+1: 0 means never)
	// only store when new block, avoid constant writes of same value during SYN floods
	uint64_t stamp = block + 1;
	if (atomic_load_explicit(&listener->last_cookie_block, memory_order_relaxed) != stamp)
		atomic_store_explicit(&listener->last_cookie_block, stamp, memory_order_relaxed);

	uint32_t iss = (uint32_t)(block & SYN_COOKIE_T_MASK);
	iss = (iss << 3) | mss_sack;
	iss = (iss << 24) | hash;
	return iss;
}

bool syn_cookie_can_encode_mss(uint16_t mss)
{
	return mss >= mss_enc_table[0];
}

uint8_t mss_encode(uint16_t mss)
{
	for (int i = COOKIE_MSS_VAL_COUNT - 1; i >= 0; i--) {
		if (mss >= mss_enc_table[i])
			return i;
	}
	return 0;
}

uint16_t mss_decode(uint8_t enc)
{
	if (enc >= COOKIE_MSS_VAL_COUNT)
		enc = COOKIE_MSS_VAL_COUNT - 1;
	return mss_enc_table[enc];
}

pkt_result syn_cookie_check_ack(struct tcp_ipv4_listener *listener,
				struct tcp_segment *seg,
				struct pkt *p)
{
	if (q_full(listener->ready_q))
		return TCP_LSTNR_READY_Q_FULL;

	uint32_t seg_ack = ntohl(seg->header->ack_num);
	uint32_t cookie = seg_ack - 1;
	// top 5 bits: t
	// middle 3 bits: 2 bits encoded MSS, 1 bit sack_permitted
	// bottom 24 bits: hash
	uint32_t received_t_bits = (cookie >> 27);
	uint32_t received_mss_idx_sack = (cookie >> 24) & 7;
	uint32_t received_hash = cookie & 0x00FFFFFF;

	// current time in 64-second resolution.
	uint64_t now_t_full = syn_cookie_block_now();
	// 5 bit encoding, as carried in the cookie
	uint8_t now_t_bits = (uint8_t)(now_t_full & SYN_COOKIE_T_MASK);

	// how many 64-second blocks have passed since the cookie was sent
	// the 5 bits wrap every 32 blocks; an older cookie rebuilds the wrong block and fails the
	// hash
	uint8_t delta_t = (now_t_bits - received_t_bits) & SYN_COOKIE_T_MASK;

	if (delta_t >= SYN_COOKIE_VALID_BLOCKS)
		return TCP_SYN_COOKIE_EXPIRED;

	// reconstruct the original full timestamp used during generation.
	uint64_t original_t_full = now_t_full - delta_t;

	uint32_t expected_hash = hash_syncookie(p->meta.dest_ip,
						p->meta.src_ip,
						listener->local_port,
						seg->header->src_port,
						original_t_full);

	if (received_hash != expected_hash)
		return TCP_SYN_COOKIE_INVALID;

	uint32_t mss = mss_decode(received_mss_idx_sack >> 1);
	bool sack_permitted = received_mss_idx_sack & 1;

	struct tcp_conn_id id = {.loc_port = listener->local_port,
				 .extern_port = ntohs(seg->header->src_port)};
	memcpy(id.extern_addr, p->meta.src_ip, IPV4_ADDR_LEN);
	memcpy(id.loc_addr, p->meta.dest_ip, IPV4_ADDR_LEN);
	struct tcp_context *ctx = (struct tcp_context *)listener->tcp_layer->context;
	struct route *route;
	get_route(ctx->routing_tbl, id.extern_addr, &route); // set to NULL if no route

	struct tcp_ipv4_conn *conn = create_init_tcp_connection(&id, listener->tcp_layer, route);
	if (!conn)
		return SYN_COOKIE_OUT_OF_MEMORY;
	conn->nagle = atomic_load(&listener->nagle);
	tcp_retain_conn(conn);

	// negotiated options
	conn->sack_enabled = sack_permitted;

	// lost options/features
	conn->ece_enabled = 0;
	conn->ts_enabled = false;
	conn->rcv_buffer.rcv_wscale = 0;
	conn->snd_buffer.snd_wscale = 0;

	struct tcp_context *cntx = (struct tcp_context *)(listener->tcp_layer->context);

	// rcv_mss already set by create_init_tcp_connection
	// cookie MSS is always >= 536, and cookie connections never use timestamps
	conn->snd_mss = tcp_effective_snd_mss(true, mss, conn->rcv_mss, false);
	conn->snd_buffer.cwnd = TCP_INIT_CWND_MSS_MULT * conn->snd_mss;

	conn->iss = cookie;
	conn->irs = ntohl(seg->header->seq_num) - 1; // -1 to account for original SYN
	tcp_init_rcv_nxt(conn, conn->irs); // account for original SYN, if seg carries data
					   // process_tcp_segment will move rcv_nxt along
	conn->rcv_buffer.rcv_wnd = calc_rcv_wnd_sws(conn);
	conn->snd_buffer.snd_nxt = cookie + 1;
	conn->snd_buffer.snd_una = cookie + 1;
	assert(conn->snd_buffer.snd_wscale == 0); // window scaling disabled on cookie connections
	tcp_init_snd_wnd(conn, seg, seg_ack);
	conn->state = ESTABLISHED;

	if (!add_to_tcp_conn_hashtable(cntx->socket_manager->tcp_ipv4_conn_htable, conn)) {
		tcp_transition_to_state(conn, CLOSED);
		tcp_release_conn(conn);
		return TCP_CONN_HTABLE_ADD_FAILED;
	}

	// room was checked at the top: the listener closed since
	if (!push_q(listener->ready_q, &conn->q_node)) {
		abort_tcp_conn(conn, true);
		tcp_release_conn(conn);
		return TCP_LSTNR_READY_Q_FULL_ABORT_CONN;
	}

	if (seg_seq_len(seg) > 0) {
		struct tcp_deferred_work d = {0};
		pthread_mutex_lock(&conn->lock);
		process_tcp_segment(p, seg, conn, &d);
		pthread_mutex_unlock(&conn->lock);
		tcp_execute_deffered_work(conn, &d);
	}

	tcp_release_conn(conn);
	return SYN_COOKIE_CONN_CREATED;
}

// true if this listener sent a cookie recent enough to still be valid.
bool syn_cookie_recently_sent(struct tcp_ipv4_listener *listener)
{
	uint64_t stamp = atomic_load_explicit(&listener->last_cookie_block, memory_order_relaxed);
	if (stamp == 0)
		return false;
	// full block numbers: no wraparound, unlike the 5 bits inside a cookie
	return syn_cookie_block_now() - (stamp - 1) < SYN_COOKIE_VALID_BLOCKS;
}
