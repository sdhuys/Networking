#include "tcp_conn_socket.h"
#include "buffer_pool.h"
#include "container_of.h"
#include "ethernet.h"
#include "ipv4.h"
#include "log.h"
#include "nw_layer.h"
#include "pkt.h"
#include "routing_table.h"
#include "send_request.h"
#include "socket_manager.h"
#include "stack.h"
#include "tcp.h"
#include "tcp_conn_htable.h"
#include "tcp_listener_socket.h"
#include "tcp_loss_recovery.h"
#include "tcp_options.h"
#include "tcp_segment.h"
#include "time_now.h"
#include "timer.h"
#include "window_helpers.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

// one full-sized segment plus the IPv4 and Ethernet headers added below TCP must fit in a pkt
// buffer
_Static_assert(TCP_MSS_MAX + sizeof(struct tcp_header_no_options) + sizeof(struct ipv4_header)
		       + sizeof(struct ethernet_header)
		   <= PKT_SIZE,
	       "TCP_MSS_MAX does not fit in a packet buffer");
_Static_assert(TCP_MIN_SND_MSS > TCP_OP_TS_LEN, "TCP_MIN_SND_MSS must leave room for payload");

const struct socket_ops tcp_conn_ops = {.is_snd_queued = tcp_is_snd_queued,
					.set_snd_queued = tcp_set_snd_queued,
					.retain = tcp_retain_conn,
					.release = tcp_release_conn,
					.write_to_snd_buffer = tcp_write_to_snd_buff,
					.read_rcv_buffer = tcp_read_from_rcv_buff,
					.unlock = tcp_unlock_conn,
					.lock = tcp_lock_conn,
					.try_get_pkt = tcp_try_get_pkt,
					.send_pkt = tcp_send_packet,
					.close = tcp_close_conn,
					.accept = NULL,
					.end_snd = tcp_end_snd,
					.set_nagle = tcp_conn_set_nagle,
					.bind = NULL,
					.listen = NULL,
					.connect = NULL};

// "local:port > remote:port", for log lines
#define CONN_FMT IPV4_FMT ":%u > " IPV4_FMT ":%u"
#define CONN_ARGS(c)                                                                               \
	IPV4_ARGS((c)->local_addr), (c)->local_port, IPV4_ARGS((c)->extern_addr), (c)->extern_port

static const char *tcp_state_name(tcp_connection_state s)
{
	switch (s) {
	case CLOSED:
		return "CLOSED";
	case SYN_SENT:
		return "SYN_SENT";
	case SYN_RECEIVED:
		return "SYN_RECEIVED";
	case ESTABLISHED:
		return "ESTABLISHED";
	case CLOSE_WAIT:
		return "CLOSE_WAIT";
	case FIN_WAIT_1:
		return "FIN_WAIT_1";
	case FIN_WAIT_2:
		return "FIN_WAIT_2";
	case CLOSING:
		return "CLOSING";
	case LAST_ACK:
		return "LAST_ACK";
	case TIME_WAIT:
		return "TIME_WAIT";
	}
	return "?";
}

static inline bool tcp_state_accepts_data(tcp_connection_state s)
{
	return s == ESTABLISHED || s == FIN_WAIT_1 || s == FIN_WAIT_2;
}

// marks the connection aborted and wakes every blocked reader and writer.
// each broadcast is made while holding conn->lock => a waiter checks aborted flag under
// same lock and keeps holding it until pthread_cond_wait() releases it, so it either
// sees the flag, or is already waiting when the broadcast arrives => no wakeup can be lost.
static void tcp_flag_conn_aborted(struct tcp_ipv4_conn *conn)
{
	conn->aborted = true;
	if (!conn->err)
		conn->err = ECONNABORTED; // no reason recorded: aborted on our side

	pthread_cond_broadcast(&conn->snd_buffer.cond);
	pthread_cond_broadcast(&conn->rcv_buffer.cond);
}

// Abort and tell the peer: a RST|ACK in p (NULL: abort without one), sent after unlocking.
// seq: what the peer expects next from us, so it accepts the RST
static void tcp_reset_conn_locked(struct tcp_ipv4_conn *conn,
				  struct pkt *p,
				  uint32_t seq,
				  struct tcp_deferred_work *d)
{
	if (p) {
		write_pkt_tcp_general_metadata(conn, p);
		p->meta.tcp_seq = seq;
		p->meta.tcp_flags = TCP_RST | TCP_ACK;
		p->len = sizeof(struct tcp_header_no_options)
			 + calc_tcp_options_len(&p->meta.tcp_options);
		p->offset = PKT_SIZE - p->len;
		d->pkt_snd_now = p;
		retain_pkt(p); // d->pkt_snd_now's reference, released upon execution
	}
	conn->ack_pending = false;
	tcp_flag_conn_aborted(conn);
	tcp_set_state_locked(conn, CLOSED, d);
}

int tcp_conn_error_locked(struct tcp_ipv4_conn *conn)
{
	if (conn->user_closed)
		return -EBADF;
	return conn->err ? -conn->err : -ECONNABORTED;
}

// send_rst: true for aborts the peer doesn't know about (queued when the listener closes, fd closed
// before connect() returned), RST|ACK with SEQ = SND.NXT. false for aborts the peer caused or can't
// hear (its RST, timeouts). A connection already CLOSED gets none; pool empty: abort without one
void abort_tcp_conn(struct tcp_ipv4_conn *conn, bool send_rst)
{
	struct tcp_deferred_work d = {0};
	struct pkt *p = NULL;

	pthread_mutex_lock(&conn->lock);
	if (send_rst && tcp_conn_alive(conn))
		p = allocate_pkt();
	tcp_reset_conn_locked(conn, p, conn->snd_buffer.snd_nxt, &d);
	pthread_mutex_unlock(&conn->lock);

	if (p)
		release_pkt(p); // allocation ref; the RST holds its own
	tcp_execute_deffered_work(conn, &d);
}

// Resends our SYN / SYN-ACK right away, without going through the RTO: no backoff,
// no cwnd collapse, and it doesn't count as a timeout.
static void tcp_resend_syn_deferred(struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	// everything outstanding (the SYN) counts as lost: the TX path resends from snd_una
	sb->recover = sb->snd_nxt;
	sb->rxt_nxt = sb->snd_una;
	d->notify_TX_snd = true;
}

// never use for TIME_WAIT TIMER
static bool tcp_arm_data_timer(struct tcp_ipv4_conn *conn, struct timer *t, uint64_t delay_ms)
{
	if (conn->data_timers_cancelled)
		return false;
	struct timer_manager *t_mgr = ((struct tcp_context *)conn->tcp_layer->context)->timer_mgr;
	return start_timer(t_mgr, t, delay_ms);
}

// never use for TIME_WAIT TIMER
static bool arm_tcp_data_timer_if_idle(struct tcp_ipv4_conn *conn,
				       struct timer *t,
				       uint64_t delay_ms)
{
	if (conn->data_timers_cancelled)
		return false;
	struct timer_manager *t_mgr = ((struct tcp_context *)conn->tcp_layer->context)->timer_mgr;
	return start_timer_if_idle(t_mgr, t, delay_ms);
}

static void tcp_negotiate_wscale(struct tcp_ipv4_conn *conn, const struct tcp_options *opt)
{
	if (conn->wscale_enabled && opt->wscale_present) {
		conn->snd_buffer.snd_wscale = opt->wscale; // already clamped to 14 by the parser
	} else {
		conn->wscale_enabled = false;
		conn->snd_buffer.snd_wscale = 0;
		conn->rcv_buffer.rcv_wscale = 0;
	}
}

// handshake: first window, no earlier update to compare with
void tcp_init_snd_wnd(struct tcp_ipv4_conn *conn, struct tcp_segment *seg, uint32_t snd_wnd_upd_ack)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	sb->snd_wnd = tcp_seg_wnd_bytes(seg, sb->snd_wscale);
	sb->max_snd_wnd = sb->snd_wnd;
	sb->snd_wnd_upd_seq = ntohl(seg->header->seq_num);
	sb->snd_wnd_upd_ack = snd_wnd_upd_ack;
}

// only a segment at least as new as the last update may change the window.
// caller has checked snd_una <= ack <= snd_nxt
static void tcp_update_snd_wnd(struct tcp_ipv4_conn *conn, struct tcp_segment *seg)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	uint32_t seq = ntohl(seg->header->seq_num);
	uint32_t ack = ntohl(seg->header->ack_num);
	if (tcp_seq_before(sb->snd_wnd_upd_seq, seq)
	    || (sb->snd_wnd_upd_seq == seq && tcp_seq_before_eq(sb->snd_wnd_upd_ack, ack))) {
		sb->snd_wnd = tcp_seg_wnd_bytes(seg, sb->snd_wscale);
		if (sb->snd_wnd > sb->max_snd_wnd)
			sb->max_snd_wnd = sb->snd_wnd;
		sb->snd_wnd_upd_seq = seq;
		sb->snd_wnd_upd_ack = ack;
	}
}

static bool tcp_seg_acceptable(uint32_t seq, uint32_t len, uint32_t rcv_nxt, uint32_t wnd)
{
	if (len == 0)
		return wnd == 0
			   ? seq == rcv_nxt
			   : tcp_seq_after_eq(seq, rcv_nxt) && tcp_seq_before(seq, rcv_nxt + wnd);
	if (wnd == 0)
		return false;
	uint32_t end = seq + len - 1;
	return (tcp_seq_after_eq(seq, rcv_nxt) && tcp_seq_before(seq, rcv_nxt + wnd))
	       || (tcp_seq_after_eq(end, rcv_nxt) && tcp_seq_before(end, rcv_nxt + wnd));
}

static bool tcp_send_ratelimited_ack(struct pkt *p,
				     struct tcp_ipv4_conn *conn,
				     struct tcp_deferred_work *out_d,
				     bool exempt)
{
	// rare case where final ACK to close connection arrived while we had zero window
	// OR connection was already marked closed but deferred unhashing didn't happen yet
	// => no ACK should go out
	if (!tcp_conn_alive(conn))
		return false;

	uint64_t now = now_ms();
	if (exempt || now - conn->last_oow_ack_ms >= TCP_OOW_ACK_RATELIMIT_MS) {
		tcp_create_ack_reply(p, conn, out_d);
		conn->last_oow_ack_ms = now;
		return true;
	}
	return false;
}

// RFC 6298 2.2/2.3: fold one RTT sample (ms) into SRTT and RTTVAR, and set the RTO from them.
// (rto callbacks don't touch srtt nor rttvar, so new sample undoes exponential backoff
// automatically)
static void tcp_rtt_sample(struct tcp_ipv4_conn *conn, uint32_t r)
{
	if (r > TCP_MAX_RTO_MS)
		r = TCP_MAX_RTO_MS;

	// first RTT calculation
	if (!conn->rtt_measured) {
		conn->srtt8 = r << 3;	// SRTT = R
		conn->rttvar4 = r << 1; // RTTVAR = R/2, times 4
		conn->rtt_measured = true;
	} else {
		// err against the old SRTT, so RTTVAR uses the prediction from before this sample
		int32_t err = (int32_t)r - (int32_t)(conn->srtt8 >> 3); // both well below 2^31
		conn->srtt8 += err;					// SRTT += err/8
		if (err < 0)
			err = -err;
		conn->rttvar4 += err - (conn->rttvar4 >> 2); // RTTVAR += (|err| - RTTVAR)/4
	}

	// RTO = SRTT + max(G, 4*RTTVAR), G = 1 ms clock granularity; rttvar4 is already 4*RTTVAR
	uint32_t margin = conn->rttvar4 > 1 ? conn->rttvar4 : 1;
	uint32_t rto = (conn->srtt8 >> 3) + margin;
	if (rto < TCP_MIN_RTO_MS)
		rto = TCP_MIN_RTO_MS;
	if (rto > TCP_MAX_RTO_MS)
		rto = TCP_MAX_RTO_MS;
	conn->rto_interval = rto;
}

// takes an RTT sample from an ACK of new data, if there is a valid one
// else RTO remains unchanged
static void tcp_rtt_on_new_ack(struct tcp_ipv4_conn *conn,
			       struct tcp_segment *seg,
			       uint32_t seg_ack)
{
	uint32_t now = now_ms_32();
	bool timed_covered = conn->rtt_timing
			     && tcp_seq_after(
				 seg_ack,
				 conn->rtt_seq); // can only be true if timestamps are disabled
	// no timestamps -> calculate RTO based on timed segment once the ACK covers it
	if (timed_covered) {
		conn->rtt_timing = false;
		tcp_rtt_sample(conn, now - conn->rtt_start_ms);
		// with timestamp -> calculate RTO based TSecr
	} else if (conn->ts_enabled && seg->options->ts_present) {
		uint32_t tsecr = seg->options->tsecr;
		if (tsecr != 0 && tcp_seq_before_eq(tsecr, now) && now - tsecr <= TCP_MAX_RTO_MS)
			tcp_rtt_sample(conn, now - tsecr);
	}
}

static pkt_result tcp_process_ack(struct pkt *p,
				  struct tcp_segment *seg,
				  struct tcp_ipv4_conn *conn,
				  struct tcp_deferred_work *out_d,
				  bool count_dupacks)
{
	uint32_t seg_ack = ntohl(seg->header->ack_num);
	uint16_t flags = seg->header->flags;
	uint32_t snd_next = conn->snd_buffer.snd_nxt;
	uint32_t snd_una = conn->snd_buffer.snd_una;
	size_t s_len = seg_seq_len(seg);
	struct tcp_context *ctx = (struct tcp_context *)conn->tcp_layer->context;
	struct timer_manager *tmgr = ctx->timer_mgr;

	// RFC 5961 5.2: an ACK further below SND.UNA than the largest window the peer ever
	// offered is very unlikely from the peer. Most likely a blind attacker guessing an
	// in-window sequence number: challenge ACK, and the caller drops the whole segment, data
	// and FIN included
	if (tcp_seq_before(seg_ack, snd_una - conn->snd_buffer.max_snd_wnd))
		return tcp_send_ratelimited_ack(p, conn, out_d, false)
			   ? TCP_ACK_TOO_OLD
			   : TCP_CHALLENGE_ACK_SUPPRESSED;

	bool valid_new_ack = tcp_seq_after(seg_ack, snd_una)
			     && tcp_seq_before_eq(seg_ack, snd_next);
	bool dupe_ack = (seg_ack == snd_una);

	if (valid_new_ack || dupe_ack) {
		struct byte_snd_buffer *sb = &conn->snd_buffer;
		uint32_t prev_peer_wnd = sb->snd_wnd;
		tcp_update_snd_wnd(conn, seg);

		// peer is alive: any ACK answers our window probes and retransmissions
		// new data acked means our retransmissions got through
		conn->zwp_unanswered = 0;
		conn->rto_unanswered = 0;
		if (valid_new_ack)
			conn->rto_timeouts = 0;

		// a larger window may let waiting data out
		bool window_grew = sb->snd_wnd > prev_peer_wnd;

		switch (conn->state) {
		case SYN_SENT:
			if (valid_new_ack && (seg_ack == conn->iss + 1)) {
				conn->snd_buffer.snd_una = seg_ack;
				// the SYN is the only control byte queued (see ctrl_count)
				assert(sb->ctrl_count == 1 && sb->ctrl[0].flags == TCP_SYN);
				conn->snd_buffer.ctrl_count--;
				if (flags & TCP_SYN)
					tcp_set_state_locked(conn, ESTABLISHED, out_d);
			}
			break;

		case SYN_RECEIVED:
			if (valid_new_ack) {
				// if ready q full drop whole segment and stay in
				// SYN_RECEIVED try again after SYN-ACK retransmission's new
				// ACK reply
				if (conn->lstnr && q_full(conn->lstnr->ready_q))
					return TCP_LSTNR_READY_Q_FULL;
				tcp_set_state_locked(conn, ESTABLISHED, out_d);
				conn->snd_buffer.snd_una = seg_ack;
				// the SYN is the only control byte queued (see ctrl_count)
				assert(sb->ctrl_count == 1 && sb->ctrl[0].flags == TCP_SYN);
				conn->snd_buffer.ctrl_count--;
			}
			break;

		default:
			if (valid_new_ack) {
				uint32_t old_una = sb->snd_una;
				uint32_t data_ackd = seg_ack - old_una;

				// is our FIN acked? Decided from the FIN entry itself,
				// never from the state, so the byte accounting is right in
				// any state
				bool fin_acked = false;
				for (uint8_t i = 0; i < sb->ctrl_count; i++) {
					if (sb->ctrl[i].flags == TCP_FIN
					    && tcp_seq_after(seg_ack, sb->ctrl[i].seq)) {
						fin_acked = true;
						data_ackd--;
						assert(i == sb->ctrl_count - 1);
						sb->ctrl_count--;
						break;
					}
				}
				// update snd_una and head
				update_snd_nxt_head(sb, seg_ack, data_ackd);

				if (fin_acked) {
					switch (conn->state) {
					case FIN_WAIT_1: // waiting for the peer's FIN
						tcp_set_state_locked(conn, FIN_WAIT_2, out_d);
						break;
					case CLOSING: // both FINs sent and acked
						tcp_set_state_locked(conn, TIME_WAIT, out_d);
						break;
					case LAST_ACK: // peer's FIN came first, we're done
						tcp_set_state_locked(conn, CLOSED, out_d);
						break;
					default: // unreachable: tcp_end_snd changes state
						 // before sending out FIN
						break;
					}
				}

				// cwnd growth
				uint32_t mss = conn->snd_mss;
				switch (sb->c_state) {
				case CONG_AVOIDANCE:
					// byte counting (RFC 3465, RFC 5681 3.1) => one MSS per
					// cwnd's worth of acked bytes = one MSS per round trip
					// (assuming we send full cwnd, if less cwnd will correctly
					// grow slower), however the peer splits its ACKs.
					// any excess carries over
					sb->ca_bytes_acked += data_ackd;
					if (sb->ca_bytes_acked >= sb->cwnd) {
						sb->ca_bytes_acked -= sb->cwnd;
						sb->cwnd += mss;
					}
					break;
				case SLOW_START:
					// at most 2 MSS per ACK (RFC 3465, L = 2)
					sb->cwnd += data_ackd > 2 * mss ? 2 * mss : data_ackd;
					if (sb->cwnd >= sb->ssthresh) {
						sb->c_state = CONG_AVOIDANCE;
						sb->ca_bytes_acked = 0;
					}
					break;
				case FAST_RECOVERY:
					if (tcp_seq_before(seg_ack, sb->recover)) {
						// partial ACK: more holes to recover.
						// withouth SACK no pipe accounting for cwnd =>
						// (over)deflate by what this ACK covered + add back
						// one MSS for the retransmitted segment (it didn't
						// inflate the cwnd)(RFC 6582 3.2, step 3)
						if (!conn->sack_enabled) {
							sb->cwnd = sb->cwnd > data_ackd
								       ? sb->cwnd - data_ackd
								       : 0;
							if (data_ackd >= mss)
								sb->cwnd += mss;
							if (sb->cwnd < mss)
								sb->cwnd = mss;
						}
						break;
					}
					// full ACK: recovery is over. min() so that little data in
					// flight doesn't let ssthresh go out in one burst; below
					// ssthresh, slow start ramps up paced by ACKs (RFC 6582)
					{
						uint32_t flight = sb->snd_nxt - sb->snd_una;
						uint32_t one_more_seg =
						    (flight > mss ? flight : mss)
						    + mss; // cwnd that allows one new segment now
						sb->cwnd = sb->ssthresh < one_more_seg
							       ? sb->ssthresh
							       : one_more_seg;
					}
					sb->c_state = sb->cwnd < sb->ssthresh ? SLOW_START
									      : CONG_AVOIDANCE;
					sb->ca_bytes_acked = 0;
				}
				conn->dup_ack_cnt = 0;

				// remove SACK blocks that are overtaken by
				// progressed snd_una
				if (sb->sack_blocks_count > 0) {
					size_t overtaken_sacks = bin_search_seq_after_eq_indx(
					    sb->snd_una, sb->sack_blocks, sb->sack_blocks_count);

					if (overtaken_sacks < sb->sack_blocks_count
					    && sb->sack_blocks[overtaken_sacks].start_seq
						   == sb->snd_una)
						overtaken_sacks++;

					if (overtaken_sacks > 0) {
						memmove(&sb->sack_blocks,
							&sb->sack_blocks[overtaken_sacks],
							(sb->sack_blocks_count - overtaken_sacks)
							    * sizeof(struct ooo_seg));
						sb->sack_blocks_count -= overtaken_sacks;
					}
				}
			}

			// process new sack blocks, and see whether they told us anything new
			size_t sacked_before = get_sacked_bytes_count(sb);
			size_t sack_count = seg->options->sack_block_count;
			struct ooo_seg *sacks = seg->options->sacks;
			for (size_t i = 0; i < sack_count; i++) {
				uint32_t s_start = sacks[i].start_seq;
				uint32_t s_end = sacks[i].end_seq;

				if (should_store_sack_block(sb, s_start, s_end, sb->snd_una)) {
					size_t idx = bin_search_seq_after_eq_indx(
					    sacks[i].start_seq,
					    sb->sack_blocks,
					    sb->sack_blocks_count);

					insert_ooo_segment(sb->sack_blocks,
							   &(sb->sack_blocks_count),
							   sb->sack_capacity,
							   sacks[i],
							   idx);
				}
			}
			bool new_sack_info = get_sacked_bytes_count(sb) > sacked_before;
			// newly SACKed data left the network: pipe dropped, there may be room to
			// send (in any state, not only fast recovery: also during go-back-N)
			if (new_sack_info)
				out_d->notify_TX_snd = true;

			// duplicate ACK: one more segment reached the peer above a hole.
			// With SACK: the ACK SACKs data not SACKed before, whether or not it
			// carries data, changes the window or moves snd_una (RFC 5681 2,
			// RFC 6675 5)
			// An ACK without any SACK block falls back to the rule below.
			// Without SACK (RFC 5681 2): snd_una unchanged, no data,
			// window unchanged
			bool classic_dup = !valid_new_ack && s_len == 0
					   && sb->snd_wnd == prev_peer_wnd
					   && (!conn->sack_enabled || sack_count == 0);
			bool sack_dup = conn->sack_enabled && new_sack_info;
			bool is_dup = count_dupacks && !conn->is_wndw_probing // not probe replies
				      && sb->snd_una != sb->snd_nxt // unacked data outstanding, not
								    // regular ack of peer sending
				      && (sack_dup || classic_dup);

			if (is_dup) {
				switch (sb->c_state) {
				case FAST_RECOVERY:
					// Reno: each further duplicate ACK is one more segment out
					// of the network (inflating by mss is an approximation, we
					// don't know how much we sent/was received). Notify TX for
					// the inflated cwnd.
					// With SACK the blocks lower pipe instead, no cwnd
					// inflation
					if (!conn->sack_enabled) {
						sb->cwnd += conn->snd_mss;

						out_d->notify_TX_snd = true;
					}

					break;
				default:
					conn->dup_ack_cnt++;
					// only a loss in data sent after the last recovery point
					// starts a new recovery: otherwise duplicate ACKs for older
					// data (after an RTO, go-back-N resends what the peer may
					// already have) would cut the window a second time for one
					// loss event (RFC 6582 3.2, step 1)
					if (conn->dup_ack_cnt == 3
					    && tcp_seq_after_eq(seg_ack, sb->recover))
						fast_recovery(conn, out_d);
					break;
				}
			}

			// RFC 6675 5, step 2: more than 2 MSS SACKed above snd_una means the
			// segment at snd_una is lost, however few ACKs it took to say so (a
			// single ACK can SACK several segments). Same recovery-point rule
			if (conn->sack_enabled && sb->c_state != FAST_RECOVERY
			    && !sndbuf_in_recovery(sb) && sb->snd_una != sb->snd_nxt
			    && sack_says_lost(conn, sb->snd_una))
				fast_recovery(conn, out_d);
			break;
		}

		if (valid_new_ack) {
			// retransmission timer, with the RTO from the new sample if there is one
			tcp_rtt_on_new_ack(conn, seg, seg_ack);
			cancel_timer(tmgr, conn->rto_timer);
			if (sb->snd_nxt != sb->snd_una) {
				tcp_arm_data_timer(conn, conn->rto_timer, conn->rto_interval);
			}
			// notify send buffer we can overwrite acked data
			pthread_cond_broadcast(&sb->cond);
			// add socket to tx queue to send out potential new packets
			out_d->notify_TX_snd = true;
		} else if (window_grew) {
			// the send decision stops the persist timer once data goes out
			out_d->notify_TX_snd = true;
		}

	} else if (tcp_seq_after(seg_ack, snd_next)) {
		// ACK out of sync, send challenge ACK
		return tcp_send_ratelimited_ack(p, conn, out_d, false)
			   ? TCP_ACK_OUT_OF_SYNC
			   : TCP_CHALLENGE_ACK_SUPPRESSED;
	}
	return TCP_ACK_PROCESSED;
}

// process tcp segment when conn in state SYN_SENT
static pkt_result tcp_process_syn_sent(struct pkt *p,
				       struct tcp_segment *seg,
				       struct tcp_ipv4_conn *conn,
				       struct tcp_deferred_work *out_d)
{
	uint32_t seg_seq = ntohl(seg->header->seq_num);
	uint32_t seg_ack = ntohl(seg->header->ack_num);
	uint16_t flags = seg->header->flags;

	// ACK must acknowledge our SYN
	if (flags & TCP_ACK) {
		bool ack_ok = tcp_seq_after(seg_ack, conn->iss)
			      && tcp_seq_before_eq(seg_ack, conn->snd_buffer.snd_nxt);
		if (!ack_ok) {
			if (flags & TCP_RST)
				return INVALID_RST_DROPPED;
			tcp_build_rst_reply(p, seg); // <SEQ=SEG.ACK><CTL=RST>
			out_d->pkt_snd_now = p;
			retain_pkt(p); // released when the deferred work runs
			return TCP_SYN_SENT_BAD_ACK_RST_SENT;
		}
	}

	// RST only with an acceptable ACK (checked above), seq number is irrelevant
	if (flags & TCP_RST) {
		if (!(flags & TCP_ACK))
			return INVALID_RST_DROPPED;
		conn->err = ECONNREFUSED;
		out_d->abort = true;
		return TCP_CONN_REFUSED;
	}

	// neither SYN nor RST => drop (bare ACK of our SYN would otherwise hang the connect)
	if (!(flags & TCP_SYN))
		return TCP_SYN_SENT_SEG_DROPPED;

	// connection is go, init
	conn->irs = seg_seq;
	tcp_init_rcv_nxt(conn, seg_seq);
	conn->ts_enabled = seg->options->ts_present;
	if (conn->ts_enabled)
		conn->ts_recent = seg->options->tsval;
	conn->sack_enabled = seg->options->sack_permitted;
	conn->snd_mss = tcp_effective_snd_mss(
	    seg->options->mss_present, seg->options->mss, conn->rcv_mss, conn->ts_enabled);
	// RFC 5681 3.1: after a lost SYN the initial window is one segment
	// (rto_timeouts is only reset in tcp_process_ack, below)
	conn->snd_buffer.cwnd = conn->rto_timeouts > 0 ? conn->snd_mss
						       : TCP_INIT_CWND_MSS_MULT * conn->snd_mss;
	tcp_negotiate_wscale(conn, seg->options);
	tcp_init_snd_wnd(conn,
			 seg,
			 (flags & TCP_ACK) ? seg_ack : conn->iss); // in case of simultaneous open
								   // (no ACK), use ISS to init
	conn->rcv_buffer.rcv_wnd = calc_rcv_wnd_sws(conn);

	// simultaneous open: received SYN while expecting SYN-ACK
	// trigger SYN-retransmission, SYN_RECEIVED state will
	// append ACK
	if (!(flags & TCP_ACK)) {
		tcp_set_state_locked(conn, SYN_RECEIVED, out_d);
		tcp_resend_syn_deferred(conn, out_d);
		return TCP_SIMULTANEOUS_OPEN;
	}

	// SYN-ACK the ACK is known to be good, so the normal ACK processing finishes the
	// handshake (snd_una past our SYN, ESTABLISHED)
	pkt_result ack_r = tcp_process_ack(p, seg, conn, out_d, false);
	if (ack_r != TCP_ACK_PROCESSED)
		return ack_r;
	return TCP_SYN_ACK_ACCEPTED;
}

// caller must hold conn->lock execute deferred work after unlocking
pkt_result process_tcp_segment(struct pkt *p,
			       struct tcp_segment *seg,
			       struct tcp_ipv4_conn *conn,
			       struct tcp_deferred_work *out_d)
{
	uint32_t seg_seq = ntohl(seg->header->seq_num);
	uint32_t seg_ack = ntohl(seg->header->ack_num);
	uint16_t flags = seg->header->flags;

	uint32_t snd_next = conn->snd_buffer.snd_nxt;
	uint32_t rcv_next = conn->rcv_buffer.rcv_nxt;
	uint32_t rcv_wnd = conn->rcv_buffer.rcv_wnd; // exact, in bytes

	bool zero_wnd_advertised = tcp_rcv_wnd_field(&conn->rcv_buffer)
				   == 0; // advertised (rounded down) scaled

	size_t s_len = seg_seq_len(seg);

	struct tcp_context *ctx = (struct tcp_context *)conn->tcp_layer->context;
	struct timer_manager *tmgr = ctx->timer_mgr;

	bool immediate_ack = false;

	if (conn->state == SYN_SENT) {
		pkt_result r = tcp_process_syn_sent(p, seg, conn, out_d);
		if (r != TCP_SYN_ACK_ACCEPTED)
			return r;
		immediate_ack = true; // ACK the SYN-ACK
	} else {
		// acceptability test
		if (!tcp_seg_acceptable(seg_seq, s_len, rcv_next, rcv_wnd)) {
			if (flags & TCP_RST)
				return TCP_SEG_OUT_OF_WNDW_RANGE; // drop, never reply to an RST

			if (s_len > 0 && (flags & TCP_SYN) && !(flags & TCP_ACK)
			    && conn->state == SYN_RECEIVED
			    && seg_seq == conn->irs) { // duplicate SYN: retrigger SYN-ACK sending
				tcp_resend_syn_deferred(conn, out_d);
				return RCOV_SYN_ACK_TO_SND_BUFFER;
			}

			if (zero_wnd_advertised && (flags & TCP_ACK)) {
				bool count_dupacks = tcp_seq_after_eq(
				    seg_seq,
				    rcv_next); // don't count window probes or keepalives as
					       // dupeacks
				pkt_result ack_r = tcp_process_ack(
				    p,
				    seg,
				    conn,
				    out_d,
				    count_dupacks); // process the ACK, drop the data
				if (ack_r != TCP_ACK_PROCESSED)
					return ack_r;
			}

			// our previous ACK lost, restart timer
			if (conn->state == TIME_WAIT && flags & TCP_FIN)
				start_timer(tmgr, conn->time_wait_timer, TCP_TIMEWAIT_MS);

			// rate limit ACKS sent on unacceptable segments, prevents attacker spam
			// resulting in high traffic & ACK loops on desyncd peers. exemptions:
			// zero-window probe replies, TIME_WAIT FIN replies, and recent duplicates

			bool recent_dup = s_len > 0 && !(flags & TCP_SYN)
					  && tcp_seq_before_eq(seg_seq + s_len,
							       rcv_next) // entirely old
					  && tcp_seq_after(
					      seg_seq + s_len,
					      rcv_next - conn->rcv_buffer.capacity); // but recent

			if (recent_dup && conn->sack_enabled && seg->payload_len > 0) {
				conn->rcv_buffer.dsack_pending = true;
				conn->rcv_buffer.dsack = (struct ooo_seg){
				    .start_seq = seg_seq, .end_seq = seg_seq + seg->payload_len};
			}

			bool exempt = (zero_wnd_advertised
				       || (conn->state == TIME_WAIT && (flags & TCP_FIN))
				       || recent_dup);
			return tcp_send_ratelimited_ack(p, conn, out_d, exempt)
				   ? TCP_SEG_OUT_WNDW_RNG_ACK_SNT
				   : TCP_SEG_OUT_OF_WNDW_RANGE;
		}

		// update ts_recent only from the segment our last ACK was waiting for
		// (ts values also uint32, same wraparound logic as seq values)
		if (conn->ts_enabled && seg->options->ts_present && !(flags & TCP_RST)
		    && tcp_seq_after_eq(seg->options->tsval, conn->ts_recent)
		    && tcp_seq_before_eq(seg_seq, conn->last_ack_sent))
			conn->ts_recent = seg->options->tsval;

		// RST processing
		if (flags & TCP_RST) {
			if (seg_seq == rcv_next) {
				conn->err = ECONNRESET;
				out_d->abort = true;
				return INC_RST_CONN_DEAD;
			}
			return tcp_send_ratelimited_ack(p, conn, out_d, false)
				   ? INC_RST_CHALL_ACK_SENT
				   : TCP_CHALLENGE_ACK_SUPPRESSED;
		}

		// unexpected SYN
		if (flags & TCP_SYN)
			// unexpected SYN in already synchronised session
			return tcp_send_ratelimited_ack(p, conn, out_d, false)
				   ? SYN_CHALL_ACK_SENT
				   : TCP_CHALLENGE_ACK_SUPPRESSED;

		// RFC 9293 3.10.7.4: without the ACK bit the segment is dropped, data and FIN
		// included
		if (!(flags & TCP_ACK))
			return TCP_NO_ACK_DROPPED;

		// SYN_RECEIVED: ACK that doesn't ack our SYN => drop & send RST
		if (conn->state == SYN_RECEIVED
		    && !(tcp_seq_after(seg_ack, conn->snd_buffer.snd_una)
			 && tcp_seq_before_eq(seg_ack, snd_next))) {
			tcp_build_rst_reply(p, seg);
			out_d->pkt_snd_now = p;
			retain_pkt(p); // released when the deferred work runs
			return TCP_SYN_RCVD_BAD_ACK_RST_SENT;
		}

		pkt_result ack_r = tcp_process_ack(p, seg, conn, out_d, true);
		if (ack_r != TCP_ACK_PROCESSED)
			return ack_r;
	}

	// new data after close() can never be read: RST instead of ACK
	// The RST takes its seq from the peer's ACK
	if (conn->user_closed && tcp_state_accepts_data(conn->state) && seg->payload_len > 0
	    && tcp_seq_after(seg_seq + seg->payload_len, rcv_next)) {
		uint32_t rst_seq = (flags & TCP_ACK) ? seg_ack : conn->snd_buffer.snd_nxt;
		tcp_reset_conn_locked(conn, p, rst_seq, out_d);
		return TCP_DATA_AFTER_CLOSE_RST;
	}

	// data handling: trimming is done by rcv_buffer_write_tcp_segment
	if (tcp_state_accepts_data(conn->state) && seg->payload_len > 0) {
		rcv_buffer_write_tcp_segment(&conn->rcv_buffer, seg, &immediate_ack);
		conn->rcv_buffer.rcv_wnd = calc_rcv_wnd_sws(conn);
		// delayed ACK logic: 1st packet starts timer, 2nd packet triggers immediate
		// ACK
		if (!immediate_ack && !conn->ack_pending) {
			conn->ack_pending = true;
			if (!tcp_arm_data_timer(conn, conn->del_ack_timer, TCP_DEL_ACK_MS)) {
				conn->ack_pending = false;
				immediate_ack =
				    true; // if setting ACK timer fails, send immediate ack
			}
		} else {
			immediate_ack = true;
		}
	}
	// FIN handling
	if (flags & TCP_FIN) {
		uint32_t fin_seq = seg_seq + seg->payload_len;
		conn->rcv_buffer.fin_seq = fin_seq;
		conn->rcv_buffer.fin_received = true;
	}

	if (conn->rcv_buffer.fin_received && conn->rcv_buffer.fin_seq == conn->rcv_buffer.rcv_nxt) {
		rcv_buff_accept_fin(&conn->rcv_buffer);
		immediate_ack = true;
		if (conn->state == ESTABLISHED)
			tcp_set_state_locked(conn, CLOSE_WAIT, out_d);
		else if (conn->state == FIN_WAIT_1) {
			bool fin_acked = (flags & TCP_ACK)
					 && (seg_ack == snd_next); // no more data after FIN, so
								   // snd_next is FIN's seq + 1
			tcp_set_state_locked(conn, fin_acked ? TIME_WAIT : CLOSING, out_d);

		} else if (conn->state == FIN_WAIT_2) {
			tcp_set_state_locked(conn, TIME_WAIT, out_d);
		}
	}
	if (immediate_ack) {
		tcp_create_ack_reply(p, conn, out_d);
		return TCP_IMMEDIATE_ACK_SNT;
	}
	return TCP_SEG_PROCESSED;
}

// enqueues the tcp connection sock to TX worker queue
// after dequeing actual ops.send_packet will check state and append ACK if needed
void tcp_syn_to_snd_buff_deferred(struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d)
{
	sndbuf_insert_ghost_byte(&conn->snd_buffer, TCP_SYN);
	d->notify_TX_snd = true;
}

// enqueues the tcp connection sock to TX worker queue
void tcp_syn_to_snd_buff(struct tcp_ipv4_conn *conn)
{
	sndbuf_insert_ghost_byte(&conn->snd_buffer, TCP_SYN);
	struct socket_manager *mgr =
	    ((struct tcp_context *)conn->tcp_layer->context)->socket_manager;
	notify_socket_readable_snd(mgr, conn, &tcp_conn_ops);
}

uint32_t generate_random_iss()
{
	uint32_t x;
	if (getrandom(&x, sizeof(x), 0) != sizeof(x))
		abort();
	return x;
}

// effective send MSS: the peer's MSS (536 if it sent none), never above our own rcv_mss,
// never below TCP_MIN_SND_MSS, minus the timestamp option that every segment then carries
uint32_t tcp_effective_snd_mss(bool peer_mss_present,
			       uint16_t peer_mss,
			       uint32_t rcv_mss,
			       bool ts_enabled)
{
	uint32_t mss = peer_mss_present ? peer_mss : TCP_MSS_DEFAULT_FALLBACK;
	if (mss > rcv_mss)
		mss = rcv_mss;
	if (mss < TCP_MIN_SND_MSS)
		mss = TCP_MIN_SND_MSS;
	return ts_enabled ? mss - TCP_OP_TS_LEN : mss;
}

// MSS we advertise and can receive: what the route's MTU allows, capped to what fits in one
// packet buffer. route may be NULL (no route known), which gives the 536 default.
uint32_t tcp_calc_rcv_mss(const struct route *route)
{
	const uint32_t hdrs = sizeof(struct ipv4_header) + sizeof(struct tcp_header_no_options);
	uint32_t mss = TCP_MSS_DEFAULT_FALLBACK;
	if (route && route->mtu > hdrs + TCP_MIN_SND_MSS)
		mss = route->mtu - hdrs;
	return mss > TCP_MSS_MAX ? TCP_MSS_MAX : mss;
}

// create connection for id, init general values
struct tcp_ipv4_conn *create_init_tcp_connection(struct tcp_conn_id *id,
						 struct nw_layer *tcp,
						 struct route *route)
{
	// every field zeroed, nothing left uninitialised by accident
	struct tcp_ipv4_conn *conn = calloc(1, sizeof(*conn));
	if (!conn)
		return NULL;

	if (pthread_mutex_init(&conn->lock, NULL) != 0)
		goto err_free_conn;
	if (pthread_cond_init(&conn->estblshd_cond, NULL) != 0)
		goto err_destroy_lock;

	if (init_byte_snd_buffer(&conn->snd_buffer, TCP_DEFAULT_BUFFER_SIZE) < 0)
		goto err_destroy_cond;
	if (init_byte_rcv_buffer(&conn->rcv_buffer, TCP_DEFAULT_BUFFER_SIZE) < 0)
		goto err_destroy_snd_buffer;

	conn->del_ack_timer = create_timer_owned(
	    delayed_ack_callback, conn, tcp_retain_conn, tcp_release_conn);
	conn->rto_timer = create_timer_owned(rto_callback, conn, tcp_retain_conn, tcp_release_conn);
	conn->zwp_timer = create_timer_owned(zwp_callback, conn, tcp_retain_conn, tcp_release_conn);
	conn->snd_retry_timer = create_timer_owned(
	    snd_retry_callback, conn, tcp_retain_conn, tcp_release_conn);
	conn->time_wait_timer = create_timer_owned(
	    time_wait_callback, conn, tcp_retain_conn, tcp_release_conn);
	if (!conn->del_ack_timer || !conn->rto_timer || !conn->zwp_timer || !conn->snd_retry_timer
	    || !conn->time_wait_timer)
		goto err_free_timers;

	atomic_init(&conn->ref_count, 0);
	conn->data_timers_cancelled = false;
	conn->aborted = false;

	conn->local_port = id->loc_port;
	conn->extern_port = id->extern_port;
	memcpy(conn->local_addr, id->loc_addr, IPV4_ADDR_LEN);
	memcpy(conn->extern_addr, id->extern_addr, IPV4_ADDR_LEN);

	// 0 used as "previous" value to calculate increase for current
	conn->rcv_buffer.rcv_wnd = 0;
	conn->rcv_buffer.rcv_wscale = tcp_calc_wndw_scale(TCP_DEFAULT_BUFFER_SIZE);

	conn->is_wndw_probing = false;
	conn->user_closed = false;
	conn->rto_interval = TCP_INIT_RTO_MS;
	conn->rto_timeouts = 0;
	conn->rto_unanswered = 0;
	conn->srtt8 = 0;
	conn->rttvar4 = 0;
	conn->rtt_measured = false;
	conn->rtt_timing = false;
	conn->zwp_unanswered = 0;
	conn->ack_pending = false;
	conn->last_oow_ack_ms = 0;
	conn->in_order_full_seg_count = 0;
	conn->tcp_layer = tcp;
	conn->lstnr = NULL;
	conn->snd_buffer.snd_wscale = 0;
	conn->snd_buffer.snd_wnd = 0;
	conn->snd_buffer.max_snd_wnd = 0;
	conn->queued_for_snd = false;
	conn->sws_override = false;
	conn->zwp_zero_wnd = false;
	conn->nagle = false;

	conn->q_node.nxt = Q_NODE_UNLINKED;

	conn->route = route;
	conn->rcv_mss = tcp_calc_rcv_mss(conn->route);
	return conn;

	// unwind in reverse order of construction; never armed, so plain free is safe
err_free_timers:
	free(conn->del_ack_timer); // free(NULL) is a no-op
	free(conn->rto_timer);
	free(conn->zwp_timer);
	free(conn->snd_retry_timer);
	free(conn->time_wait_timer);
	destroy_byte_rcv_buffer(&conn->rcv_buffer);
err_destroy_snd_buffer:
	destroy_byte_snd_buffer(&conn->snd_buffer);
err_destroy_cond:
	pthread_cond_destroy(&conn->estblshd_cond);
err_destroy_lock:
	pthread_mutex_destroy(&conn->lock);
err_free_conn:
	free(conn);
	return NULL;
}

void zwp_callback(void *c)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)c;
	struct tcp_context *cntx = conn->tcp_layer->context;
	struct timer_manager *mngr = cntx->timer_mgr;

	struct byte_snd_buffer *sb = &conn->snd_buffer;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);

	if (!timer_should_execute(mngr, conn->zwp_timer) || conn->data_timers_cancelled
	    || !conn->is_wndw_probing) {
		pthread_mutex_unlock(&conn->lock);
		return;
	}

	// the window is open, but too small for send rules 1-3: send what fits (rule 4). The ACK
	// for that data drives the next decision, so the timer isn't re-armed
	if (sb->snd_wnd > 0) {
		conn->is_wndw_probing = false;
		conn->sws_override = true;
		d.notify_TX_snd = true;
		pthread_mutex_unlock(&conn->lock);
		tcp_execute_deffered_work(conn, &d);
		return;
	}

	// zero window: probe it, so a lost window update can't leave both sides waiting.
	// A live peer ACKs every probe even with zero window (process_tcp_segment resets the count)
	if (conn->zwp_unanswered >= TCP_ZWP_UNANSWERED_MAX) {
		LOG_WARN("tcp",
			 CONN_FMT " %d zero window probes unanswered, aborting",
			 CONN_ARGS(conn),
			 TCP_ZWP_UNANSWERED_MAX);
		conn->err = ETIMEDOUT;
		d.abort = true;
		pthread_mutex_unlock(&conn->lock);
		tcp_execute_deffered_work(conn, &d);
		return;
	}
	conn->zwp_unanswered++;

	uint32_t probe_seq = sb->snd_una - 1;

	// keep probing until windows opens (stop_wndw_probing will get called)
	conn->zwp_interval *= 2;
	if (conn->zwp_interval > TCP_MAX_ZWP_MS)
		conn->zwp_interval = TCP_MAX_ZWP_MS;
	tcp_arm_data_timer(conn, conn->zwp_timer, conn->zwp_interval);

	struct pkt *p = allocate_pkt();
	if (!p) {
		conn->zwp_unanswered--; // probe not being sent out, shouldn't count toward max
					// attempts
		pthread_mutex_unlock(&conn->lock);
		return;
	}

	write_pkt_tcp_general_metadata(conn, p);
	p->meta.tcp_flags = TCP_ACK;
	p->meta.tcp_seq = probe_seq;

	// one byte the peer already has (snd_una - 1): it's outside the window, so the peer drops
	// it and answers with an ACK carrying its window
	size_t data_offset = PKT_SIZE - 1;
	p->data[data_offset] = 0;

	p->len = sizeof(struct tcp_header_no_options) + calc_tcp_options_len(&p->meta.tcp_options)
		 + 1;
	p->offset = PKT_SIZE - p->len;

	d.pkt_snd_now = p;
	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &d);
}

// the pool had no packet for a segment that was due: run the send decision again. If it
// still gets none, tcp_try_get_pkt arms this timer again
void snd_retry_callback(void *c)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)c;
	struct tcp_context *cntx = conn->tcp_layer->context;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);
	if (!timer_should_execute(cntx->timer_mgr, conn->snd_retry_timer)
	    || conn->data_timers_cancelled) {
		pthread_mutex_unlock(&conn->lock);
		return;
	}
	d.notify_TX_snd = true;
	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &d);
}

void rto_callback(void *c)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)c;
	struct tcp_context *cntx = (struct tcp_context *)conn->tcp_layer->context;
	struct timer_manager *mngr = cntx->timer_mgr;
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);

	// cancel_timer can't stop a callback that was already popped + an ACK may have
	// acknowledged everything between the pop and now => no data outstanding = stale RTO.
	if (!timer_should_execute(mngr, conn->rto_timer) || conn->data_timers_cancelled) {
		pthread_mutex_unlock(&conn->lock);
		return;
	}

	assert(sb->snd_una != sb->snd_nxt);

	conn->dup_ack_cnt = 0;
	bool handshake = conn->state == SYN_SENT || conn->state == SYN_RECEIVED;

	// zero window isn't a failure: the peer is alive and ACKs
	if (!conn->is_wndw_probing) {
		uint8_t limit = handshake ? TCP_SYN_TIMEOUTS_MAX : TCP_DATA_TIMEOUTS_MAX;
		if (conn->rto_timeouts < UINT8_MAX) // keeps growing while a zero window is answered
			conn->rto_timeouts++;
		conn->rto_unanswered++;
		// if zero-window with data in flight => the peer shrank it, no persist
		// timer running => the RTO's retransmissions are the probes, count only
		// RTOs the peer didn't answer at all.
		uint8_t strikes = sb->snd_wnd == 0 ? conn->rto_unanswered : conn->rto_timeouts;
		if (strikes >= limit) {
			LOG_WARN("tcp",
				 CONN_FMT " no ACK after %u retransmission timeouts, aborting",
				 CONN_ARGS(conn),
				 (unsigned)limit);
			conn->err = ETIMEDOUT;
			d.abort = true; // peer gone: give up (RFC 9293, 3.8.3)
			pthread_mutex_unlock(&conn->lock);
			tcp_execute_deffered_work(conn, &d);
			return;
		}
	}

	sb->c_state = SLOW_START;
	sb->cwnd = conn->snd_mss;
	sb->ca_bytes_acked = 0;
	// only adjust ssthresh on first timeout (counter already incremented above), and not for
	// a lost SYN / SYN-ACK: a flight of one ghost byte would set it to 2 MSS, and the
	// connection would skip slow start (RFC 5681 3.1 only shrinks the initial window then)
	if (conn->rto_timeouts == 1 && !handshake) {
		uint32_t flight = sb->snd_nxt - sb->snd_una;
		sb->ssthresh = flight / 2 > 2 * conn->snd_mss ? flight / 2 : 2 * conn->snd_mss;
	}

	// go-back-N (RFC 5681 3.1, RFC 6582 4): everything outstanding considered lost
	sb->recover = sb->snd_nxt;
	sb->rxt_nxt = sb->snd_una;
	sb->sack_blocks_count = 0;

	conn->rto_interval *= 2;
	if (conn->rto_interval > TCP_MAX_RTO_MS)
		conn->rto_interval = TCP_MAX_RTO_MS;

	// re-arm here, not only in TX path: the next timeout must happen even if this
	// retransmission can't be built (packet pool empty, window closed, ...).
	tcp_arm_data_timer(conn, conn->rto_timer, conn->rto_interval);

	d.notify_TX_snd = true;
	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &d);
}

void time_wait_callback(void *c)
{
	struct tcp_ipv4_conn *conn = c;
	struct tcp_context *cntx = conn->tcp_layer->context;
	struct timer_manager *mgr = cntx->timer_mgr;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);
	// TIME_WAIT is over, or an orphan's peer never sent its FIN: CLOSED, without a RST (a
	// segment that arrives later gets one from tcp.c, as there's no connection)
	// (armed in FIN_WAIT_2 only after close())
	bool current = timer_should_execute(mgr, conn->time_wait_timer)
		       && (conn->state == TIME_WAIT || conn->state == FIN_WAIT_2);
	if (current)
		tcp_set_state_locked(conn, CLOSED, &d);
	pthread_mutex_unlock(&conn->lock);
	if (current)
		tcp_execute_deffered_work(conn, &d);
}

void client_init_tcp_connection(struct tcp_ipv4_conn *conn)
{
	uint32_t iss = generate_random_iss();
	conn->iss = iss;
	conn->snd_buffer.snd_nxt = iss;
	conn->snd_buffer.snd_una = iss;
	conn->snd_buffer.recover = iss; // no recovery yet; the first loss is always after it
	conn->snd_buffer.rxt_nxt = iss;

	conn->ece_enabled = false;
	conn->wscale_enabled = true;
	conn->sack_enabled = true;
	conn->ts_enabled = true;

	conn->snd_mss = TCP_MSS_DEFAULT_FALLBACK;
	conn->snd_buffer.cwnd = TCP_INIT_CWND_MSS_MULT * conn->snd_mss;
	conn->rcv_buffer.rcv_wnd = calc_rcv_wnd_sws(conn);
}

// initialse seq/ack numbers and options connection based on incoming seg
// called on SYN receive (no cookies)
void server_init_tcp_connection(struct tcp_ipv4_conn *conn, struct tcp_segment *seg)
{
	uint32_t iss = generate_random_iss();
	conn->iss = iss;
	conn->irs = ntohl(seg->header->seq_num);
	tcp_init_rcv_nxt(conn, conn->irs); // drop any data in the SYN, peer will resend
	conn->snd_buffer.snd_nxt = iss;
	conn->snd_buffer.snd_una = iss;
	conn->snd_buffer.recover = iss; // no recovery yet; the first loss is always after it
	conn->snd_buffer.rxt_nxt = iss;
	tcp_init_snd_wnd(conn, seg, iss);

	struct tcp_options *opt = seg->options;
	conn->sack_enabled = opt->sack_permitted;
	conn->ts_enabled = opt->ts_present;
	conn->snd_mss = tcp_effective_snd_mss(
	    opt->mss_present, opt->mss, conn->rcv_mss, conn->ts_enabled);
	conn->snd_buffer.cwnd = TCP_INIT_CWND_MSS_MULT * conn->snd_mss;
	conn->wscale_enabled = true; // enable scaling if peer allows it
	tcp_negotiate_wscale(conn, seg->options);

	if (opt->ts_present)
		conn->ts_recent = opt->tsval;

	conn->rcv_buffer.rcv_wnd = calc_rcv_wnd_sws(conn);
}

void delayed_ack_callback(void *c)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)c;
	struct tcp_context *cntx = (struct tcp_context *)conn->tcp_layer->context;
	struct timer_manager *mngr = cntx->timer_mgr;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);

	if (!timer_should_execute(mngr, conn->del_ack_timer) || conn->data_timers_cancelled) {
		pthread_mutex_unlock(&conn->lock);
		return;
	}

	assert(conn->ack_pending);

	struct pkt *p = allocate_pkt();
	if (!p) {
		// ack still owed: try again shortly, keep ack_pending set
		tcp_arm_data_timer(conn, conn->del_ack_timer, TCP_DEL_ACK_MS);
		pthread_mutex_unlock(&conn->lock);
		return;
	}
	tcp_create_ack_reply(p, conn, &d); // retains pkt for d->snd_pkt_now
	pthread_mutex_unlock(&conn->lock);
	release_pkt(p); // release allocation ref
	tcp_execute_deffered_work(conn, &d);
}

// create ack reply and notify deferred work to immediate send out
void tcp_create_ack_reply(struct pkt *p, struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d)
{
	write_pkt_tcp_general_metadata(conn, p);
	p->meta.tcp_flags = TCP_ACK;

	// set SACK
	if (conn->sack_enabled) {
		struct byte_reassembly_rcv_buffer *buff = &conn->rcv_buffer;
		size_t max = conn->ts_enabled ? TCP_HEADER_MAX_SACK_WITH_TS : TCP_HEADER_MAX_SACK;

		size_t n = 0;
		if (buff->dsack_pending) {
			p->meta.tcp_options.sacks[n++] = buff->dsack;
			buff->dsack_pending = false; // reported only once
		}
		n += rcv_buff_choose_sack_blocks(buff, p->meta.tcp_options.sacks + n, max - n);
		p->meta.tcp_options.sack_block_count = n;
	}

	p->len = sizeof(struct tcp_header_no_options) + calc_tcp_options_len(&p->meta.tcp_options);
	p->offset = PKT_SIZE - p->len;
	conn->ack_pending = false;
	struct tcp_context *ctx = (struct tcp_context *)conn->tcp_layer->context;
	struct timer_manager *tmgr = ctx->timer_mgr;
	cancel_timer(tmgr, conn->del_ack_timer);
	d->pkt_snd_now = p;
	retain_pkt(p); // d->pkt_snd_now's reference, released upon execution
}

void tcp_init_packet_addresses(struct pkt *pkt, struct tcp_ipv4_conn *conn)
{
	pkt->meta.src_port = conn->local_port;
	pkt->meta.dest_port = conn->extern_port;
	memcpy(pkt->meta.src_ip, conn->local_addr, IPV4_ADDR_LEN);
	memcpy(pkt->meta.dest_ip, conn->extern_addr, IPV4_ADDR_LEN);
}

// write addressing + tcp seq, window and timestamp echo (+ write conn->last_ack_sent)
// tcp conn state must already reflect state after last incoming segment
// does not set pkt offset or tcp data offset
// pure ack send call or data send call must add relevant options, flags and set
// offsets/data
void write_pkt_tcp_general_metadata(struct tcp_ipv4_conn *conn, struct pkt *p)
{
	tcp_init_packet_addresses(p, conn);
	p->meta.tcp_seq = conn->snd_buffer.snd_nxt; // create_tcp_packet sets its own
	p->meta.tcp_ack = conn->rcv_buffer.rcv_nxt;
	conn->last_ack_sent = p->meta.tcp_ack;

	p->meta.rcv_window = tcp_rcv_wnd_field(&conn->rcv_buffer);
	p->meta.route = conn->route;
	p->meta.protocol = P_TCP;
	p->meta.tcp_flags = 0;

	// only timestamp is general option
	// SACK in pure fast_send_pure_ack
	// MSS and wscale, SACK permitted in handshake
	if (conn->ts_enabled) {
		p->meta.tcp_options.ts_present = true;
		p->meta.tcp_options.tsecr = conn->ts_recent;
	}

	// general settings, can be overwritten in handshake or pure acks
	// no negotiations
	p->meta.tcp_options.mss_present = false;
	p->meta.tcp_options.sack_permitted = false;
	p->meta.tcp_options.wscale_present = false;
	// no sack blocks
	p->meta.tcp_options.sack_block_count = 0;
}

// sets new state and wake waiters, hand a passively opened connection to its listener.
// other work that takes lock itself or may drop references is recorded in fx
// several transitions in one critical section accumulate their effects in the same fx.
// caller must hold conn->lock
void tcp_set_state_locked(struct tcp_ipv4_conn *conn,
			  tcp_connection_state state,
			  struct tcp_deferred_work *d)
{
	tcp_connection_state old = conn->state;
	conn->state = state;
	if (old != state)
		LOG_DEBUG("tcp",
			  CONN_FMT " %s -> %s",
			  CONN_ARGS(conn),
			  tcp_state_name(old),
			  tcp_state_name(state));

	// passively opened connection stops being half-open as soon as it leaves
	// SYN_RECEIVED, either: handshake done, RST, or SYN-ACK retries exhausted
	if (old == SYN_RECEIVED && state != SYN_RECEIVED && conn->lstnr)
		atomic_fetch_sub(&conn->lstnr->half_open_count, 1);

	// our FIN is acked, nothing left to retransmit or probe, but the peer
	// may still send data that we must ACK => keep the delayed-ACK timer
	if (state == FIN_WAIT_2) {
		d->cancel_snd_timers = true;
		conn->is_wndw_probing = false;
		// orphaned: only the peer's FIN ends FIN_WAIT_2, so don't wait for it forever
		if (conn->user_closed)
			d->start_fin_wait_2_timer = true;
	}

	// TIME_WAIT / CLOSED: no more data either way
	if ((state == CLOSED || state == TIME_WAIT) && !conn->data_timers_cancelled) {
		conn->data_timers_cancelled = true;
		d->cancel_snd_timers = true;
		d->cancel_del_ack = true;
		conn->is_wndw_probing = false;
	}

	if (state == ESTABLISHED) {
		struct tcp_ipv4_listener *l = conn->lstnr;
		if (l) {
			if (!push_q(l->ready_q, &conn->q_node)) {
				// room was checked in SYN_RECEIVED: the listener closed since
				LOG_WARN("tcp",
					 CONN_FMT " accept queue closed, resetting",
					 CONN_ARGS(conn));
				d->abort = true;
				d->abort_rst = true;
			}
		} else {
			pthread_cond_broadcast(&conn->estblshd_cond); // wake socket_connect()
		}
	}

	// socket_connect() waits for ESTABLISHED or CLOSED under conn->lock.
	// Readers and writers don't wait on the state: they're woken where their own conditions
	// change (data, FIN, room, shutdown, abort), under their own buffer's lock
	if (state == CLOSED)
		pthread_cond_broadcast(&conn->estblshd_cond);

	if (state == TIME_WAIT)
		d->enter_time_wait = true;
	if (state == CLOSED) {
		d->leave_time_wait = true;
		d->unhash = true;
	}
}

// does the work necessary after state transitions
// caller CANNOT hold conn->lock
// caller MUST hold own conn reference
void tcp_execute_deffered_work(struct tcp_ipv4_conn *conn, const struct tcp_deferred_work *d)
{
	struct tcp_context *ctx = (struct tcp_context *)conn->tcp_layer->context;
	struct timer_manager *tmgr = ctx->timer_mgr;
	struct socket_manager *smgr = ctx->socket_manager;

	if (d->cancel_snd_timers) {
		cancel_timer(tmgr, conn->rto_timer);
		cancel_timer(tmgr, conn->zwp_timer);
		cancel_timer(tmgr, conn->snd_retry_timer);
	}
	if (d->cancel_del_ack)
		cancel_timer(tmgr, conn->del_ack_timer);

	if (d->enter_time_wait) {
		if (add_to_tcp_conn_hashtable(smgr->tcp_ipv4_conn_time_wait_htable, conn))
			remove_from_tcp_conn_hashtable(smgr->tcp_ipv4_conn_htable, conn);
		start_timer(tmgr, conn->time_wait_timer, TCP_TIMEWAIT_MS);
	}

	if (d->start_fin_wait_2_timer)
		start_timer(tmgr, conn->time_wait_timer, TCP_FIN_WAIT_2_MS);

	if (d->leave_time_wait) {
		remove_from_tcp_conn_hashtable(smgr->tcp_ipv4_conn_time_wait_htable, conn);
		cancel_timer(tmgr, conn->time_wait_timer);
	}

	if (d->unhash)
		remove_from_tcp_conn_hashtable(smgr->tcp_ipv4_conn_htable, conn);

	if (d->pkt_snd_now) {
		conn->tcp_layer->send_down(conn->tcp_layer, d->pkt_snd_now);
		release_pkt(d->pkt_snd_now);
	}

	if (d->notify_TX_snd)
		notify_socket_readable_snd(smgr, conn, &tcp_conn_ops);

	if (d->abort)
		abort_tcp_conn(conn, d->abort_rst);
}

// takes lock, records deffered work, unlocks and executes the work
void tcp_transition_to_state(struct tcp_ipv4_conn *conn, tcp_connection_state state)
{
	struct tcp_deferred_work fx = {0};
	pthread_mutex_lock(&conn->lock);
	tcp_set_state_locked(conn, state, &fx);
	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &fx);
}

void tcp_retain_conn(void *s)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)s;
	retain_tcp_conn(conn);
}

void retain_tcp_conn(struct tcp_ipv4_conn *conn)
{
	atomic_fetch_add(&conn->ref_count, 1);
}

void tcp_release_conn(void *s)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)s;
	release_tcp_conn(conn);
}

void release_tcp_conn(struct tcp_ipv4_conn *conn)
{
	if (atomic_fetch_sub(&conn->ref_count, 1) == 1)
		destroy_tcp_conn(conn);
}

void q_retain_tcp_conn(struct queue_node *n)
{
	struct tcp_ipv4_conn *conn = CONTAINER_OF(n, struct tcp_ipv4_conn, q_node);
	retain_tcp_conn(conn);
}

void q_release_tcp_conn(struct queue_node *n)
{
	struct tcp_ipv4_conn *conn = CONTAINER_OF(n, struct tcp_ipv4_conn, q_node);
	release_tcp_conn(conn);
}

void tcp_lock_conn(void *s)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)s;
	pthread_mutex_lock(&conn->lock);
}

void tcp_unlock_conn(void *s)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)s;
	pthread_mutex_unlock(&conn->lock);
}

bool tcp_is_snd_queued(void *s)
{
	return ((struct tcp_ipv4_conn *)s)->queued_for_snd;
}

// caller must hold lock!
void tcp_set_snd_queued(void *s, bool v)
{
	((struct tcp_ipv4_conn *)s)->queued_for_snd = v;
}

// should only be called for connection that has transitioned to CLOSED state
void destroy_tcp_conn(struct tcp_ipv4_conn *conn)
{
	assert(conn->del_ack_timer->node.index == NODE_NOT_IN_HEAP
	       && conn->rto_timer->node.index == NODE_NOT_IN_HEAP
	       && conn->zwp_timer->node.index == NODE_NOT_IN_HEAP
	       && conn->snd_retry_timer->node.index == NODE_NOT_IN_HEAP
	       && conn->time_wait_timer->node.index == NODE_NOT_IN_HEAP
	       && conn->data_timers_cancelled);

	destroy_byte_rcv_buffer(&conn->rcv_buffer);
	destroy_byte_snd_buffer(&conn->snd_buffer);
	free(conn->del_ack_timer);
	free(conn->rto_timer);
	free(conn->zwp_timer);
	free(conn->snd_retry_timer);
	free(conn->time_wait_timer);
	pthread_cond_destroy(&conn->estblshd_cond);
	pthread_mutex_destroy(&conn->lock);

	if (conn->lstnr)
		release_tcp_listener(conn->lstnr);

	free(conn);
}

// caller must hold conn lock
struct pkt *create_tcp_packet(struct tcp_ipv4_conn *conn, size_t seq, size_t seq_len)
{
	struct pkt *p = allocate_pkt();
	if (!p)
		return NULL;
	write_pkt_tcp_general_metadata(conn, p);
	p->meta.tcp_seq = (uint32_t)seq;

	size_t payload_len = seq_len;

	struct byte_snd_buffer *b = &conn->snd_buffer;
	for (uint8_t i = 0; i < b->ctrl_count; i++)
		if (tcp_seq_after_eq(b->ctrl[i].seq, seq)
		    && tcp_seq_before(b->ctrl[i].seq, seq + seq_len)) {
			p->meta.tcp_flags |= b->ctrl[i].flags;
			payload_len--;
		}

	if (conn->state != SYN_SENT)
		p->meta.tcp_flags |= TCP_ACK;

	// never send window value scaled in a SYN
	if (p->meta.tcp_flags & TCP_SYN) {
		uint32_t bytes = conn->rcv_buffer.rcv_wnd;
		p->meta.rcv_window = bytes > TCP_WND_FIELD_MAX ? TCP_WND_FIELD_MAX : bytes;
	}

	// add handshake options
	if (conn->state == SYN_SENT || conn->state == SYN_RECEIVED) {
		if (conn->wscale_enabled) {
			p->meta.tcp_options.wscale_present = true;
			p->meta.tcp_options.wscale = conn->rcv_buffer.rcv_wscale;
		}
		p->meta.tcp_options.mss_present = true;
		p->meta.tcp_options.mss = conn->rcv_mss;
		if (conn->sack_enabled)
			p->meta.tcp_options.sack_permitted = true;
	}
	if (conn->ts_enabled)
		p->meta.tcp_options.ts_present = true;

	// SACK blocks only in pure ACKs!

	// write data to packet buffer
	p->len = payload_len + sizeof(struct tcp_header_no_options)
		 + calc_tcp_options_len(&p->meta.tcp_options);

	if (p->len + sizeof(struct ipv4_header) + sizeof(struct ethernet_header) > PKT_SIZE) {
		assert(!"TCP segment larger than packet buffer");
		release_pkt(p);
		return NULL;
	}

	p->offset = PKT_SIZE - p->len;
	size_t data_offset = PKT_SIZE - payload_len;
	// a SYN occupies the first sequence number, data follows it
	uint32_t data_seq = (uint32_t)seq + ((p->meta.tcp_flags & TCP_SYN) ? 1 : 0);
	read_from_snd_buff(&conn->snd_buffer, data_seq, p->data + data_offset, payload_len);

	////////////////// DO THIS AFTER ATUALLY SENDING THE PACKET ?!!!//////////////
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	// if retransmission
	if (tcp_seq_before((uint32_t)seq, sb->snd_nxt)) {
		conn->rtt_timing =
		    false; // Karn: an ACK can't tell the original and retransmission apart
	} else {
		// on active open to a peer that doesn't support timestamps, stack falsly thinks
		// we'll get a timestamp and timing disabled we lose RTT calculation of our original
		// SYN, acceptable...
		if (!conn->ts_enabled && !conn->rtt_timing
		    && seq_len > 0) { // time one segment per round trip
			conn->rtt_timing = true;
			conn->rtt_seq = (uint32_t)seq;
			conn->rtt_start_ms = now_ms_32();
		}
		sb->snd_nxt += seq_len;
	}
	struct tcp_context *cntx = (struct tcp_context *)conn->tcp_layer->context;
	if ((p->meta.tcp_flags & TCP_ACK) && conn->ack_pending) {
		conn->ack_pending = false;
		cancel_timer(cntx->timer_mgr, conn->del_ack_timer);
	}
	arm_tcp_data_timer_if_idle(conn, conn->rto_timer, conn->rto_interval);

	///////////////////////////////////////////////////////
	return p;
}

// No packet for a segment that's due (the pool is empty). With data in flight, its ACK or the
// RTO runs the send decision again. With nothing in flight nothing would: the data, SYN or FIN
// would wait for the app's next write or the peer's next segment, maybe forever
static void tcp_retry_snd_later(struct tcp_ipv4_conn *conn)
{
	arm_tcp_data_timer_if_idle(conn, conn->snd_retry_timer, TCP_SND_RETRY_MS);
}

struct pkt *tcp_try_get_pkt(void *s)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)s;
	tcp_lock_conn(conn);
	if (!tcp_conn_alive(conn)) {
		tcp_unlock_conn(conn);
		return NULL;
	}

	struct byte_snd_buffer *buff = &conn->snd_buffer;
	struct pkt *p;

	// check if there's lost data to retransmit.
	// the hole at snd_una always goes out: the fast retransmit, NewReno's partial-ACK
	// retransmission, and the first segment after an RTO. Further holes only while cwnd - pipe
	// has room for them.
	uint32_t rxt_seq;
	uint32_t rxt_len;
	if (tcp_next_retransmission(conn, &rxt_seq, &rxt_len)) {
		// a lost hole in data sent after the last loss event: a new event
		if (buff->c_state == FAST_RECOVERY && !tcp_seq_before(rxt_seq, buff->recover))
			tcp_loss_event(conn);
		if (rxt_seq != buff->snd_una && tcp_cwnd_room(conn) < rxt_len) {
			tcp_unlock_conn(conn);
			return NULL;
		}
		p = create_tcp_packet(conn, rxt_seq, rxt_len); // no packet: the RTO is armed
		if (p) {
			buff->rxt_nxt += rxt_len;
			if (conn->is_wndw_probing)
				stop_wndw_probing(conn);
		}
		tcp_unlock_conn(conn);
		return p;
	}

	// new data from snd_nxt
	uint32_t snd_seq = buff->snd_nxt;

	uint32_t tail_seq = buff->snd_una + (uint32_t)buff->used_bytes + buff->ctrl_count;
	uint32_t bytes_ready = tail_seq - snd_seq;
	if (bytes_ready == 0) {
		tcp_unlock_conn(conn);
		return NULL;
	}

	// usable: what the peer's window and cwnd both allow. wnd_room: the peer's window alone
	bool in_flight = buff->snd_nxt != buff->snd_una;
	uint32_t usable_wndw = 1; // SYN_SENT: just the SYN
	uint32_t wnd_room = 1;
	if (conn->state != SYN_SENT) {
		uint32_t peer_wndw = 0;
		usable_wndw = usable_window(conn, &peer_wndw);
		uint32_t sent_unacked = buff->snd_nxt - buff->snd_una;
		wnd_room = peer_wndw > sent_unacked ? peer_wndw - sent_unacked : 0;
	}
	if (usable_wndw == 0) {
		// with data in flight its ACKs (or the RTO) re-run this decision
		if (!in_flight)
			start_wndw_probing(conn);
		tcp_unlock_conn(conn);
		return NULL;
	}

	// a SYN/FIN coming up within less than an MSS: send up to and including it
	if (buff->ctrl_count > 0 && tcp_seq_after_eq(buff->ctrl[0].seq, snd_seq)) {
		uint32_t len_to_reach_ctrl = (buff->ctrl[0].seq - snd_seq) + 1;
		if (usable_wndw >= len_to_reach_ctrl && conn->snd_mss > len_to_reach_ctrl) {
			p = create_tcp_packet(conn, snd_seq, len_to_reach_ctrl);
			if (p && conn->is_wndw_probing)
				stop_wndw_probing(conn);
			if (!p && !in_flight)
				tcp_retry_snd_later(conn);
			tcp_unlock_conn(conn);
			return p;
		}
	}

	// sender-side silly window avoidance: send when
	uint32_t mss = conn->snd_mss;
	uint32_t len;
	if (bytes_ready >= mss && usable_wndw >= mss)
		len = mss; // 1. a full segment fits
	else if (bytes_ready <= usable_wndw)
		len = bytes_ready; // 2. everything queued fits
	else if (usable_wndw == wnd_room && wnd_room >= buff->max_snd_wnd / 2)
		len =
		    usable_wndw; // 3. half the largest window the peer ever offered (a peer with a
				 //    small buffer); not when cwnd is the limit: ACKs will come
	else if (conn->sws_override)
		len = usable_wndw; // 4. the persist timer fired with the window open
	else {
		// wait: for ACKs if data is in flight, else for the persist timer (rule 4)
		if (!in_flight)
			start_wndw_probing(conn);
		tcp_unlock_conn(conn);
		return NULL;
	}

	// Nagle (RFC 9293): while data is in flight, hold segments smaller than an MSS; its
	// ACK re-runs this decision. The last data with our FIN went out through the branch above,
	// which Nagle doesn't hold: holding it would only delay the close
	if (conn->nagle && len < mss && in_flight) {
		tcp_unlock_conn(conn);
		return NULL;
	}

	p = create_tcp_packet(conn, snd_seq, len);
	if (p && conn->is_wndw_probing)
		stop_wndw_probing(conn);
	if (p)
		conn->sws_override = false;
	else if (!in_flight)
		tcp_retry_snd_later(conn);
	tcp_unlock_conn(conn);

	return p;
}

// Arm the persist timer, unless it's already running: restarting it on every refused send
// would let a peer that keeps sending small window updates postpone the rule 4 send forever.
// A zero window starts at the RTO and backs off (it's probed); an open but small one waits
// the SWS override timeout (it's then sent into)
void start_wndw_probing(struct tcp_ipv4_conn *conn)
{
	struct byte_snd_buffer *sb = &conn->snd_buffer;
	assert(sb->snd_nxt == sb->snd_una); // armed only with nothing in flight
	bool zero_wnd = sb->snd_wnd == 0;

	// already armed: don't restart it, or a peer's small window updates will keep postponing
	// override! only exception: armed for a zero window that has since opened a little
	if (conn->is_wndw_probing && !(conn->zwp_zero_wnd && !zero_wnd))
		return;

	conn->is_wndw_probing = true;
	conn->sws_override = false;
	conn->zwp_zero_wnd = zero_wnd;
	conn->zwp_interval = zero_wnd ? conn->rto_interval : TCP_SWS_OVERRIDE_MS;
	if (conn->zwp_interval > TCP_MAX_ZWP_MS)
		conn->zwp_interval = TCP_MAX_ZWP_MS;

	tcp_arm_data_timer(conn, conn->zwp_timer, conn->zwp_interval);
}

// data went out: its ACK drives the next decision
void stop_wndw_probing(struct tcp_ipv4_conn *conn)
{
	struct timer_manager *timer_mgr =
	    ((struct tcp_context *)conn->tcp_layer->context)->timer_mgr;
	conn->is_wndw_probing = false;
	cancel_timer(timer_mgr, conn->zwp_timer);
}

pkt_result tcp_send_packet(struct stack *stack, struct pkt *p)
{
	pkt_result r = stack->tcp_layer->send_down(stack->tcp_layer, p);

	// edit rcv_next, start timers, etc?
	return r;
}

// switching nagle off mid-connection could free small segments it was
// holding => let the send path decide again
void tcp_conn_set_nagle(void *sock, bool enabled)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)sock;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);
	d.notify_TX_snd = conn->nagle && !enabled;
	conn->nagle = enabled;
	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &d);
}

// queues our FIN, once, in the states that send one
static void tcp_end_snd_locked(struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d)
{
	struct byte_snd_buffer *buff = &conn->snd_buffer;
	if (buff->shutdown)
		return;

	// change state before sending out FIN
	// avoids ACK of our FIN coming in at stale state
	if (conn->state == ESTABLISHED)
		tcp_set_state_locked(conn, FIN_WAIT_1, d);
	else if (conn->state == CLOSE_WAIT)
		tcp_set_state_locked(conn, LAST_ACK, d);
	else
		return; // not in a state that sends a FIN

	buff->shutdown = true;
	pthread_cond_broadcast(&buff->cond); // writers blocked on a full buffer: no more writing
	sndbuf_insert_ghost_byte(buff, TCP_FIN);
	d->notify_TX_snd = true;
}

void tcp_end_snd(void *sock)
{
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)sock;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);
	tcp_end_snd_locked(conn, &d);
	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &d);
}

// close(): unlike tcp_end_snd, nobody reads again. Unread data is lost, so the peer gets a
// RST instead of a FIN, new data that arrives later gets one too in process_tcp_segment.
// A connect still in SYN_SENT stops there (RFC 9293 3.10.4), which wakes socket_connect.
// Threads blocked in receive wake up and get -1.
//  Otherwise it's a normal close, and an orphan left in FIN_WAIT_2 times out
void tcp_close_conn(struct stack *stack, void *sock)
{
	(void)stack;
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)sock;
	struct tcp_deferred_work d = {0};
	struct pkt *p = NULL;

	pthread_mutex_lock(&conn->lock);
	conn->user_closed = true;
	pthread_cond_broadcast(&conn->rcv_buffer.cond);
	if (conn->state == SYN_SENT) {
		tcp_reset_conn_locked(conn, NULL, 0, &d);
	} else if (conn->rcv_buffer.contiguous_bytes > 0 && tcp_conn_alive(conn)
		   && conn->state != TIME_WAIT) {
		p = allocate_pkt();
		tcp_reset_conn_locked(conn, p, conn->snd_buffer.snd_nxt, &d);
	} else {
		tcp_end_snd_locked(conn, &d);
		// shut down earlier and already in FIN_WAIT_2: the timeout starts now
		if (conn->state == FIN_WAIT_2)
			d.start_fin_wait_2_timer = true;
	}
	pthread_mutex_unlock(&conn->lock);

	if (p)
		release_pkt(p); // allocation ref; the RST, if any, holds its own
	tcp_execute_deffered_work(conn, &d);
}

ssize_t tcp_write_to_snd_buff(struct stack *stack, void *sock, struct send_request *req)
{
	(void)stack; // part of the socket_ops signature
	if (!req || !req->data || req->len < 1)
		return -EINVAL;

	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)sock;
	struct tcp_deferred_work d = {0};

	pthread_mutex_lock(&conn->lock);
	ssize_t r = blocking_write_to_snd_buff(&conn->snd_buffer, req->data, req->len, conn);
	if (r > 0)
		d.notify_TX_snd = true;
	else if (r < 0)
		// aborted or closed: why. Otherwise our FIN is queued already (end_send)
		r = conn->aborted || conn->user_closed ? tcp_conn_error_locked(conn) : -EPIPE;
	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &d);
	return r;
}

ssize_t tcp_read_from_rcv_buff(void *sock, size_t len, unsigned char *buff)
{
	if (len < 1 || !buff)
		return -EINVAL;
	struct tcp_ipv4_conn *conn = (struct tcp_ipv4_conn *)sock;
	struct tcp_deferred_work d = {0};
	pthread_mutex_lock(&conn->lock);

	struct byte_reassembly_rcv_buffer *b = &conn->rcv_buffer;

	ssize_t r = blocking_read_from_rcv_buff(&conn->rcv_buffer, buff, len);
	if (r < 0) {
		r = tcp_conn_error_locked(conn); // aborted, or closed meanwhile
		pthread_mutex_unlock(&conn->lock);
		return r;
	}
	uint32_t peer_room = b->rcv_wnd; // what the peer may still send
	b->rcv_wnd = calc_rcv_wnd_sws(conn);

	// window update: worth a segment once the read at least doubles what the peer may send,
	// as Linux's tcp_cleanup_rbuf does. That covers a closed window reopening, without an
	// extra ACK per read while the window is wide open. calc_rcv_wnd_sws already holds back
	// increases smaller than min(MSS, buffer / 2) (receiver SWS avoidance, RFC 9293 3.8.6.2.2)
	if (b->rcv_wnd > 0 && b->rcv_wnd >= 2 * peer_room) {
		struct pkt *p = allocate_pkt();
		if (p) {
			tcp_create_ack_reply(
			    p, conn, &d); // SEND WINDOW UPDATE!; retains pkt for d->pkt_snd_now
			release_pkt(p);
		}
	}

	pthread_mutex_unlock(&conn->lock);
	tcp_execute_deffered_work(conn, &d);
	return r;
}
