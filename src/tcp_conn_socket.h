#pragma once
#include "address_types.h"
#include "byte_ring_buffers.h"
#include "pkt_result.h"
#include "queue.h"
#include "tcp_common_types.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

extern const struct socket_ops tcp_conn_ops;

#define TCP_INIT_RTO_MS 1000
#define TCP_DEL_ACK_MS 200
#define TCP_OOW_ACK_RATELIMIT_MS 500 // min gap between ACKs to unacceptable segments
#define TCP_INIT_CWND_MSS_MULT 10
#define TCP_WND_FIELD_MAX 0xFFFF
#define TCP_MAX_WND_SCALE 14		// per RFC 7323
#define TCP_DEFAULT_BUFFER_SIZE 0x80000 // 512KB
#define TCP_MAX_BUFFER_SIZE 0x80000	// useful when we implement dynamic buffer growth
#define TCP_TIMEWAIT_MS 60000		// 1 min time_wait
#define TCP_FIN_WAIT_2_MS 60000		// after close()
#define TCP_MAX_RTO_MS 60000
#define TCP_MIN_RTO_MS 200 // less than RFC's 1sec, but better for fast links (following Linux)
#define TCP_MAX_ZWP_MS 60000
#define TCP_SWS_OVERRIDE_MS 200 // time out to override sender side sws holds
#define TCP_SND_RETRY_MS 50	// no packet for a segment (pool empty): try again after this

#define TCP_SYN_TIMEOUTS_MAX 8	 // SYN / SYN-ACK: at least 3 minutes (RFC 9293, 3.8.3)
#define TCP_DATA_TIMEOUTS_MAX 10 // data: at least 100 s (RFC 9293, 3.8.3)
#define TCP_ZWP_UNANSWERED_MAX 10

typedef enum {
	CLOSED,
	SYN_SENT,     // Sent SYN, waiting for SYN+ACK
	SYN_RECEIVED, // Received SYN, sent SYN+ACK
	ESTABLISHED,  // Connection established
	CLOSE_WAIT,   // Received FIN from remote, waiting for application close
	FIN_WAIT_1,   // Application closed, sent FIN, waiting for ACK
	FIN_WAIT_2,   // Received ACK of FIN, waiting for remote FIN
	CLOSING,      // Simultaneous close, sent FIN, waiting for ACK of FIN
	LAST_ACK,     // Waiting for ACK of our FIN after close
	TIME_WAIT     // Waiting for 2*MSL (maximum segment lifetime) before releasing
} tcp_connection_state;

struct timer;
struct pkt;
struct tcp_segment;
struct stack;
struct send_request;

struct tcp_ipv4_conn {
	pthread_mutex_t
	    lock; // global lock for state checks/transitions (e.g., ESTABLISHED -> FIN_WAIT)
	pthread_cond_t estblshd_cond; // broadcast for connect/accept

	struct byte_reassembly_rcv_buffer rcv_buffer;
	struct byte_snd_buffer snd_buffer;
	struct timer *rto_timer;
	uint32_t rto_interval;	// Current Retransmission Timeout value
	uint8_t rto_timeouts;	// RTO expiries in a row without progress (snd buffer lock)
	uint8_t rto_unanswered; // RTO expiries in a row without any ACK from the peer

	ipv4_address_t local_addr;
	ipv4_address_t extern_addr;
	uint16_t local_port;
	uint16_t extern_port;

	atomic_uint ref_count;
	tcp_connection_state state;
	bool aborted;	  // RST sent or received
	int err;	  // why it was aborted: a positive errno value (ECONNRESET...), 0 if not
	bool user_closed; // close() called: nobody reads again (data that arrives gets a RST),
			  // still send queued data

	uint32_t iss; // initial Send Sequence
	uint32_t irs; // initial Receive Sequence

	uint32_t rcv_mss; // local mss
	uint32_t snd_mss; // peer's advertised mss (adjusted to effective MSS by substracting TS
			  // option len if enabled)

	// features & options
	uint32_t ts_recent;	// the last TSval received from peer (to echo back in TSecr)
	uint32_t last_ack_sent; // ACK of the last segment we sent (RFC 7323 Last.ACK.sent)
				// always initialised together with rcv_buff->rcv_next
	// RTT estimation (RFC 6298), in ms. Kept scaled so the 1/8 and 1/4 steps don't lose
	// precision on small RTTs (Jacobson): srtt8 = 8 * SRTT, rttvar4 = 4 * RTTVAR
	uint32_t srtt8;
	uint32_t rttvar4;
	bool rtt_measured; // false until the first sample
	// timing one segment at a time, for connections without timestamps (Karn's algorithm)
	bool rtt_timing;
	uint32_t rtt_seq;      // first sequence number of the timed segment
	uint32_t rtt_start_ms; // when it was sent

	bool ece_enabled; // set during handshake

	bool wscale_enabled;
	uint8_t dup_ack_cnt;
	bool sack_enabled;
	bool ts_enabled;

	// ACK controls
	bool ack_pending; // signifies timer is running
	struct timer *del_ack_timer;
	int8_t in_order_full_seg_count;
	uint64_t last_oow_ack_ms; // when we last ACKed an unacceptable segment

	// route
	struct route *route;

	// refs
	struct nw_layer *tcp_layer;
	struct tcp_ipv4_listener *lstnr;

	// TX queue flag
	bool queued_for_snd;

	// Persist timer (RFC 9293 3.8.6.1, RFC 1122 4.2.3.4). Runs while data waits, nothing is
	// in flight and the peer's window lets nothing out: a zero window (it then sends probes)
	// or one too small for the send rules (it then lets a small segment out, rule 4).
	// Nothing in flight means no ACK will come to re-run the send decision by itself.
	struct timer *zwp_timer;
	bool is_wndw_probing; // the persist timer is armed
	bool sws_override;    // it fired with the window open: send what fits (rule 4)
	bool zwp_zero_wnd;    // armed for a zero window (probe, back off), not a small one
	uint32_t zwp_interval;
	uint8_t zwp_unanswered; // probes sent since the last ACK from the peer (snd buffer lock)

	// The packet pool had no packet for a segment that was due, and nothing is in flight: no
	// ACK or RTO will run the send decision again, so this timer does
	struct timer *snd_retry_timer;

	bool nagle; // Nagle's algorithm (RFC 9293 3.7.4); off by default, tcp_set_nagle

	// TIME_WAIT, and FIN_WAIT_2 after close(): a peer whose FIN never comes would otherwise
	// keep an orphaned connection forever (nothing of ours is in flight to time out)
	struct timer *time_wait_timer;

	// doesn't include TIME_WAIT timer!!
	bool data_timers_cancelled;

	// Intrusive data structures
	struct queue_node q_node; // listener's accept_q
};

// work that must be done after state transition, after releasing lock
struct tcp_deferred_work {
	bool cancel_snd_timers; // RTO + zero-window probe
	bool cancel_del_ack;
	bool enter_time_wait;	     // move to the TIME_WAIT table, start the TIME_WAIT timer
	bool leave_time_wait;	     // remove from the TIME_WAIT table, stop its timer
	bool start_fin_wait_2_timer; // orphaned in FIN_WAIT_2: start the timeout (time_wait_timer)
	bool unhash;		     // remove from main conn_htable
	bool abort;
	bool abort_rst; // with abort: tell the peer (abort_tcp_conn's send_rst)

	struct pkt *pkt_snd_now;
	bool notify_TX_snd;
};

#ifdef __cplusplus
extern "C" {
#endif

struct tcp_ipv4_conn *create_init_tcp_connection(struct tcp_conn_id *id,
						 struct nw_layer *tcp,
						 struct route *route);
void server_init_tcp_connection(struct tcp_ipv4_conn *conn, struct tcp_segment *seg);
void client_init_tcp_connection(struct tcp_ipv4_conn *conn);
void delayed_ack_callback(void *c);
void zwp_callback(void *c);
void snd_retry_callback(void *c);
void rto_callback(void *c);
void time_wait_callback(void *c);
void stop_wndw_probing(struct tcp_ipv4_conn *conn);
void start_wndw_probing(struct tcp_ipv4_conn *conn);

void tcp_create_ack_reply(struct pkt *p, struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d);
void destroy_tcp_conn(struct tcp_ipv4_conn *conn);
uint32_t generate_random_iss();
uint32_t tcp_effective_snd_mss(bool peer_mss_present,
			       uint16_t peer_mss,
			       uint32_t rcv_mss,
			       bool ts_enabled);
uint32_t tcp_calc_rcv_mss(const struct route *route);
void tcp_init_snd_wnd(struct tcp_ipv4_conn *conn,
		      struct tcp_segment *seg,
		      uint32_t snd_wnd_upd_ack);

pkt_result process_tcp_segment(struct pkt *p,
			       struct tcp_segment *seg,
			       struct tcp_ipv4_conn *conn,
			       struct tcp_deferred_work *out_d);

void tcp_syn_to_snd_buff(struct tcp_ipv4_conn *conn);
void tcp_syn_to_snd_buff_deferred(struct tcp_ipv4_conn *conn, struct tcp_deferred_work *d);

void write_pkt_tcp_general_metadata(struct tcp_ipv4_conn *conn, struct pkt *p);
void tcp_init_packet_addresses(struct pkt *pkt, struct tcp_ipv4_conn *conn);

void tcp_transition_to_state(struct tcp_ipv4_conn *conn, tcp_connection_state state);
void tcp_set_state_locked(struct tcp_ipv4_conn *conn,
			  tcp_connection_state state,
			  struct tcp_deferred_work *d);
void tcp_execute_deffered_work(struct tcp_ipv4_conn *conn, const struct tcp_deferred_work *d);

void retain_tcp_conn(struct tcp_ipv4_conn *conn);
void release_tcp_conn(struct tcp_ipv4_conn *conn);
void q_retain_tcp_conn(struct queue_node *n);
void q_release_tcp_conn(struct queue_node *n);

void tcp_retain_conn(void *s);
void tcp_release_conn(void *s);
void tcp_lock_conn(void *s);
void tcp_unlock_conn(void *s);
struct pkt *tcp_try_get_pkt(void *s);
pkt_result tcp_send_packet(struct stack *stack, struct pkt *p);
bool tcp_is_snd_queued(void *s);
void tcp_set_snd_queued(void *s, bool v);
void tcp_end_snd(void *sock);
void tcp_conn_set_nagle(void *sock, bool enabled);
void tcp_close_conn(struct stack *stack, void *sock);

void abort_tcp_conn(struct tcp_ipv4_conn *conn, bool send_rst);
// what a call that can't go on returns, as a negative errno value: -EBADF after close(), else
// why the connection was aborted. Caller holds conn->lock
int tcp_conn_error_locked(struct tcp_ipv4_conn *conn);

static inline bool tcp_conn_alive(struct tcp_ipv4_conn *conn)
{
	return conn->state != CLOSED;
}

// app checks this flag, should still be able to read data in buffer when connection closed
static inline bool tcp_conn_is_aborted(struct tcp_ipv4_conn *conn)
{
	return conn->aborted;
}

// also sets last_ack_sent to make sure we always have correct initial comparison value for
// ts_recent checks
static inline void tcp_init_rcv_nxt(struct tcp_ipv4_conn *conn, uint32_t irs)
{
	conn->rcv_buffer.rcv_nxt = irs + 1;
	conn->last_ack_sent = conn->rcv_buffer.rcv_nxt;
}

ssize_t tcp_write_to_snd_buff(struct stack *stack, void *sock, struct send_request *req);
ssize_t tcp_read_from_rcv_buff(void *sock, size_t len, unsigned char *buff);

#ifdef __cplusplus
}
#endif
