#include "stack_constructor.h"
#include "api.h"
#include "arp.h"
#include "buffer_pool.h"
#include "common_layer_defs.h"
#include "container_of.h"
#include "ethernet.h"
#include "icmp.h"
#include "ipv4.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "routing_table.h"
#include "socket_manager.h"
#include "sockfd_manager.h"
#include "stack.h"
#include "tcp.h"
#include "tcp_conn_htable.h"
#include "tcp_conn_socket.h"
#include "tcp_listener_htable.h"
#include "timer.h"
#include "udp.h"
#include "udp_hashtable.h"
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TCP_LISTNR_HTBL_SIZE 1024
#define UDP_SCKT_HTBL_SIZE 1024
#define ICMP_SCKT_HTBL_SIZE 16

#define TCP_EST_CONN_HTBL_SIZE 4096
#define TCP_WAIT_CONN_HTBLE_SIZE 2048

#define INGRESS_QUEUE_CAP 512

_Static_assert(INGRESS_QUEUE_CAP < PKT_BUFF_POOL_SIZE,
	       "the ingress queue must not be able to hold the whole packet pool");

// Everything with a fixed size lives here, in one allocation: the layers, their up/down links,
// the contexts and the socket manager. What's left has a create function of its own, each
// checked; on any failure the half-built stack goes through destruct_stack
struct stack_parts {
	struct stack stack;

	struct nw_layer interface, eth, arp, ip, icmp, udp, tcp;
	struct nw_layer *interface_ups[1];
	struct nw_layer *eth_ups[2], *eth_downs[1];
	struct nw_layer *arp_downs[1];
	struct nw_layer *ip_ups[3], *ip_downs[1];
	struct nw_layer *icmp_downs[1], *udp_downs[1], *tcp_downs[1];

	struct interface_context if_ctx;
	struct ethernet_context eth_ctx;
	struct arp_context arp_ctx;
	struct ipv4_context ip_ctx;
	struct icmp_context icmp_ctx;
	struct udp_context udp_ctx;
	struct tcp_context tcp_ctx;

	struct socket_manager sock_mgr;
	struct socket_h_q snd_q;
	struct sockfd_manager fd_mgr;
};

static void set_layer(struct nw_layer *l,
		      char *name,
		      pkt_result (*down_fn)(struct nw_layer *, struct pkt *),
		      pkt_result (*up_fn)(struct nw_layer *, struct pkt *),
		      struct nw_layer **ups,
		      size_t ups_count,
		      struct nw_layer **downs,
		      size_t downs_count,
		      void *context)
{
	l->name = name;
	l->send_down = down_fn;
	l->rcv_up = up_fn;
	l->ups = ups;
	l->ups_count = ups_count;
	l->downs = downs;
	l->downs_count = downs_count;
	l->context = context;
}

struct stack *construct_stack(struct nw_interface *interfaces,
			      size_t if_count,
			      struct static_route *statics,
			      size_t static_count)
{
	if (if_count < 1)
		return NULL;

	// routes, packets and lookups refer to interfaces by their position in this array
	for (size_t i = 0; i < if_count; i++)
		interfaces[i].index = i;

	struct stack_parts *sp = calloc(1, sizeof(*sp));
	if (!sp)
		return NULL;
	struct stack *stack = &sp->stack;
	struct socket_manager *smgr = &sp->sock_mgr;

	// nothing below can fail: destruct_stack may rely on these being set
	stack->if_layer = &sp->interface;
	stack->icmp_layer = &sp->icmp;
	stack->udp_layer = &sp->udp;
	stack->tcp_layer = &sp->tcp;
	stack->sock_manager = smgr;
	smgr->send_down_sock_q = &sp->snd_q;
	pthread_mutex_init(&sp->snd_q.lock, NULL);
	pthread_cond_init(&sp->snd_q.cond, NULL);
	pthread_mutex_init(&smgr->bind_lock, NULL);

	set_layer(&sp->interface,
		  IF_NAME,
		  &gen_interface_transmit,
		  &send_up_to_ethernet,
		  sp->interface_ups,
		  1,
		  NULL,
		  0,
		  &sp->if_ctx);
	sp->interface_ups[0] = &sp->eth;
	sp->if_ctx.interfaces = interfaces;
	sp->if_ctx.if_amount = if_count;

	set_layer(&sp->eth,
		  ETH_NAME,
		  &send_frame_down,
		  &receive_frame_up,
		  sp->eth_ups,
		  2,
		  sp->eth_downs,
		  1,
		  &sp->eth_ctx);
	sp->eth_ups[0] = &sp->arp;
	sp->eth_ups[1] = &sp->ip;
	sp->eth_downs[0] = &sp->interface;
	sp->eth_ctx.nw_ifs = interfaces;
	sp->eth_ctx.if_count = if_count;

	set_layer(&sp->arp,
		  ARP_NAME,
		  &send_arp_down,
		  &receive_arp_up,
		  NULL,
		  0,
		  sp->arp_downs,
		  1,
		  &sp->arp_ctx);
	sp->arp_downs[0] = &sp->eth;
	sp->arp_ctx.nw_ifs = interfaces;
	sp->arp_ctx.if_count = if_count;

	set_layer(&sp->ip,
		  IPV4_NAME,
		  &send_ipv4_down,
		  &receive_ipv4_up,
		  sp->ip_ups,
		  3,
		  sp->ip_downs,
		  1,
		  &sp->ip_ctx);
	sp->ip_ups[0] = &sp->icmp;
	sp->ip_ups[1] = &sp->udp;
	sp->ip_ups[2] = &sp->tcp;
	sp->ip_downs[0] = &sp->eth;
	sp->ip_ctx.arp_layer = &sp->arp;
	sp->ip_ctx.nw_ifs = interfaces;
	sp->ip_ctx.if_count = if_count;

	set_layer(&sp->icmp,
		  ICMP_NAME,
		  &send_icmp_down,
		  &receive_icmp_up,
		  NULL,
		  0,
		  sp->icmp_downs,
		  1,
		  &sp->icmp_ctx);
	sp->icmp_downs[0] = &sp->ip;
	sp->icmp_ctx.sock_manager = smgr;

	set_layer(&sp->udp,
		  UDP_NAME,
		  &send_udp_down,
		  &receive_udp_up,
		  NULL,
		  0,
		  sp->udp_downs,
		  1,
		  &sp->udp_ctx);
	sp->udp_downs[0] = &sp->ip;
	sp->udp_ctx.sock_manager = smgr;
	sp->udp_ctx.nw_ifs = interfaces;
	sp->udp_ctx.if_count = if_count;

	set_layer(&sp->tcp,
		  TCP_NAME,
		  &send_tcp_down,
		  &receive_tcp_up,
		  NULL,
		  0,
		  sp->tcp_downs,
		  1,
		  &sp->tcp_ctx);
	sp->tcp_downs[0] = &sp->ip;
	sp->tcp_ctx.socket_manager = smgr;
	sp->tcp_ctx.nw_ifs = interfaces;
	sp->tcp_ctx.if_count = if_count;

	// the parts with their own create functions, in the order destruct_stack undoes them
	stack->routing_table = create_routing_table(interfaces, if_count, statics, static_count);
	stack->timer_mgr = create_timer_manager();
	sp->if_ctx.ingress_q = create_q(q_release_pkt, q_retain_pkt, INGRESS_QUEUE_CAP);
	if (!stack->routing_table || !stack->timer_mgr || !sp->if_ctx.ingress_q)
		goto fail;
	sp->ip_ctx.routing_table = stack->routing_table;
	sp->udp_ctx.routing_table = stack->routing_table;
	sp->tcp_ctx.routing_tbl = stack->routing_table;
	sp->arp_ctx.timer_mgr = stack->timer_mgr;
	sp->tcp_ctx.timer_mgr = stack->timer_mgr;

	sp->arp_ctx.arp_table = create_arp_table(&sp->arp, ARP_NODE_PENDING_PKT_CAP);
	smgr->udp_ipv4_sckt_htable = create_udp_ipv4_sckt_htable(UDP_SCKT_HTBL_SIZE);
	smgr->icmp_ipv4_sckt_htable = create_udp_ipv4_sckt_htable(ICMP_SCKT_HTBL_SIZE);
	smgr->tcp_ipv4_listener_htable = create_tcp_ipv4_listener_htable(TCP_LISTNR_HTBL_SIZE);
	smgr->tcp_ipv4_conn_htable = create_tcp_ipv4_conn_htable(TCP_EST_CONN_HTBL_SIZE);
	smgr->tcp_ipv4_conn_time_wait_htable = create_tcp_ipv4_conn_htable(
	    TCP_WAIT_CONN_HTBLE_SIZE);
	if (!sp->arp_ctx.arp_table || !smgr->udp_ipv4_sckt_htable || !smgr->icmp_ipv4_sckt_htable
	    || !smgr->tcp_ipv4_listener_htable || !smgr->tcp_ipv4_conn_htable
	    || !smgr->tcp_ipv4_conn_time_wait_htable)
		goto fail;

	if (sockfd_manager_init(&sp->fd_mgr) < 0)
		goto fail;
	smgr->sockfd_manager = &sp->fd_mgr;

	return stack;

fail:
	destruct_stack(stack);
	return NULL;
}

// Closes what an app left open, the way close_socket would, then aborts every connection still
// in a table (orphans closing down, TIME_WAIT). A peer that may still think its connection is
// open gets a RST: nothing will answer it again. Each lets go of its references (timers,
// tables, queued sends), so the connections and sockets free themselves
static void close_all_sockets(struct stack *stack)
{
	struct socket_manager *smgr = stack->sock_manager;
	if (smgr->sockfd_manager)
		for (int fd = 0; fd < MAX_SOCKETS; fd++)
			if (smgr->sockfd_manager->fd_sockets[fd].sock)
				close_socket(stack, fd);

	struct tcp_ipv4_conn_htable *tables[] = {smgr->tcp_ipv4_conn_htable,
						 smgr->tcp_ipv4_conn_time_wait_htable};
	for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
		struct tcp_ipv4_conn *conn;
		while (tables[i] && (conn = pop_any_tcp_conn(tables[i])) != NULL) {
			abort_tcp_conn(conn, conn->state != TIME_WAIT);
			release_tcp_conn(conn); // the table's reference
		}
	}

	struct socket_handle h;
	while ((h = dequeue_sock_snd_down_q(smgr)).sock)
		release_socket(h);
}

// Undoes construct_stack, on a stack whose threads are not running (never started, or stopped):
// closes every socket still open and frees everything. The interfaces array and its fds stay
// with the caller. NULL does nothing
void destruct_stack(struct stack *stack)
{
	if (!stack)
		return;
	struct stack_parts *sp = CONTAINER_OF(stack, struct stack_parts, stack);
	struct socket_manager *smgr = &sp->sock_mgr;

	close_all_sockets(stack);

	// the ARP table cancels its timers itself; then nothing should still be armed, but any
	// timer that is gives its owner's reference back here
	destroy_arp_table(sp->arp_ctx.arp_table);
	destroy_timer_manager(stack->timer_mgr);

	destroy_udp_ipv4_sckt_htable(smgr->udp_ipv4_sckt_htable);
	destroy_udp_ipv4_sckt_htable(smgr->icmp_ipv4_sckt_htable);
	destroy_tcp_ipv4_listener_htable(smgr->tcp_ipv4_listener_htable);
	destroy_tcp_ipv4_conn_htable(smgr->tcp_ipv4_conn_htable);
	destroy_tcp_ipv4_conn_htable(smgr->tcp_ipv4_conn_time_wait_htable);
	if (smgr->sockfd_manager)
		sockfd_manager_destroy(smgr->sockfd_manager);
	destroy_q(sp->if_ctx.ingress_q);
	destroy_routing_table(stack->routing_table);

	pthread_mutex_destroy(&smgr->bind_lock);
	pthread_cond_destroy(&sp->snd_q.cond);
	pthread_mutex_destroy(&sp->snd_q.lock);
	free(sp);
}
