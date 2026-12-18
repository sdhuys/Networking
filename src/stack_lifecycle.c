// stack_create, stack_start and stack_destroy (include/api.h): a stack on a Linux tap device,
// run by its own threads. The one place that knows how a stack is put together and run.

#include "api.h"
#include "buffer_pool.h"
#include "common_layer_defs.h"
#include "ethernet.h"
#include "hash.h"
#include "log.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "queue.h"
#include "routing_table.h"
#include "socket_manager.h"
#include "stack.h"
#include "stack_constructor.h"
#include "stack_runtime.h"
#include "stack_tx_worker.h"
#include "tap.h"
#include "timer.h"
#include "timer_worker.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

static pthread_once_t global_once = PTHREAD_ONCE_INIT;

// shared by all stacks in the process
static void global_init(void)
{
	hash_init();
	init_buffer_pool();
}

struct stack *stack_create(const struct stack_config *cfg)
{
	if (!cfg || !cfg->tap_name || strlen(cfg->tap_name) >= MAX_IF_NAME_LEN) {
		LOG_ERR("stack",
			"stack_create: tap name missing or longer than %d characters",
			MAX_IF_NAME_LEN - 1);
		return NULL;
	}
	// the tap reader reads at most MAX_ETH_FRAME_SIZE bytes; 68 is IPv4's minimum MTU
	if (cfg->mtu < 68 || cfg->mtu + sizeof(struct ethernet_header) > MAX_ETH_FRAME_SIZE) {
		LOG_ERR("stack",
			"stack_create: MTU %u outside 68..%zu",
			cfg->mtu,
			MAX_ETH_FRAME_SIZE - sizeof(struct ethernet_header));
		return NULL;
	}
	pthread_once(&global_once, global_init);

	char name[MAX_IF_NAME_LEN];
	snprintf(name, sizeof(name), "%s", cfg->tap_name);
	int fd = tap_setup(name, cfg->tap_ip, cfg->mask, cfg->mtu);
	if (fd < 0)
		return NULL; // tap_setup logged why

	// the tap, then loopback. construct_stack keeps a pointer to the array.
	struct nw_interface *ifs = calloc(2, sizeof(*ifs));
	if (!ifs) {
		close(fd);
		return NULL;
	}
	const ipv4_address_t lo_ip = {127, 0, 0, 1};
	const ipv4_address_t lo_mask = {255, 0, 0, 0};
	const mac_address_t lo_mac = {0};
	set_nw_if_struct(
	    &ifs[0], fd, name, cfg->mac, cfg->stack_ip, cfg->mask, cfg->mtu, tap_transmit, 0);
	set_nw_if_struct(&ifs[1],
			 -1,
			 "loopback",
			 lo_mac,
			 lo_ip,
			 lo_mask,
			 cfg->mtu,
			 loopback_transmit,
			 IF_NOARP | IF_LOOPBACK);

	// everything off the tap's subnet goes through the host (copied into the routing table)
	struct static_route default_route = {.prefix = {0}, .mask = {0}};
	memcpy(default_route.gateway, cfg->tap_ip, IPV4_ADDR_LEN);

	struct stack *stack = construct_stack(ifs, 2, &default_route, 1);
	if (!stack) {
		LOG_ERR("stack", "stack_create: building the stack failed");
		free(ifs);
		close(fd);
		return NULL;
	}
	LOG_INFO("stack",
		 "%s: stack " IPV4_FMT ", host " IPV4_FMT ", MTU %u",
		 name,
		 IPV4_ARGS(cfg->stack_ip),
		 IPV4_ARGS(cfg->tap_ip),
		 cfg->mtu);
	return stack;
}

static void *reader_thread(void *arg)
{
	struct stack_runtime *rt = arg;
	read_from_interface(rt->stack->if_layer, rt->stop_fd);
	return NULL;
}

static void *ingress_thread(void *arg)
{
	struct stack_runtime *rt = arg;
	process_ingress_q_packets(rt->stack->if_layer); // returns once the ingress queue is closed
	return NULL;
}

static void wake_fd(int fd)
{
	uint64_t one = 1;
	if (write(fd, &one, sizeof(one)) != sizeof(one))
		LOG_ERR("stack", "eventfd write: %s", strerror(errno));
}

// Wakes each thread so it sees it has to stop, then joins them. Leaves the ingress queue closed
static void stop_threads(struct stack_runtime *rt)
{
	struct stack *stack = rt->stack;
	atomic_store(&rt->stopping, true);

	wake_fd(rt->stop_fd);	 // the tap reader, in poll()
	interrupt_pkt_waiters(); // the tap reader, waiting for a free packet

	struct interface_context *ic = stack->if_layer->context;
	struct queue_node *n = close_q(ic->ingress_q); // the ingress thread
	while (n) {
		struct queue_node *next = n->nxt;
		n->nxt = Q_NODE_UNLINKED;
		q_release_pkt(n);
		n = next;
	}

	struct socket_h_q *snd_q = stack->sock_manager->send_down_sock_q; // the TX worker
	pthread_mutex_lock(&snd_q->lock);
	pthread_cond_broadcast(&snd_q->cond);
	pthread_mutex_unlock(&snd_q->lock);

	wake_fd(stack->timer_mgr->event_fd); // the timer thread, in poll()

	for (int i = 0; i < rt->thread_count; i++)
		pthread_join(rt->threads[i], NULL);
	rt->thread_count = 0;
}

int stack_start(struct stack *stack)
{
	if (!stack || stack->runtime)
		return -1;
	struct stack_runtime *rt = calloc(1, sizeof(*rt));
	if (!rt)
		return -1;
	rt->stack = stack;
	atomic_init(&rt->stopping, false);
	rt->stop_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (rt->stop_fd < 0) {
		LOG_ERR("stack", "stack_start: eventfd: %s", strerror(errno));
		free(rt);
		return -1;
	}
	stack->runtime = rt;

	void *(*fns[])(void *) = {
	    reader_thread, ingress_thread, start_timers_loop, stack_transmission_loop};
	_Static_assert(sizeof(fns) / sizeof(fns[0]) == sizeof(rt->threads) / sizeof(rt->threads[0]),
		       "one slot per thread");
	for (size_t i = 0; i < sizeof(fns) / sizeof(fns[0]); i++) {
		int err = pthread_create(&rt->threads[i], NULL, fns[i], rt);
		if (err) {
			LOG_ERR("stack", "stack_start: pthread_create: %s", strerror(err));
			stop_threads(rt); // those already running; stack_destroy frees the rest
			return -1;
		}
		rt->thread_count++;
	}
	return 0;
}

void stack_destroy(struct stack *stack)
{
	if (!stack)
		return;
	struct stack_runtime *rt = stack->runtime;
	if (rt) {
		stop_threads(rt);
		close(rt->stop_fd);
		free(rt);
		stack->runtime = NULL;
	}

	// stack_create's interface array and the tap's fd: construct_stack only borrowed them
	struct interface_context *ic = stack->if_layer->context;
	struct nw_interface *ifs = ic->interfaces;
	size_t if_count = ic->if_amount;

	destruct_stack(stack);
	for (size_t i = 0; i < if_count; i++)
		if (ifs[i].fd >= 0)
			close(ifs[i].fd);
	free(ifs);
}
