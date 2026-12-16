// stack_create and stack_start (include/api.h): a stack on a Linux tap device, run by its
// own threads. The one place that knows how a stack is put together and run.

#include "api.h"
#include "buffer_pool.h"
#include "common_layer_defs.h"
#include "ethernet.h"
#include "hash.h"
#include "log.h"
#include "nw_interface.h"
#include "routing_table.h"
#include "stack.h"
#include "stack_constructor.h"
#include "stack_tx_worker.h"
#include "tap.h"
#include "timer_worker.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
	read_from_interface(arg);
	return NULL;
}

static void *ingress_thread(void *arg)
{
	process_ingress_q_packets(arg);
	return NULL;
}

static int start_thread(void *(*fn)(void *), void *arg)
{
	pthread_t t;
	int err = pthread_create(&t, NULL, fn, arg);
	if (err) {
		LOG_ERR("stack", "stack_start: pthread_create: %s", strerror(err));
		return -1;
	}
	pthread_detach(t);
	return 0;
}

int stack_start(struct stack *stack)
{
	if (!stack)
		return -1;
	if (start_thread(reader_thread, stack->if_layer) < 0
	    || start_thread(ingress_thread, stack->if_layer) < 0
	    || start_thread(start_timers_loop, stack) < 0
	    || start_thread(stack_transmission_loop, stack) < 0)
		return -1;
	return 0;
}
