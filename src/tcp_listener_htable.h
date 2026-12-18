#pragma once
#include "address_types.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

struct tcp_ipv4_listener;
struct tcp_ipv4_listener_node;

struct tcp_ipv4_listener_node {
	struct tcp_ipv4_listener *listener;
	struct tcp_ipv4_listener_node *next;
};

struct tcp_ipv4_listener_htable {
	struct tcp_ipv4_listener_node **buckets;
	uint32_t buckets_amount;
	pthread_mutex_t *bucket_locks; // lock per bucket
};

#ifdef __cplusplus
extern "C" {
#endif

bool add_to_tcp_listener_hashtable(struct tcp_ipv4_listener_htable *htable,
				   struct tcp_ipv4_listener *socket);
struct tcp_ipv4_listener *query_tcp_listener_hashtable(struct tcp_ipv4_listener_htable *htable,
						       uint16_t port,
						       ipv4_address_t addr);
bool remove_from_tcp_listener_hashtable(struct tcp_ipv4_listener_htable *htable,
					struct tcp_ipv4_listener *socket);
uint32_t calc_tcp_listener_hash(uint16_t port, struct tcp_ipv4_listener_htable *htable);
struct tcp_ipv4_listener_htable *create_tcp_ipv4_listener_htable(size_t size);
void destroy_tcp_ipv4_listener_htable(struct tcp_ipv4_listener_htable *htable);
bool tcp_listener_port_used(struct tcp_ipv4_listener_htable *htable, uint16_t port);

#ifdef __cplusplus
}
#endif