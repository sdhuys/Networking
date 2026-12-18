#include "tcp_listener_htable.h"
#include "hash.h"
#include "socket_manager.h"
#include "tcp_listener_socket.h"
#include <stdlib.h>
#include <string.h>

// The table holds every bound TCP socket that isn't connected, listening or not, so that it
// owns its address. Sockets can share a port when their addresses differ: one bound to any
// address and others bound to specific ones. False if the address is taken.
bool add_to_tcp_listener_hashtable(struct tcp_ipv4_listener_htable *htable,
				   struct tcp_ipv4_listener *listener)
{
	uint32_t hash = calc_tcp_listener_hash(listener->local_port, htable);

	pthread_mutex_lock(&htable->bucket_locks[hash]);

	struct tcp_ipv4_listener_node *node = htable->buckets[hash];
	while (node != NULL) {
		struct tcp_ipv4_listener *other = node->listener;
		if (other->local_port == listener->local_port
		    && memcmp(other->local_addr, listener->local_addr, IPV4_ADDR_LEN) == 0) {
			pthread_mutex_unlock(&htable->bucket_locks[hash]);
			return false;
		}
		node = node->next;
	}

	struct tcp_ipv4_listener_node *new_node = malloc(sizeof(struct tcp_ipv4_listener_node));
	if (new_node == NULL) {
		pthread_mutex_unlock(&htable->bucket_locks[hash]);
		return false;
	}
	retain_tcp_listener(listener);

	new_node->listener = listener;
	new_node->next = htable->buckets[hash];
	htable->buckets[hash] = new_node;
	pthread_mutex_unlock(&htable->bucket_locks[hash]);
	return true;
}

// The listener for a segment to addr:port: the one listening on addr itself if there is one,
// else one listening on any address. Sockets that are only bound don't count. Retained.
struct tcp_ipv4_listener *query_tcp_listener_hashtable(struct tcp_ipv4_listener_htable *htable,
						       uint16_t port,
						       ipv4_address_t addr)
{
	uint32_t hash = calc_tcp_listener_hash(port, htable);
	pthread_mutex_t *bucket_lock = &(htable->bucket_locks[hash]);
	pthread_mutex_lock(bucket_lock);

	struct tcp_ipv4_listener *found = NULL;
	for (struct tcp_ipv4_listener_node *n = htable->buckets[hash]; n; n = n->next) {
		struct tcp_ipv4_listener *l = n->listener;
		if (l->local_port != port || atomic_load(&l->state) != TCP_SOCK_LISTENING)
			continue;
		if (memcmp(l->local_addr, addr, IPV4_ADDR_LEN) == 0) {
			found = l; // the exact address wins
			break;
		}
		if (is_wildcard_addr(l->local_addr))
			found = l;
	}
	if (found)
		retain_tcp_listener(found);
	pthread_mutex_unlock(bucket_lock);
	return found;
}

// whether any socket in the table, bound or listening, has this port
bool tcp_listener_port_used(struct tcp_ipv4_listener_htable *htable, uint16_t port)
{
	uint32_t hash = calc_tcp_listener_hash(port, htable);
	pthread_mutex_lock(&htable->bucket_locks[hash]);
	bool used = false;
	for (struct tcp_ipv4_listener_node *n = htable->buckets[hash]; n && !used; n = n->next)
		used = n->listener->local_port == port;
	pthread_mutex_unlock(&htable->bucket_locks[hash]);
	return used;
}

bool remove_from_tcp_listener_hashtable(struct tcp_ipv4_listener_htable *htable,
					struct tcp_ipv4_listener *listener)
{
	uint32_t hash = calc_tcp_listener_hash(listener->local_port, htable);

	pthread_mutex_t *bucket_lock = &(htable->bucket_locks[hash]);
	pthread_mutex_lock(bucket_lock);

	struct tcp_ipv4_listener_node *node = htable->buckets[hash];
	struct tcp_ipv4_listener_node *prev = NULL;
	while (node != NULL) {
		if (node->listener == listener) {
			if (prev != NULL)
				prev->next = node->next;
			else
				htable->buckets[hash] = node->next;

			release_tcp_listener(listener);
			free(node);
			pthread_mutex_unlock(bucket_lock);
			return true;
		}
		prev = node;
		node = node->next;
	}
	pthread_mutex_unlock(bucket_lock);
	return false;
}

uint32_t calc_tcp_listener_hash(uint16_t port, struct tcp_ipv4_listener_htable *htable)
{
	unsigned char data[2];
	data[0] = port & 0xFF;
	data[1] = (port >> 8) & 0xFF;
	return hash_table(data, sizeof(data)) & (htable->buckets_amount - 1);
}

struct tcp_ipv4_listener_htable *create_tcp_ipv4_listener_htable(size_t size)
{
	// enforce only power of 2 sizes
	if (size == 0 || (size & (size - 1)) != 0)
		return NULL;

	struct tcp_ipv4_listener_htable *tcp_lstnr_htable = malloc(sizeof(*tcp_lstnr_htable));
	if (!tcp_lstnr_htable)
		return NULL;

	tcp_lstnr_htable->buckets_amount = size;

	pthread_mutex_t *bckt_locks = malloc(sizeof(pthread_mutex_t) * size);
	if (!bckt_locks) {
		free(tcp_lstnr_htable);
		return NULL;
	}

	for (size_t i = 0; i < size; i++)
		pthread_mutex_init(&bckt_locks[i], NULL);

	tcp_lstnr_htable->bucket_locks = bckt_locks;

	struct tcp_ipv4_listener_node **buckets = calloc(size, sizeof(*buckets));
	if (!buckets) {
		free(bckt_locks);
		free(tcp_lstnr_htable);
		return NULL;
	}

	tcp_lstnr_htable->buckets = buckets;
	return tcp_lstnr_htable;
}

void destroy_tcp_ipv4_listener_htable(struct tcp_ipv4_listener_htable *htable)
{
	if (!htable)
		return;
	for (uint32_t i = 0; i < htable->buckets_amount; i++) {
		struct tcp_ipv4_listener_node *node = htable->buckets[i];
		while (node) {
			struct tcp_ipv4_listener_node *next = node->next;
			release_tcp_listener(node->listener);
			free(node);
			node = next;
		}
		pthread_mutex_destroy(&htable->bucket_locks[i]);
	}
	free(htable->bucket_locks);
	free(htable->buckets);
	free(htable);
}
