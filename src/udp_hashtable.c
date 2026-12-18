#include "udp_hashtable.h"
#include "hash.h"
#include "socket_manager.h"
#include "udp_socket.h"
#include <stdlib.h>
#include <string.h>

// Sockets can share a port when their addresses differ: one bound to any address and others
// bound to specific ones. False if the address is taken.
bool add_to_udp_hashtable(struct udp_ipv4_sckt_htable *htable, struct udp_ipv4_socket *socket)
{
	uint32_t hash = calc_udp_hash(socket->local_port, htable);

	pthread_mutex_lock(&htable->bucket_locks[hash]);

	struct udp_ipv4_sckt_htable_node *node = htable->buckets[hash];
	while (node != NULL) {
		struct udp_ipv4_socket *other = node->socket;
		if (other->local_port == socket->local_port
		    && memcmp(other->local_addr, socket->local_addr, IPV4_ADDR_LEN) == 0) {
			pthread_mutex_unlock(&htable->bucket_locks[hash]);
			return false;
		}
		node = node->next;
	}
	struct udp_ipv4_sckt_htable_node *new_node = malloc(
	    sizeof(struct udp_ipv4_sckt_htable_node));
	if (new_node == NULL) {
		pthread_mutex_unlock(&htable->bucket_locks[hash]);
		return false;
	}
	retain_udp_socket(socket);

	new_node->socket = socket;
	new_node->next = htable->buckets[hash];
	htable->buckets[hash] = new_node;
	pthread_mutex_unlock(&htable->bucket_locks[hash]);
	return true;
}

// The socket for a datagram to addr:port: the one bound to addr itself if there is one, else
// one bound to any address. Retained.
struct udp_ipv4_socket *query_udp_hashtable(struct udp_ipv4_sckt_htable *htable,
					    uint16_t port,
					    ipv4_address_t addr)
{
	uint32_t hash = calc_udp_hash(port, htable);
	pthread_mutex_t *bucket_lock = &(htable->bucket_locks[hash]);
	pthread_mutex_lock(bucket_lock);

	struct udp_ipv4_socket *found = NULL;
	for (struct udp_ipv4_sckt_htable_node *n = htable->buckets[hash]; n; n = n->next) {
		struct udp_ipv4_socket *socket = n->socket;
		if (socket->local_port != port)
			continue;
		pthread_mutex_lock(&socket->lock);
		bool closed = socket->state == UDP_CLOSED;
		pthread_mutex_unlock(&socket->lock);
		if (closed)
			continue;
		if (memcmp(socket->local_addr, addr, IPV4_ADDR_LEN) == 0) {
			found = socket; // the exact address wins
			break;
		}
		if (is_wildcard_addr(socket->local_addr))
			found = socket;
	}
	if (found)
		retain_udp_socket(found);
	pthread_mutex_unlock(bucket_lock);
	return found;
}

// whether any socket in the table has this port
bool udp_port_used(struct udp_ipv4_sckt_htable *htable, uint16_t port)
{
	uint32_t hash = calc_udp_hash(port, htable);
	pthread_mutex_lock(&htable->bucket_locks[hash]);
	bool used = false;
	for (struct udp_ipv4_sckt_htable_node *n = htable->buckets[hash]; n && !used; n = n->next)
		used = n->socket->local_port == port;
	pthread_mutex_unlock(&htable->bucket_locks[hash]);
	return used;
}

bool remove_from_udp_hashtable(struct udp_ipv4_sckt_htable *htable, struct udp_ipv4_socket *socket)
{
	uint32_t hash = calc_udp_hash(socket->local_port, htable);

	pthread_mutex_t *lock = &(htable->bucket_locks[hash]);
	pthread_mutex_lock(lock);

	struct udp_ipv4_sckt_htable_node *node = htable->buckets[hash];
	struct udp_ipv4_sckt_htable_node *prev = NULL;
	while (node != NULL) {
		if (node->socket == socket) {
			if (prev != NULL)
				prev->next = node->next;
			else
				htable->buckets[hash] = node->next;

			release_udp_socket(node->socket);
			free(node);
			pthread_mutex_unlock(lock);
			return true;
		}
		prev = node;
		node = node->next;
	}
	pthread_mutex_unlock(lock);
	return false;
}

uint32_t calc_udp_hash(uint16_t port, struct udp_ipv4_sckt_htable *htable)
{
	unsigned char data[2];
	data[0] = port & 0xFF;
	data[1] = (port >> 8) & 0xFF;
	return hash_table(data, sizeof(data)) & (htable->buckets_amount - 1);
}

struct udp_ipv4_sckt_htable *create_udp_ipv4_sckt_htable(size_t size)
{
	// enforce only power of 2 sizes
	if (size == 0 || (size & (size - 1)) != 0)
		return NULL;

	struct udp_ipv4_sckt_htable *udp_htable = malloc(sizeof(*udp_htable));
	if (!udp_htable)
		return NULL;

	udp_htable->buckets_amount = size;

	pthread_mutex_t *bckt_locks = malloc(sizeof(pthread_mutex_t) * size);
	if (!bckt_locks) {
		free(udp_htable);
		return NULL;
	}

	for (size_t i = 0; i < size; i++)
		pthread_mutex_init(&bckt_locks[i], NULL);

	udp_htable->bucket_locks = bckt_locks;

	struct udp_ipv4_sckt_htable_node **buckets = calloc(
	    size, sizeof(struct udp_ipv4_sckt_htable_node *));
	if (!buckets) {
		free(bckt_locks);
		free(udp_htable);
		return NULL;
	}

	udp_htable->buckets = buckets;
	return udp_htable;
}

void destroy_udp_ipv4_sckt_htable(struct udp_ipv4_sckt_htable *htable)
{
	if (!htable)
		return;
	for (uint32_t i = 0; i < htable->buckets_amount; i++) {
		struct udp_ipv4_sckt_htable_node *node = htable->buckets[i];
		while (node) {
			struct udp_ipv4_sckt_htable_node *next = node->next;
			release_udp_socket(node->socket);
			free(node);
			node = next;
		}
		pthread_mutex_destroy(&htable->bucket_locks[i]);
	}
	free(htable->bucket_locks);
	free(htable->buckets);
	free(htable);
}
