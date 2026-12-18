#include "buffer_pool.h"
#include "container_of.h"
#include "log.h"
#include "pkt.h"
#include "tcp_options.h"
#include <assert.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

alignas(64) static unsigned char buffer_pool[PKT_BUFF_POOL_SIZE][PKT_SIZE];
static struct pkt pkt_pool[PKT_BUFF_POOL_SIZE];
static struct pkt *free_pkt_stack[PKT_BUFF_POOL_SIZE];
static int top_free_index;
static pthread_mutex_t pool_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pool_not_empty = PTHREAD_COND_INITIALIZER;
// A dry spell starts when an allocation finds the pool empty and ends once a sixteenth of the
// pool is free again. One warning at each end, with the misses counted in between, instead of
// one per failed allocation: a pool hovering at empty would otherwise warn on every packet.
// All under pool_mutex.
#define POOL_RECOVERED_FREE (PKT_BUFF_POOL_SIZE / 16)
static bool pool_dry;
static unsigned long dry_failed; // allocate_pkt() calls that returned NULL
static unsigned long dry_waits;	 // allocate_pkt_wait() calls that had to wait

// caller holds pool_mutex; returns true if this miss starts a dry spell
static bool note_pool_empty(void)
{
	bool first = !pool_dry;
	if (first) {
		pool_dry = true;
		dry_failed = 0;
		dry_waits = 0;
	}
	return first;
}

void init_buffer_pool()
{
	pthread_mutex_lock(&pool_mutex);

	for (int i = 0; i < PKT_BUFF_POOL_SIZE; i++) {
		pkt_pool[i].data = buffer_pool[i];
		pkt_pool[i].ref_count = 0;
		free_pkt_stack[i] = &pkt_pool[i];
		pkt_pool[i].pool_index = i;
	}
	top_free_index = PKT_BUFF_POOL_SIZE - 1;
	pool_dry = false;

	pthread_mutex_unlock(&pool_mutex);
}

// A packet leaves the pool with nothing from its previous use: no metadata (tcp options
// included), an empty buffer view and one reference
static void init_allocated_pkt(struct pkt *p)
{
	p->offset = 0;
	p->len = 0;
	atomic_init(&p->ref_count, 1);
	p->q_node.nxt = Q_NODE_UNLINKED;
	// memset, not a compound literal: it zeroes the padding too, so tests can compare bytes
	memset(&p->meta, 0, sizeof(p->meta));
	p->meta.if_index = IF_INDEX_UNSET;
}

// blocks until a packet is free, only for interface reader thread. stop is checked under the
// pool lock before each wait, so a stop set before interrupt_pkt_waiters() is never missed
struct pkt *allocate_pkt_wait(bool (*stop)(void *), void *arg)
{
	pthread_mutex_lock(&pool_mutex);
	if (top_free_index < 0) {
		if (note_pool_empty())
			LOG_WARN("pool",
				 "all %d packet buffers in use, interface reader waiting",
				 PKT_BUFF_POOL_SIZE);
		dry_waits++;
	}
	while (top_free_index < 0) {
		if (stop(arg)) {
			pthread_mutex_unlock(&pool_mutex);
			return NULL;
		}
		pthread_cond_wait(&pool_not_empty, &pool_mutex);
	}
	struct pkt *p = free_pkt_stack[top_free_index--];
	pthread_mutex_unlock(&pool_mutex);
	init_allocated_pkt(p);
	return p;
}

// has to be called when stack is stopped, otherwise it could wait on cond variable forever and stop
// check never runs
void interrupt_pkt_waiters(void)
{
	pthread_mutex_lock(&pool_mutex);
	pthread_cond_broadcast(&pool_not_empty);
	pthread_mutex_unlock(&pool_mutex);
}

// sets ref_count to 1 (implicit retain)
struct pkt *allocate_pkt()
{
	pthread_mutex_lock(&pool_mutex);

	if (top_free_index < 0) {
		bool first = note_pool_empty();
		dry_failed++;
		pthread_mutex_unlock(&pool_mutex);
		if (first)
			LOG_WARN("pool",
				 "all %d packet buffers in use, allocations failing",
				 PKT_BUFF_POOL_SIZE);
		return NULL;
	}
	struct pkt *p = free_pkt_stack[top_free_index--];
	pthread_mutex_unlock(&pool_mutex);
	init_allocated_pkt(p);

	return p;
}

void release_pkt(struct pkt *pkt)
{
	unsigned int old = atomic_fetch_sub(&pkt->ref_count, 1);
	assert(old > 0);

	if (old == 1) {
		bool recovered = false;
		unsigned long failed = 0, waits = 0;
		pthread_mutex_lock(&pool_mutex);
		free_pkt_stack[++top_free_index] = pkt;
		if (pool_dry && top_free_index + 1 >= POOL_RECOVERED_FREE) {
			pool_dry = false;
			recovered = true;
			failed = dry_failed;
			waits = dry_waits;
		}
		pthread_cond_signal(&pool_not_empty);
		pthread_mutex_unlock(&pool_mutex);
		if (recovered)
			LOG_WARN(
			    "pool",
			    "recovered (%d free): %lu allocations failed, reader waited %lu times",
			    POOL_RECOVERED_FREE,
			    failed,
			    waits);
	}
}

void retain_pkt(struct pkt *pkt)
{
	atomic_fetch_add(&pkt->ref_count, 1);
}

void q_release_pkt(struct queue_node *n)
{
	struct pkt *p = CONTAINER_OF(n, struct pkt, q_node);
	release_pkt(p);
}

void q_retain_pkt(struct queue_node *n)
{
	struct pkt *p = CONTAINER_OF(n, struct pkt, q_node);
	retain_pkt(p);
}
