#pragma once
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct pkt;

/* condition used for blocking reads from rcv_buff (read from snd_buff only when q'd
=> packet always available, never block)
Should also use for blocking writes to snd_buff!
(write to rcv_buff simply fails and packet dropped when full) */
struct pkt_ring_buffer {
	struct pkt **packets; // array of pkt pointers!
	uint32_t head;
	uint32_t tail;
	pthread_mutex_t lock;
	pthread_cond_t cond;
	size_t length;
	bool closed; // no more writes; blocking reads return NULL once it's empty
};

#ifdef __cplusplus
extern "C" {
#endif

struct pkt_ring_buffer *create_init_pkt_ring_buffer(size_t size);
void destroy_pkt_ring_buffer(struct pkt_ring_buffer *b);
bool write_to_pkt_buffer(struct pkt_ring_buffer *buff, struct pkt *packet);
struct pkt *read_pkt_buffer(struct pkt_ring_buffer *buff);	    // TX
struct pkt *read_pkt_buffer_blocking(struct pkt_ring_buffer *buff); // RX
void close_pkt_buffer(struct pkt_ring_buffer *buff);

#ifdef __cplusplus
}
#endif
