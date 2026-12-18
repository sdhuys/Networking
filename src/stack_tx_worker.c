#include "buffer_pool.h"
#include "log.h"
#include "pkt.h"
#include "pkt_result.h"
#include "pkt_ring_buffer.h"
#include "socket_manager.h"
#include "stack.h"
#include "stack_runtime.h"
#include <pthread.h>

// arg: the stack_runtime. Returns once it is stopping (set, then q->cond broadcast under q->lock)
void *stack_transmission_loop(void *arg)
{
	struct stack_runtime *rt = arg;
	struct stack *stack = rt->stack;
	struct socket_manager *mgr = stack->sock_manager;
	struct socket_h_q *q = mgr->send_down_sock_q;
	while (1) {
		pthread_mutex_lock(&q->lock);
		while (q->len == 0 && !atomic_load(&rt->stopping)) {
			pthread_cond_wait(&q->cond, &q->lock);
		}
		pthread_mutex_unlock(&q->lock);
		if (atomic_load(&rt->stopping))
			return NULL;
		while (1) {
			struct socket_handle h = dequeue_sock_snd_down_q(mgr);
			if (!h.sock)
				break;

			pkt_result res;
			struct pkt *p;
			while ((p = h.ops->try_get_pkt(h.sock)) != NULL) {
				res = h.ops->send_pkt(stack, p);
				release_pkt(p);
				log_pkt_result("tx", res);
			}
			release_socket(h);
		}
	}
}