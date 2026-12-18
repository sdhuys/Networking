#include "timer_worker.h"
#include "stack.h"
#include "stack_runtime.h"
#include "timer.h"
#include <poll.h>
#include <stdint.h>
#include <unistd.h>

// arg: the stack_runtime. Returns once it is stopping (set, then the timer event_fd written)
void *start_timers_loop(void *arg)
{
	struct stack_runtime *rt = arg;
	struct timer_manager *timer_mgr = rt->stack->timer_mgr;
	struct pollfd pfd = {.fd = timer_mgr->event_fd, .events = POLLIN};
	while (!atomic_load(&rt->stopping)) {
		int timeout_ms = get_timeout(timer_mgr);
		if (timeout_ms == 0) {
			execute_exp_timers(timer_mgr);
			continue;
		}
		int poll_r = poll(&pfd, 1, timeout_ms);
		if (poll_r > 0 && pfd.revents & POLLIN) {
			uint64_t x;
			read(pfd.fd, &x, sizeof(x)); // drain eventfd
		}
		execute_exp_timers(timer_mgr);
	}
	return NULL;
}