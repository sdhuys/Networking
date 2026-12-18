#pragma once
// The threads that run a stack on Linux (stack_lifecycle.c). Only this glue knows about them:
// a kernel or bare-metal port drives the same core from its own contexts instead.
#include <pthread.h>
#include <stdatomic.h>

struct stack;

struct stack_runtime {
	struct stack *stack;
	atomic_bool stopping; // checked by the TX and timer loops after each wake-up
	int stop_fd;	      // eventfd, written once to stop: wakes the tap reader's poll()
	pthread_t threads[4];
	int thread_count;
};
