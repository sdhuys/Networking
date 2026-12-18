// Link-time wrappers for malloc and calloc (unit tests only: -Wl,--wrap=malloc,--wrap=calloc),
// so a test can make one chosen allocation fail and check the code that has to handle it.
#include "fake_env.h"
#include <stddef.h>

void *__real_malloc(size_t size);
void *__real_calloc(size_t n, size_t size);

// allocations left on this thread before the one that fails; -1: none fails
static _Thread_local long fail_countdown = -1;

void fake_fail_alloc_after(long n)
{
	fail_countdown = n;
}

static int should_fail(void)
{
	if (fail_countdown < 0)
		return 0;
	return fail_countdown-- == 0;
}

void *__wrap_malloc(size_t size)
{
	return should_fail() ? NULL : __real_malloc(size);
}

void *__wrap_calloc(size_t n, size_t size)
{
	return should_fail() ? NULL : __real_calloc(n, size);
}
