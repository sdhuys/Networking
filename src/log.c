#include "log.h"
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>

static _Atomic(FILE *) log_out;
static atomic_bool log_out_set;

void stack_log_set_output(FILE *out)
{
	atomic_store(&log_out, out);
	atomic_store(&log_out_set, true);
}

void stack_log_write(const char *fmt, ...)
{
	FILE *out = atomic_load(&log_out_set) ? atomic_load(&log_out) : stderr;
	if (!out)
		return;

	// one vfprintf per line: stdio locks the stream for the call, so lines from different
	// threads don't interleave
	va_list ap;
	va_start(ap, fmt);
	vfprintf(out, fmt, ap);
	va_end(ap);
}
