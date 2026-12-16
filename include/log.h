#pragma once

// Stack logging. One line per call: "[tag] message\n".
//
// The level is fixed when the stack is compiled: calls above STACK_LOG_LEVEL are removed by
// the compiler, arguments included, so a LOG_DEBUG in a hot path costs nothing in a normal
// build. Set it with -DSTACK_LOG_LEVEL=LOG_LVL_DEBUG (CMake: -DSTACK_LOG_LEVEL=DEBUG).
//
//   LOG_ERR    something failed that shouldn't: a device or system call error, a broken setup
//   LOG_WARN   the stack is short of a local resource, or gave up on something
//   LOG_INFO   rare, expected events worth seeing by default: startup, app progress
//   LOG_DEBUG  per-packet and per-connection detail: drop reasons, state changes, ARP
//
// fmt must be a string literal: "[%s] " fmt "\n" only compiles with one, so data from the
// network can't end up as a format string. Pass it as an argument: LOG_DEBUG("x", "%s", s).
//
// Output goes to stderr unless stack_log_set_output() points it elsewhere. This is the one
// place to change when the stack moves (printk in the kernel, a UART on bare metal).

#include <stdio.h>

#define LOG_LVL_NONE 0
#define LOG_LVL_ERR 1
#define LOG_LVL_WARN 2
#define LOG_LVL_INFO 3
#define LOG_LVL_DEBUG 4

#ifndef STACK_LOG_LEVEL
#define STACK_LOG_LEVEL LOG_LVL_INFO
#endif

#ifdef __cplusplus
extern "C" {
#endif

// out: where log lines go from now on. NULL discards them. Not set: stderr.
void stack_log_set_output(FILE *out);

void stack_log_write(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#ifdef __cplusplus
}
#endif

#define STACK_LOG(lvl, tag, fmt, ...)                                                              \
	do {                                                                                       \
		if ((lvl) <= STACK_LOG_LEVEL)                                                      \
			stack_log_write("[%s] " fmt "\n", tag, ##__VA_ARGS__);                     \
	} while (0)

#define LOG_ERR(tag, fmt, ...) STACK_LOG(LOG_LVL_ERR, tag, fmt, ##__VA_ARGS__)
#define LOG_WARN(tag, fmt, ...) STACK_LOG(LOG_LVL_WARN, tag, fmt, ##__VA_ARGS__)
#define LOG_INFO(tag, fmt, ...) STACK_LOG(LOG_LVL_INFO, tag, fmt, ##__VA_ARGS__)
#define LOG_DEBUG(tag, fmt, ...) STACK_LOG(LOG_LVL_DEBUG, tag, fmt, ##__VA_ARGS__)

// LOG_DEBUG("arp", "who-has " IPV4_FMT, IPV4_ARGS(ip));
#define IPV4_FMT "%u.%u.%u.%u"
#define IPV4_ARGS(a) (a)[0], (a)[1], (a)[2], (a)[3]
#define MAC_FMT "%02x:%02x:%02x:%02x:%02x:%02x"
#define MAC_ARGS(m) (m)[0], (m)[1], (m)[2], (m)[3], (m)[4], (m)[5]
