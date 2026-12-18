#pragma once
// Controls for the link-time replacements of src/time_now.c and src/random.c.
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// fake_time.c (unit tests only)
uint64_t fake_clock_ms(void);
void fake_clock_advance(uint64_t ms);

// fake_alloc.c (unit tests only): the calling thread's malloc or calloc number n from now
// (0 = the next one) returns NULL, once; -1 turns it off
void fake_fail_alloc_after(long n);

// fake_random.c (all test builds): percentage of outgoing TCP segments the stack drops, and
// the seed that picks which ones (default: a fixed seed, the same drops every run)
void fake_set_drop_percent(uint8_t percent);
void fake_set_drop_seed(uint32_t seed); // 0: back to the default seed
void fake_drop_from_env(void);		// reads STACK_DROP_PCT and STACK_DROP_SEED

#ifdef __cplusplus
}
#endif
