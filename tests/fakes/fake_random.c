// Test replacement for src/random.c. chance() is only used by send_tcp_down to drop
// outgoing segments on purpose. Tests and the interop peer control the drop rate here
// (default 0) instead of the hard-coded 5%, so losses happen where the test puts them.
// The drops come from a seeded xorshift: the same seed and the same sequence of sends drop
// the same segments. With one fixed seed every run repeats one loss pattern, so benchmarks
// should run over several seeds (STACK_DROP_SEED).

#include "fake_env.h"
#include "random.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#define DEFAULT_SEED 0x12345678u

static _Atomic uint8_t drop_percent = 0;
static _Atomic uint32_t rng_state = DEFAULT_SEED;

void fake_set_drop_percent(uint8_t percent)
{
	atomic_store(&drop_percent, percent > 100 ? 100 : percent);
}

void fake_set_drop_seed(uint32_t seed)
{
	// spread small seeds (1, 2, 3...) over all bits first: xorshift started from a value with
	// few bits set gives small, similar numbers for its first draws
	uint32_t x = seed;
	x ^= x >> 16;
	x *= 0x85ebca6bu;
	x ^= x >> 13;
	x *= 0xc2b2ae35u;
	x ^= x >> 16;
	// 0 (only seed 0 mixes to 0) means the default seed: xorshift stuck at 0 would drop
	// every segment
	atomic_store(&rng_state, x ? x : DEFAULT_SEED);
}

void fake_drop_from_env(void)
{
	const char *v = getenv("STACK_DROP_PCT");
	if (v)
		fake_set_drop_percent((uint8_t)atoi(v));
	const char *s = getenv("STACK_DROP_SEED");
	if (!s || !*s)
		return;
	uint32_t seed;
	if (strcmp(s, "random") == 0) {
		// a new loss pattern each run; printed, so a run worth a second look can be
		// repeated
		if (getrandom(&seed, sizeof(seed), 0) != (ssize_t)sizeof(seed))
			seed = 0;
		fprintf(stderr, "STACK_DROP_SEED=%u\n", seed);
	} else {
		seed = (uint32_t)strtoul(s, NULL, 0);
	}
	fake_set_drop_seed(seed);
}

static uint32_t next_random(void)
{
	// xorshift32: deterministic for a given sequence of calls
	uint32_t x = atomic_load(&rng_state);
	uint32_t n;
	do {
		n = x;
		n ^= n << 13;
		n ^= n >> 17;
		n ^= n << 5;
	} while (!atomic_compare_exchange_weak(&rng_state, &x, n));
	return n;
}

bool chance(uint8_t prob)
{
	(void)prob; // the stack's own rate is ignored
	uint8_t p = atomic_load(&drop_percent);
	if (p == 0)
		return false;
	return (next_random() % 100) < p;
}
