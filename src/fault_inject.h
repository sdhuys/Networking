#pragma once
#include <stdbool.h>

// Fault injection, only compiled where STACK_FAULT_INJECTION is defined
// (interop_peer in CMakeLists.txt); no other build drops on purpose.
// Implementation in tests/fakes/fake_random.c, takes its drop rate from the test
// (fake_set_drop_percent) or the environment (STACK_DROP_PCT).

#ifdef __cplusplus
extern "C" {
#endif

// true when the next outgoing TCP segment should be dropped
bool fault_drop_tx(void);

#ifdef __cplusplus
}
#endif
