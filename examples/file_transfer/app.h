#pragma once
#include "api.h"

#ifdef __cplusplus
extern "C" {
#endif

void client_app(struct stack *stack);
void server_app(struct stack *stack);

#ifdef __cplusplus
}
#endif
