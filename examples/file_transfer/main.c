// Example: the stack on tap0 sends a file to itself over loopback (app.c), then exits.
// Needs root (or CAP_NET_ADMIN) to create tap0. Run it from the repository root: it sends
// testing_files/snd2.JPG and writes what it receives to testing_files/rcv.JPG.

#include "api.h"
#include "app.h"
#include "log.h"
#include <pthread.h>

static void *client_thread(void *arg)
{
	client_app(arg);
	return NULL;
}

static void *server_thread(void *arg)
{
	server_app(arg);
	return NULL;
}

int main(void)
{
	struct stack_config cfg = {
	    .tap_name = "tap0",
	    .tap_ip = {192, 168, 100, 1},
	    .stack_ip = {192, 168, 100, 2},
	    .mask = {255, 255, 255, 0},
	    .mac = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
	    .mtu = 1500,
	};
	struct stack *stack = stack_create(&cfg);
	if (!stack)
		return 1;
	if (stack_start(stack) < 0) {
		stack_destroy(stack);
		return 2;
	}

	pthread_t client, server;
	pthread_create(&server, NULL, server_thread, stack);
	pthread_create(&client, NULL, client_thread, stack);
	pthread_join(client, NULL);
	pthread_join(server, NULL);
	LOG_INFO("app", "done");
	stack_destroy(stack);
	return 0;
}
