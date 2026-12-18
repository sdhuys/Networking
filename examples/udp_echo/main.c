// Example: a UDP echo server. The stack runs on tap0 (192.168.100.2) and sends every datagram
// it gets on port 9001 back to where it came from. Needs root (or CAP_NET_ADMIN) to create
// tap0. Try it from the host:
//
//	nc -u 192.168.100.2 9001

#include "api.h"
#include "log.h"
#include <string.h>

#define ECHO_PORT 9001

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
	if (stack_start(stack) < 0)
		return 2;

	int fd = open_socket(stack, SOCK_UDP);
	int b = fd < 0 ? fd : socket_bind(stack, fd, NULL, ECHO_PORT);
	if (b < 0) {
		LOG_ERR("udp_echo", "opening port %d failed: %s", ECHO_PORT, strerror(-b));
		return 3;
	}
	LOG_INFO("udp_echo", "echoing on " IPV4_FMT ":%d", IPV4_ARGS(cfg.stack_ip), ECHO_PORT);

	unsigned char buf[2048];
	for (;;) {
		struct send_request req;
		ssize_t n = receive_from(stack, fd, buf, sizeof(buf), req.dest_ip, &req.dest_port);
		if (n < 0) {
			LOG_ERR("udp_echo", "receive failed: %s", strerror((int)-n));
			return 4;
		}
		LOG_INFO("udp_echo",
			 "%zd bytes from " IPV4_FMT ":%u",
			 n,
			 IPV4_ARGS(req.dest_ip),
			 req.dest_port);
		if (n == 0)
			continue; // nothing to send back
		req.data = buf;
		req.len = (size_t)n;
		ssize_t r = send_down(stack, fd, &req);
		if (r < 0)
			LOG_WARN("udp_echo",
				 "echo to " IPV4_FMT " failed: %s",
				 IPV4_ARGS(req.dest_ip),
				 strerror((int)-r));
	}
}
