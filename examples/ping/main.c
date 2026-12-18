// Example: ping from the stack, like the ping command, through a ping socket (SOCK_ICMP).
// The stack runs on tap0 (192.168.100.2); needs root (or CAP_NET_ADMIN) to create it.
//
//	sudo build/ping [address] [count]	default: the host's end of tap0, 4 pings
//
// Sends one echo request a second, prints each reply as it arrives, then the totals.

#include "api.h"
#include "log.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ICMP_ECHO_REQUEST 8
#define PAYLOAD_LEN 56 // as the ping command: 64 bytes of ICMP

// the ICMP message a ping socket sends and receives
struct echo {
	uint8_t type;
	uint8_t code;
	uint16_t checksum;	      // filled in by the stack
	uint16_t id;		      // filled in by the stack: the socket's identifier
	uint16_t seq;		      // network byte order
	uint8_t payload[PAYLOAD_LEN]; // starts with the time it was sent
};

static struct stack *stack;
static int sock;
static atomic_int received;

static double ms_since(const struct timespec *t)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (double)(now.tv_sec - t->tv_sec) * 1000.0 + (double)(now.tv_nsec - t->tv_nsec) / 1e6;
}

// prints the replies; the socket only gets the ones that carry its identifier
static void *receiver(void *arg)
{
	(void)arg;
	for (;;) {
		struct echo e;
		ipv4_address_t from;
		uint16_t id;
		ssize_t n = receive_from(stack, sock, (unsigned char *)&e, sizeof(e), from, &id);
		if (n < 0)
			return NULL;
		if (n < 8 + (ssize_t)sizeof(struct timespec))
			continue; // too short to be one of ours
		struct timespec sent;
		memcpy(&sent, e.payload, sizeof(sent));
		atomic_fetch_add(&received, 1);
		printf("%zd bytes from " IPV4_FMT ": icmp_seq=%u time=%.2f ms\n",
		       n,
		       IPV4_ARGS(from),
		       ntohs(e.seq),
		       ms_since(&sent));
		fflush(stdout);
	}
}

int main(int argc, char **argv)
{
	struct stack_config cfg = {
	    .tap_name = "tap0",
	    .tap_ip = {192, 168, 100, 1},
	    .stack_ip = {192, 168, 100, 2},
	    .mask = {255, 255, 255, 0},
	    .mac = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
	    .mtu = 1500,
	};
	ipv4_address_t target;
	memcpy(target, cfg.tap_ip, IPV4_ADDR_LEN);
	int count = 4;
	if ((argc > 1 && inet_pton(AF_INET, argv[1], target) != 1)
	    || (argc > 2 && (count = atoi(argv[2])) < 1)) {
		fprintf(stderr, "usage: %s [address] [count]\n", argv[0]);
		return 1;
	}

	stack = stack_create(&cfg);
	if (!stack || stack_start(stack) < 0)
		return 2;
	sock = open_socket(stack, SOCK_ICMP); // the first send picks a free echo identifier
	if (sock < 0) {
		LOG_ERR("ping", "opening a ping socket failed: %s", strerror(-sock));
		return 3;
	}
	pthread_t t;
	pthread_create(&t, NULL, receiver, NULL);
	pthread_detach(t);

	printf("PING " IPV4_FMT ": %d data bytes\n", IPV4_ARGS(target), PAYLOAD_LEN);
	for (int seq = 1; seq <= count; seq++) {
		struct echo e = {.type = ICMP_ECHO_REQUEST, .seq = htons((uint16_t)seq)};
		struct timespec now;
		clock_gettime(CLOCK_MONOTONIC, &now);
		memcpy(e.payload, &now, sizeof(now));
		struct send_request req = {.data = (unsigned char *)&e, .len = sizeof(e)};
		memcpy(req.dest_ip, target, IPV4_ADDR_LEN);
		ssize_t r = send_down(stack, sock, &req);
		if (r < 0)
			LOG_ERR("ping", "sending icmp_seq=%d failed: %s", seq, strerror((int)-r));
		sleep(1); // the last reply gets a second too
	}

	int got = atomic_load(&received);
	printf("--- " IPV4_FMT " ping statistics ---\n", IPV4_ARGS(target));
	printf("%d packets transmitted, %d received, %d%% packet loss\n",
	       count,
	       got,
	       (count - got) * 100 / count);
	return got > 0 ? 0 : 1;
}
