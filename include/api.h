#pragma once
#include "address_types.h"
#include "send_request.h"
#include "socket_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct stack;

// ---- Starting a stack ----
//
// A stack runs on a Linux tap device, on threads of its own:
//
//	struct stack_config cfg = {
//	    .tap_name = "tap0",
//	    .tap_ip = {192, 168, 100, 1}, // the host's end of the tap
//	    .stack_ip = {192, 168, 100, 2},
//	    .mask = {255, 255, 255, 0},
//	    .mac = {0x02, 0, 0, 0, 0, 0x01},
//	    .mtu = 1500,
//	};
//	struct stack *s = stack_create(&cfg);
//	stack_start(s);
//	... sockets (below) ...
//
// The stack reaches its own subnet directly and everything else through tap_ip, and also
// gets a loopback interface, 127.0.0.1/8. It can't be stopped: it runs until the process
// exits.

struct stack_config {
	const char *tap_name;	 // at most 15 characters
	ipv4_address_t tap_ip;	 // the host's address on the tap, and the stack's gateway
	ipv4_address_t stack_ip; // the stack's address
	ipv4_address_t mask;
	mac_address_t mac; // the stack's MAC address
	uint32_t mtu;	   // usually 1500; refused if a whole frame doesn't fit a packet buffer
};

#ifdef __cplusplus
extern "C" {
#endif

// Creates and configures the tap device (needs root or CAP_NET_ADMIN) and builds a stack on
// it. Nothing runs yet. NULL on failure, with the reason in the log.
struct stack *stack_create(const struct stack_config *cfg);
// Starts the stack's threads: tap reader, ingress, transmit and timers. Call it once.
// 0, or -1 if a thread couldn't be started.
int stack_start(struct stack *stack);

// ---- Sockets ----
//
// open_listener opens a socket of the given type on local_port:
//	SOCK_TCP   listens: accept_connection takes the connections
//	SOCK_UDP   gets the datagrams sent to the port: receive_from, and send_down to reply
//	SOCK_ICMP  a ping socket, with local_port as its echo identifier. send_down sends an
//	           echo request to req->dest_ip: req->data is the whole ICMP message, an 8-byte
//	           header (type 8, code 0, checksum, identifier, sequence number) followed by the
//	           payload. The stack fills in the checksum and the identifier. receive_from
//	           returns the echo replies that carry the identifier, header included, and the
//	           sender's address; the port it reports is the identifier.

int open_listener(struct stack *stack, socket_type type, uint16_t local_port);
int receive(struct stack *stack, int sockfd, unsigned char *buff, size_t len);
int receive_from(struct stack *stack,
		 int sockfd,
		 unsigned char *buff,
		 size_t len,
		 ipv4_address_t addr_out,
		 uint16_t *port_out);
int send_down(struct stack *stack, int sockfd, struct send_request *req);
int close_socket(struct stack *stack, int sockfd);
int accept_connection(struct stack *stack, int sockfd);
int tcp_connect(struct stack *stack,
		uint16_t local_port,
		uint16_t extern_port,
		ipv4_address_t extern_addr);
int tcp_end_send(struct stack *stack, int sockfd);
int tcp_set_nagle(struct stack *stack, int sockfd, bool enabled);

#ifdef __cplusplus
}
#endif
