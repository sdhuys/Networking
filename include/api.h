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
//	stack_destroy(s);
//
// The stack reaches its own subnet directly and everything else through tap_ip, and also
// gets a loopback interface, 127.0.0.1/8.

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
// 0, or -1 if a thread couldn't be started (any that did are stopped again: only
// stack_destroy is left to call).
int stack_start(struct stack *stack);
// Stops the stack's threads, closes every socket still open (peers of open connections get a
// RST), frees the stack and closes the tap, which removes it. Works on a stack that was never
// started. No other thread may be in a call on this stack, or make one after.
void stack_destroy(struct stack *stack);

// ---- Sockets ----
//
// As with BSD sockets: open_socket makes a socket, and then
//	TCP server  socket_bind to the port, socket_listen, and accept_connection for each
//	            connection
//	TCP client  socket_connect; socket_bind first only to pick the local address or port
//	UDP         socket_bind to the port to receive on; a socket that sends before binding
//	            gets any address and a free port. receive_from, and send_down to each
//	            destination
//	ICMP        a ping socket. Its "port" is the echo identifier: bind one, or the first
//	            send picks a free one. send_down sends an echo request to req->dest_ip:
//	            req->data is the whole ICMP message, an 8-byte header (type 8, code 0,
//	            checksum, identifier, sequence number) followed by the payload. The stack
//	            fills in the checksum and the identifier. receive_from returns the echo
//	            replies that carry the identifier, header included, and the sender's
//	            address; the port it reports is the identifier.
//
// Addresses: a socket bound to one of the stack's addresses gets only what is sent to that
// address, and sends from it. A socket bound to any address (addr NULL or 0.0.0.0) gets what
// no socket bound to the exact address takes, and sends from the outgoing interface's
// address. Sockets can share a port when their addresses differ.
//
// Each call returns a negative number on failure. -1 is a bad fd, and -2 a socket of the
// wrong kind for the call (a connected or listening TCP socket can't bind, for instance).

// the fd of a new socket, not bound yet. -1 no free fd, -2 out of memory
int open_socket(struct stack *stack, socket_type type);
// addr: one of the stack's addresses (the tap's, or any in 127.0.0.0/8), or NULL (or 0.0.0.0)
// for any. port: 0 for a free one (49152-65535). -3 address in use or no free port, -4 not one
// of the stack's addresses, -5 already bound
int socket_bind(struct stack *stack, int sockfd, const ipv4_address_t addr, uint16_t port);
// TCP. backlog: the connections that can wait for accept_connection, <= 0 for 128. An
// unbound socket gets any address and a free port. -3 no free port, -4 out of memory
int socket_listen(struct stack *stack, int sockfd, int backlog);
// TCP. Blocks until the connection is up; the socket then sends and receives. 0, or -3 already
// connected there from the bound port (or no free port), -4 out of memory, -5 no route (or
// none from the bound address), -6 refused, timed out or closed meanwhile. After a failure,
// only close_socket is left
int socket_connect(struct stack *stack, int sockfd, const ipv4_address_t addr, uint16_t port);
// TCP. The fd of the next connection; blocks until there is one. -3 not listening or closed
int accept_connection(struct stack *stack, int sockfd);
int receive(struct stack *stack, int sockfd, unsigned char *buff, size_t len);
int receive_from(struct stack *stack,
		 int sockfd,
		 unsigned char *buff,
		 size_t len,
		 ipv4_address_t addr_out,
		 uint16_t *port_out);
int send_down(struct stack *stack, int sockfd, struct send_request *req);
// Threads blocked on the socket wake up: receive and receive_from return -1, accept_connection
// -3, socket_connect -6. Datagrams nobody read are dropped.
int close_socket(struct stack *stack, int sockfd);
int tcp_end_send(struct stack *stack, int sockfd);
// Nagle's algorithm, off by default. Set before connect, it applies to the connection; set
// on a listening socket, to the connections it accepts from then on.
int tcp_set_nagle(struct stack *stack, int sockfd, bool enabled);

#ifdef __cplusplus
}
#endif
