#pragma once
#include "address_types.h"
#include "send_request.h"
#include "socket_types.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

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
// Each call returns a negative errno value on failure (<errno.h>, as the kernel does), with
// one meaning for each, as in Linux:
//	-EBADF       not an open fd, or closed by another thread during the call: a thread
//	             blocked in a call on the socket wakes up with it
//	-EOPNOTSUPP  not something this type of socket does (listen on a UDP socket...)
//	-ENOTCONN    a TCP socket that isn't connected, for receive, send_down, tcp_end_send
//	-EINVAL      a bad argument, or the wrong state (bind on a bound socket...)
// The others are listed with each call.

// the fd of a new socket, not bound yet. -EMFILE no free fd, -ENOMEM, -EINVAL unknown type
int open_socket(struct stack *stack, socket_type type);
// addr: one of the stack's addresses (the tap's, or any in 127.0.0.0/8), or NULL (or 0.0.0.0)
// for any. port: 0 for a free one (49152-65535). -EADDRINUSE address in use or no free port,
// -EADDRNOTAVAIL not one of the stack's addresses, -EINVAL already bound
int socket_bind(struct stack *stack, int sockfd, const ipv4_address_t addr, uint16_t port);
// TCP. backlog: the connections that can wait for accept_connection, <= 0 for 128. An
// unbound socket gets any address and a free port. -EADDRINUSE no free port, -ENOMEM,
// -EINVAL a connection
int socket_listen(struct stack *stack, int sockfd, int backlog);
// TCP. Blocks until the connection is up; the socket then sends and receives. 0, or
//	-EADDRNOTAVAIL   already connected there from the bound port, or no free port
//	-ENETUNREACH     no route; -EINVAL if the bound address can't be used on it (127.x)
//	-ECONNREFUSED    the peer answered with a RST
//	-ETIMEDOUT       no answer to the SYN and its retransmissions
//	-EISCONN         connected or listening already
//	-ENOMEM
// After a failure, only close_socket is left
int socket_connect(struct stack *stack, int sockfd, const ipv4_address_t addr, uint16_t port);
// TCP. The fd of the next connection; blocks until there is one. -EINVAL not listening,
// -EMFILE no free fd
int accept_connection(struct stack *stack, int sockfd);
// TCP: what has arrived, up to len bytes; blocks until there is something. 0 once the peer
// has closed its side and everything before was read. -ECONNRESET the peer reset the
// connection, -ETIMEDOUT it stopped answering, -ECONNABORTED we aborted it (a listener
// closing before accept, stack_destroy...). UDP and ping sockets: one datagram, cut to len
ssize_t receive(struct stack *stack, int sockfd, unsigned char *buff, size_t len);
// UDP and ping sockets: one datagram, cut to len, and where it came from. Blocks until one
// arrives
ssize_t receive_from(struct stack *stack,
		     int sockfd,
		     unsigned char *buff,
		     size_t len,
		     ipv4_address_t addr_out,
		     uint16_t *port_out);
// TCP: blocks until the send buffer has room, then takes as much of req->data as fits: the
// count, maybe less than req->len. -EPIPE after tcp_end_send, and the receive errors after
// an abort. UDP and ping sockets: one datagram to req->dest_ip (and req->dest_port), whole
// or not at all.
//	-EMSGSIZE     too big for one packet (no fragmentation)
//	-ENETUNREACH  no route; -EINVAL if the bound address can't be used on it (127.x)
//	-EAGAIN       the socket's send queue is full, or (first send) no free port
//	-ENOBUFS      the stack is out of packet buffers
ssize_t send_down(struct stack *stack, int sockfd, struct send_request *req);
// Threads blocked on the socket wake up with -EBADF. Datagrams nobody read are dropped.
int close_socket(struct stack *stack, int sockfd);
// TCP: sends a FIN once the data before it is sent (shutdown(SHUT_WR)). Receiving goes on
int tcp_end_send(struct stack *stack, int sockfd);
// Nagle's algorithm, off by default. Set before connect, it applies to the connection; set
// on a listening socket, to the connections it accepts from then on.
int tcp_set_nagle(struct stack *stack, int sockfd, bool enabled);

#ifdef __cplusplus
}
#endif
