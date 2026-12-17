#include "api.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "send_request.h"
#include "socket_manager.h"
#include "sockfd_manager.h"
#include "stack.h"
#include "tcp_common_types.h"
#include "tcp_conn_socket.h"
#include <stdio.h>
#include <string.h>

int open_socket(struct stack *stack, socket_type type)
{
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;

	int fd = get_sockfd(sockfd_mgr);
	if (fd == -1)
		return -1; // NO FREE FD

	struct socket_handle h;
	int r = create_socket_handle(stack, type, &h);
	if (r < 0) {
		sockfd_free(sockfd_mgr, fd);
		return r;
	}

	assign_sock_h(sockfd_mgr, fd, h);
	return fd;
}

int socket_bind(struct stack *stack, int sockfd, const ipv4_address_t addr, uint16_t port)
{
	struct socket_handle h;
	if (get_socket_handle(stack->sock_manager->sockfd_manager, sockfd, &h) < 0)
		return -1; // INVALID FD

	struct interface_context *ic = stack->if_layer->context;
	int r;
	if (!h.ops->bind)
		r = -2; // INVALID SOCKET TYPE: a connection
	else if (!is_wildcard_addr(addr) && !is_own_ipv4_addr(ic->interfaces, ic->if_amount, addr))
		r = -4; // NOT ONE OF OUR ADDRESSES
	else
		r = h.ops->bind(stack, h.sock, addr, port);
	h.ops->release(h.sock);
	return r;
}

int socket_listen(struct stack *stack, int sockfd, int backlog)
{
	struct socket_handle h;
	if (get_socket_handle(stack->sock_manager->sockfd_manager, sockfd, &h) < 0)
		return -1; // INVALID FD

	int r = h.ops->listen ? h.ops->listen(stack, h.sock, backlog)
			      : -2; // INVALID SOCKET TYPE: not an unconnected TCP socket
	h.ops->release(h.sock);
	return r;
}

// The connection takes the fd over before the handshake, so that closing the fd meanwhile
// stops it
int socket_connect(struct stack *stack, int sockfd, const ipv4_address_t addr, uint16_t port)
{
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	struct socket_handle h;
	if (get_socket_handle(sockfd_mgr, sockfd, &h) < 0)
		return -1; // INVALID FD

	if (!h.ops->connect) {
		h.ops->release(h.sock);
		return -2; // INVALID SOCKET TYPE: not an unconnected TCP socket
	}

	struct tcp_ipv4_conn *conn; // two references: one for the fd table, one for us
	int r = h.ops->connect(stack, h.sock, addr, port, &conn);
	if (r < 0) {
		h.ops->release(h.sock);
		return r;
	}

	struct socket_handle old;
	if (replace_sock_h(sockfd_mgr, sockfd, h.sock, create_conn_sock_h(conn), &old) < 0) {
		// the fd was closed meanwhile: nobody will use this connection
		abort_tcp_conn(conn, true);
		release_tcp_conn(conn);
		release_tcp_conn(conn);
		h.ops->release(h.sock);
		return -6; // CONNECTION FAILED
	}
	old.ops->release(old.sock); // the fd table's reference to the unconnected socket
	h.ops->release(h.sock);

	tcp_lock_conn(conn);
	while (conn->state != ESTABLISHED && conn->state != CLOSED)
		pthread_cond_wait(&conn->estblshd_cond, &conn->lock);
	r = conn->state == ESTABLISHED ? 0 : -6; // CONNECTION FAILED: refused, timed out or closed
	tcp_unlock_conn(conn);
	release_tcp_conn(conn);
	return r;
}

int receive(struct stack *stack, int sockfd, unsigned char *buff, size_t len)
{
	struct socket_handle h;
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	int r = get_socket_handle(sockfd_mgr, sockfd, &h);
	if (r < 0)
		return -1; // INVALID FD

	if (!h.ops->read_rcv_buffer) {
		h.ops->release(h.sock);
		return -2; // INVALID SOCKET TYPE
	}

	ssize_t bytes_read = h.ops->read_rcv_buffer(h.sock, len, buff);
	h.ops->release(h.sock);
	return bytes_read;
}

int receive_from(struct stack *stack,
		 int sockfd,
		 unsigned char *buff,
		 size_t len,
		 ipv4_address_t addr_out,
		 uint16_t *port_out)
{
	struct socket_handle h;
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	int r = get_socket_handle(sockfd_mgr, sockfd, &h);
	if (r < 0)
		return -1; // INVALID FD

	if (!h.ops->read_rcv_buffer_from) {
		h.ops->release(h.sock);
		return -2; // INVALID SOCKET TYPE
	}

	ssize_t bytes_read = h.ops->read_rcv_buffer_from(h.sock, len, buff, addr_out, port_out);
	h.ops->release(h.sock);
	return bytes_read;
}

int send_down(struct stack *stack, int sockfd, struct send_request *req)
{
	struct socket_handle h;
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	int r = get_socket_handle(sockfd_mgr, sockfd, &h);
	if (r < 0)
		return r;

	if (!h.ops->write_to_snd_buffer) {
		h.ops->release(h.sock);
		return -2; // INVALID SOCK TYPE!
	}

	ssize_t written_bytes = h.ops->write_to_snd_buffer(stack, h.sock, req);
	h.ops->release(h.sock);
	return written_bytes;
}

int close_socket(struct stack *stack, int sockfd)
{
	struct socket_handle h;
	int r = unassign_sock_h(stack->sock_manager->sockfd_manager, sockfd, &h);
	if (r < 0)
		return r;

	h.ops->close(stack, h.sock);
	h.ops->release(h.sock);
	return 0;
}

int accept_connection(struct stack *stack, int sockfd)
{
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	int fd = get_sockfd(sockfd_mgr);
	if (fd == -1)
		return -1; // MAX FD REACHED

	struct socket_handle lis_h;
	int r = get_socket_handle(sockfd_mgr, sockfd, &lis_h);
	if (r < 0) {
		sockfd_free(sockfd_mgr, fd);
		return r;
	}

	if (!lis_h.ops->accept) {
		lis_h.ops->release(lis_h.sock);
		sockfd_free(sockfd_mgr, fd);
		return -2; // INVALID SOCKET TYPE
	}

	struct tcp_ipv4_conn *conn = lis_h.ops->accept(
	    lis_h.sock); // app takes over con ref from q, no need for extra retain

	if (!conn) {
		lis_h.ops->release(lis_h.sock);
		sockfd_free(sockfd_mgr, fd);
		return -3; // NOT LISTENING, OR CLOSED
	}
	struct socket_handle conn_h = create_conn_sock_h(conn);
	assign_sock_h(sockfd_mgr, fd, conn_h);
	lis_h.ops->release(lis_h.sock);
	return fd;
}

int tcp_end_send(struct stack *stack, int sockfd)
{
	struct socket_handle h;
	int r = get_socket_handle(stack->sock_manager->sockfd_manager, sockfd, &h);
	if (r < 0)
		return r;

	if (!h.ops->end_snd) {
		h.ops->release(h.sock);
		return -2; // INVALID SOCKET TYPE
	}
	h.ops->end_snd(h.sock);
	h.ops->release(h.sock);
	return 0;
}

int tcp_set_nagle(struct stack *stack, int sockfd, bool enabled)
{
	struct socket_handle h;
	int r = get_socket_handle(stack->sock_manager->sockfd_manager, sockfd, &h);
	if (r < 0)
		return r;

	if (!h.ops->set_nagle) {
		h.ops->release(h.sock);
		return -2; // INVALID SOCKET TYPE
	}
	h.ops->set_nagle(h.sock, enabled);
	h.ops->release(h.sock);
	return 0;
}
