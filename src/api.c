#include "api.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "send_request.h"
#include "socket_manager.h"
#include "sockfd_manager.h"
#include "stack.h"
#include "tcp_common_types.h"
#include "tcp_conn_socket.h"
#include "tcp_listener_socket.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

// Every call returns a negative errno value on failure (api.h). The fd table and the socket
// ops below it use their own codes; this file turns them into errno values.

static bool is_tcp_conn(struct socket_handle h)
{
	return h.ops == &tcp_conn_ops;
}

static bool is_unconnected_tcp(struct socket_handle h)
{
	return h.ops == &tcp_listener_ops;
}

// a data call (receive, send, end_send) on a socket that has no such operation
static int no_data_op(struct socket_handle h)
{
	return is_unconnected_tcp(h) ? -ENOTCONN : -EOPNOTSUPP;
}

int open_socket(struct stack *stack, socket_type type)
{
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;

	int fd = get_sockfd(sockfd_mgr);
	if (fd == -1)
		return -EMFILE;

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
		return -EBADF;

	struct interface_context *ic = stack->if_layer->context;
	int r;
	if (!h.ops->bind)
		r = -EINVAL; // a connection: bound already
	else if (!is_wildcard_addr(addr) && !is_own_ipv4_addr(ic->interfaces, ic->if_amount, addr))
		r = -EADDRNOTAVAIL;
	else
		r = h.ops->bind(stack, h.sock, addr, port);
	h.ops->release(h.sock);
	return r;
}

int socket_listen(struct stack *stack, int sockfd, int backlog)
{
	struct socket_handle h;
	if (get_socket_handle(stack->sock_manager->sockfd_manager, sockfd, &h) < 0)
		return -EBADF;

	int r;
	if (h.ops->listen)
		r = h.ops->listen(stack, h.sock, backlog);
	else
		r = is_tcp_conn(h) ? -EINVAL : -EOPNOTSUPP;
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
		return -EBADF;

	if (!h.ops->connect) {
		int r = is_tcp_conn(h) ? -EISCONN : -EOPNOTSUPP;
		h.ops->release(h.sock);
		return r;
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
		return -EBADF;
	}
	old.ops->release(old.sock); // the fd table's reference to the unconnected socket
	h.ops->release(h.sock);

	tcp_lock_conn(conn);
	while (conn->state != ESTABLISHED && conn->state != CLOSED)
		pthread_cond_wait(&conn->estblshd_cond, &conn->lock);
	r = conn->state == ESTABLISHED ? 0 : tcp_conn_error_locked(conn);
	tcp_unlock_conn(conn);
	release_tcp_conn(conn);
	return r;
}

ssize_t receive(struct stack *stack, int sockfd, unsigned char *buff, size_t len)
{
	struct socket_handle h;
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	if (get_socket_handle(sockfd_mgr, sockfd, &h) < 0)
		return -EBADF;

	ssize_t r = h.ops->read_rcv_buffer ? h.ops->read_rcv_buffer(h.sock, len, buff)
					   : no_data_op(h);
	h.ops->release(h.sock);
	return r;
}

ssize_t receive_from(struct stack *stack,
		     int sockfd,
		     unsigned char *buff,
		     size_t len,
		     ipv4_address_t addr_out,
		     uint16_t *port_out)
{
	struct socket_handle h;
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	if (get_socket_handle(sockfd_mgr, sockfd, &h) < 0)
		return -EBADF;

	ssize_t r = h.ops->read_rcv_buffer_from
			? h.ops->read_rcv_buffer_from(h.sock, len, buff, addr_out, port_out)
			: no_data_op(h);
	h.ops->release(h.sock);
	return r;
}

ssize_t send_down(struct stack *stack, int sockfd, struct send_request *req)
{
	struct socket_handle h;
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	if (get_socket_handle(sockfd_mgr, sockfd, &h) < 0)
		return -EBADF;

	ssize_t r = h.ops->write_to_snd_buffer ? h.ops->write_to_snd_buffer(stack, h.sock, req)
					       : no_data_op(h);
	h.ops->release(h.sock);
	return r;
}

int close_socket(struct stack *stack, int sockfd)
{
	struct socket_handle h;
	if (unassign_sock_h(stack->sock_manager->sockfd_manager, sockfd, &h) < 0)
		return -EBADF;

	h.ops->close(stack, h.sock);
	h.ops->release(h.sock);
	return 0;
}

int accept_connection(struct stack *stack, int sockfd)
{
	struct sockfd_manager *sockfd_mgr = stack->sock_manager->sockfd_manager;
	struct socket_handle lis_h;
	if (get_socket_handle(sockfd_mgr, sockfd, &lis_h) < 0)
		return -EBADF;

	if (!lis_h.ops->accept) {
		int r = is_tcp_conn(lis_h) ? -EINVAL : -EOPNOTSUPP;
		lis_h.ops->release(lis_h.sock);
		return r;
	}

	int fd = get_sockfd(sockfd_mgr);
	if (fd == -1) {
		lis_h.ops->release(lis_h.sock);
		return -EMFILE;
	}

	// app takes over the queue's reference to the connection
	struct tcp_ipv4_conn *conn = lis_h.ops->accept(lis_h.sock);
	if (!conn) {
		// closed while waiting, or never listening
		int r = tcp_listener_closed(lis_h.sock) ? -EBADF : -EINVAL;
		lis_h.ops->release(lis_h.sock);
		sockfd_free(sockfd_mgr, fd);
		return r;
	}
	struct socket_handle conn_h = create_conn_sock_h(conn);
	assign_sock_h(sockfd_mgr, fd, conn_h);
	lis_h.ops->release(lis_h.sock);
	return fd;
}

int tcp_end_send(struct stack *stack, int sockfd)
{
	struct socket_handle h;
	if (get_socket_handle(stack->sock_manager->sockfd_manager, sockfd, &h) < 0)
		return -EBADF;

	int r = 0;
	if (h.ops->end_snd)
		h.ops->end_snd(h.sock);
	else
		r = no_data_op(h);
	h.ops->release(h.sock);
	return r;
}

int tcp_set_nagle(struct stack *stack, int sockfd, bool enabled)
{
	struct socket_handle h;
	if (get_socket_handle(stack->sock_manager->sockfd_manager, sockfd, &h) < 0)
		return -EBADF;

	int r = 0;
	if (h.ops->set_nagle)
		h.ops->set_nagle(h.sock, enabled);
	else
		r = -EOPNOTSUPP;
	h.ops->release(h.sock);
	return r;
}
