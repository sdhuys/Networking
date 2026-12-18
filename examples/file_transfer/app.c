#include "app.h"
#include "log.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void client_app(struct stack *stack)
{
	ipv4_address_t server = {127, 0, 0, 1};
	int tcp_9000 = open_socket(stack, SOCK_TCP);
	if (tcp_9000 < 0) {
		LOG_ERR("app", "client: opening a socket failed: %s", strerror(-tcp_9000));
		return;
	}
	int c = socket_connect(stack, tcp_9000, server, 9000);
	if (c < 0) {
		LOG_ERR("app",
			"client: connect to " IPV4_FMT ":9000 failed: %s",
			IPV4_ARGS(server),
			strerror(-c));
		close_socket(stack, tcp_9000);
		return;
	}
	tcp_end_send(stack, tcp_9000);
	FILE *f = fopen("testing_files/rcv.JPG", "wb");
	if (!f) {
		LOG_ERR("app", "client: open testing_files/rcv.JPG: %s", strerror(errno));
		close_socket(stack, tcp_9000);
		return;
	}

	unsigned char buff[100000];
	ssize_t r = 0;
	size_t total = 0;
	while ((r = receive(stack, tcp_9000, buff, 100000)) > 0) {
		LOG_DEBUG("app", "client: received %zd bytes", r);
		fwrite(buff, 1, r, f);
		total += r;
		// sleep(2); // CAUSE ZERO WINDOWS
	}
	if (r < 0)
		LOG_ERR("app", "client: connection reset after %zu bytes", total);
	else
		LOG_INFO("app", "client: received %zu bytes, server closed", total);

	fclose(f);
	close_socket(stack, tcp_9000);
}

void server_app(struct stack *stack)
{
	int l = open_socket(stack, SOCK_TCP);
	if (l < 0) {
		LOG_ERR("app", "server: opening a socket failed: %s", strerror(-l));
		return;
	}
	int b = socket_bind(stack, l, NULL, 9000);
	if (b == 0)
		b = socket_listen(stack, l, 0);
	if (b < 0) {
		LOG_ERR("app", "server: listen on 9000 failed: %s", strerror(-b));
		close_socket(stack, l);
		return;
	}
	int conn = accept_connection(stack, l);
	if (conn < 0) {
		LOG_ERR("app", "server: accept failed: %s", strerror(-conn));
		return;
	}
	LOG_INFO("app", "server: client connected");

	unsigned char buff[0x80000];
	FILE *f = fopen("testing_files/snd2.JPG", "rb");
	if (!f) {
		LOG_ERR("app", "server: open testing_files/snd2.JPG: %s", strerror(errno));
		close_socket(stack, conn);
		return;
	}

	size_t r;
	size_t total = 0;
	while ((r = fread(buff, 1, 0x80000, f)) > 0) {
		size_t count = 0;

		do {
			struct send_request req = {.data = buff + count, .len = r - count};
			ssize_t sent_down = send_down(stack, conn, &req);
			if (sent_down < 0) {
				LOG_ERR("app",
					"server: send failed after %zu bytes: %s",
					total,
					strerror((int)-sent_down));
				goto out;
			}
			count += sent_down;
			total += sent_down;
		} while (count < r);
	}
	if (ferror(f))
		LOG_ERR("app", "server: read testing_files/snd2.JPG failed");
	else
		LOG_INFO("app", "server: sent %zu bytes, closing", total);
out:
	fclose(f);
	close_socket(stack, conn);
	return;
}
