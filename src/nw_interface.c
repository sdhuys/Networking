#include "nw_interface.h"
#include "buffer_pool.h"
#include "container_of.h"
#include "log.h"
#include "nw_interface.h"
#include "nw_layer.h"
#include "pkt.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

static bool fd_readable(void *fd)
{
	struct pollfd pfd = {.fd = *(int *)fd, .events = POLLIN};
	return poll(&pfd, 1, 0) > 0;
}

// TODO: change to passing actual interface/fd to read from
// Reads the tap (interface 0) into the ingress queue until stop_fd becomes readable
void read_from_interface(struct nw_layer *if_layer, int stop_fd)
{
	struct interface_context *interface_context =
	    ((struct interface_context *)if_layer->context);
	int fd = interface_context->interfaces[0].fd;
	struct pollfd pfds[2] = {{.fd = fd, .events = POLLIN}, {.fd = stop_fd, .events = POLLIN}};

	for (;;) {
		struct pkt *packet = allocate_pkt_wait(fd_readable, &stop_fd);
		if (!packet)
			return; // stopped while the pool was empty

		int rc;
		do {
			rc = poll(pfds, 2, -1);
		} while (rc < 0 && errno == EINTR); // EINTR is not a failure, keep polling

		if (rc < 0) {
			LOG_ERR("tap", "poll: %s", strerror(errno));
			release_pkt(packet);
			continue;
		}
		if (pfds[1].revents) {
			release_pkt(packet); // stack stopped, release held buffer and exit
			return;
		}
		ssize_t nread = read(fd, packet->data, MAX_ETH_FRAME_SIZE);
		if (nread < 0) {
			LOG_ERR("tap", "read: %s", strerror(errno));
			release_pkt(packet);
			continue;
		}
		packet->len = (size_t)nread;
		packet->offset = 0;
		packet->meta.if_index = 0;
		push_q(interface_context->ingress_q, &packet->q_node);
		release_pkt(packet);
	}
}

void process_ingress_q_packets(struct nw_layer *interface)
{
	struct interface_context *if_cntx = ((struct interface_context *)interface->context);
	struct queue *q = if_cntx->ingress_q;

	while (true) {
		struct queue_node *n = pop_q_blocking(q);
		if (!n)
			return; // INGRESS QUEUE STOPPED, STACK DISABLED
		struct pkt *p = CONTAINER_OF(n, struct pkt, q_node);

		pkt_result result = interface->rcv_up(interface, p);
		release_pkt(p);
		log_pkt_result("rx", result);
	}
}

// No demuxing at this layer, no need for "pass_up_to_layer" usage
pkt_result send_up_to_ethernet(struct nw_layer *if_layer, struct pkt *packet)
{
	return if_layer->ups[0]->rcv_up(if_layer->ups[0], packet);
}

pkt_result tap_transmit(struct interface_context *ctx, struct nw_interface *nif, struct pkt *p)
{
	ssize_t nwrite = write(nif->fd, (p->data + p->offset), p->len);

	if (nwrite < 0) {
		LOG_ERR("tap", "write to %s: %s", nif->name, strerror(errno));
		return WRITE_ERROR;
	}
	return SENT;
}

pkt_result loopback_transmit(struct interface_context *ctx, struct nw_interface *nif, struct pkt *p)
{
	return push_q(ctx->ingress_q, &p->q_node) ? SENT : LOOPBACK_TX_INGRESS_Q_FULL;
}

pkt_result gen_interface_transmit(struct nw_layer *if_layer, struct pkt *packet)
{
	struct interface_context *if_cntx = (struct interface_context *)if_layer->context;
	struct nw_interface *nw_interfaces = if_cntx->interfaces;
	assert(packet->meta.if_index != IF_INDEX_UNSET);
	struct nw_interface *nw_if = &nw_interfaces[packet->meta.if_index];
	return nw_if->transmit(if_cntx, nw_if, packet);
}

// An address the stack takes in as its own, so one that sockets can bind to: an interface's
// address, or any address on a loopback interface's network (all of 127.0.0.0/8)
bool is_own_ipv4_addr(const struct nw_interface *nw_ifs, size_t count, const ipv4_address_t addr)
{
	uint32_t a, net, mask;
	memcpy(&a, addr, IPV4_ADDR_LEN);
	for (size_t i = 0; i < count; i++) {
		memcpy(&net, nw_ifs[i].ipv4_addr, IPV4_ADDR_LEN);
		memcpy(&mask, nw_ifs[i].subnet_mask, IPV4_ADDR_LEN);
		if (a == net || ((nw_ifs[i].flags & IF_LOOPBACK) && (a & mask) == (net & mask)))
			return true;
	}
	return false;
}

void set_nw_if_struct(struct nw_interface *nw_if,
		      int fd,
		      const char *if_name,
		      const mac_address_t mac_addr,
		      const ipv4_address_t ip_addr,
		      const ipv4_address_t subnet_mask,
		      const uint32_t mtu,
		      nw_if_transmit_fn tx_function,
		      uint32_t flags)
{
	nw_if->fd = fd;
	snprintf(nw_if->name, MAX_IF_NAME_LEN, "%s", if_name);
	memcpy(&nw_if->ipv4_addr, ip_addr, IPV4_ADDR_LEN);
	memcpy(nw_if->mac_addr, mac_addr, MAC_ADDR_LEN);
	nw_if->mtu = mtu;
	nw_if->transmit = tx_function;
	memcpy(&nw_if->subnet_mask, subnet_mask, IPV4_ADDR_LEN);
	nw_if->flags = flags;
}
