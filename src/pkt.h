#pragma once
#include "address_types.h"
#include "common_layer_defs.h"
#include "queue.h"
#include "tcp_options.h"
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#define PKT_SIZE (((MAX_ETH_FRAME_SIZE / 64) + 1) * 64) // make it a multiple of 64

// if_index of a packet that has not been tied to an interface yet: set by the interface reader
// on receive, and from the route (or ARP's interface) on send
#define IF_INDEX_UNSET (-1)

// Everything a layer records about the packet it is handling. Reset to zero (if_index to
// IF_INDEX_UNSET) every time the packet leaves the pool, so a field a path forgets to set never
// carries a value over from the packet's previous use. A new per-packet field goes here.
struct pkt_meta {
	int if_index;
	uint16_t ethertype;
	uint8_t protocol;
	mac_address_t dest_mac;

	ipv4_address_t src_ip;
	ipv4_address_t dest_ip;

	// TRANSPORT LAYER metadata
	// apart from src and dest ports for UDP, these fields are only ever used to store metadata
	// for outgoing packets
	uint16_t src_port;
	uint16_t dest_port;
	uint32_t tcp_seq;
	uint32_t tcp_ack;
	uint8_t tcp_flags;
	uint16_t rcv_window;
	struct route *route;
	struct tcp_options tcp_options; // options for an outgoing TCP segment
};

struct pkt {
	// fixed for the life of the pool slot, set once by init_buffer_pool
	unsigned char *data;
	uint16_t pool_index; // for debugging

	size_t offset; // Offset to the start of the current layer's header
	size_t len;    // Packet length from current offset (current layer's length)

	atomic_uint ref_count;
	struct queue_node q_node; // ingress queue linkage

	struct pkt_meta meta;
};
