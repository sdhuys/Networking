#pragma once

// SOCK_ICMP: a ping socket, for ICMP echo requests and their replies (see api.h)
typedef enum { SOCK_UDP, SOCK_TCP, SOCK_ICMP } socket_type;
