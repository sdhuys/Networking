# Networking: a TCP/IP stack in C

A userspace TCP/IPv4 stack written from scratch in C11. It runs on a Linux tap device, on threads
of its own, and gives programs a BSD-like socket API: TCP, UDP and ping sockets. The host sees it
as another machine on the tap's subnet, so you can ping it, `nc` to it, and run Linux's own TCP
against it.

The longer-term goal is to port the core into the Linux kernel as a module, and onto bare metal.
Much of the design already points that way: explicit packet and connection ownership, deferred work
run outside the connection lock, a logging layer with one output to swap, and the Linux-only
pieces (tap, threads, eventfds) kept to a few files.

- [What it implements](#what-it-implements)
- [Quick start](#quick-start)
- [Using the stack in a program](#using-the-stack-in-a-program)
- [How it works](#how-it-works)
- [Limits and tunables](#limits-and-tunables)
- [Logging](#logging)
- [Testing](#testing)
- [Development](#development)
- [Roadmap](#roadmap)

## What it implements

| Layer | What's there | What isn't (yet) |
|---|---|---|
| Ethernet II | Demultiplexing on ethertype (IPv4, ARP), broadcast | VLAN tags, jumbo frames |
| ARP | Resolution with 3 retries a second apart, a queue of up to 32 packets waiting on each entry, replies to requests for our address | Entry aging, learning a neighbour's new MAC (RFC 826 merge rule), a per-interface table |
| IPv4 | Header checks, a routing table (connected subnets plus static routes, longest prefix first), a default gateway, strong-host receive, martian-source filtering, limited broadcast for UDP, a loopback interface for 127.0.0.0/8 | Fragmentation and reassembly (fragments are dropped), IP options on send, IPv6 |
| ICMP | Echo replies, ping sockets (`SOCK_ICMP`, like Linux's unprivileged ping sockets) | Error messages (port and host unreachable, fragmentation needed, time exceeded) and Path MTU discovery |
| UDP | Sockets bound to an address or the wildcard, automatic binding on first send, checksums | ICMP port unreachable for closed ports |
| TCP | See below | Keepalive, socket options other than Nagle, non-blocking mode and `poll` |

TCP covers what a host stack needs:

- The full state machine, both opens, simultaneous open and close, TIME_WAIT (60 s), and a timeout
  for orphaned connections stuck in FIN_WAIT_2.
- MSS, window scaling and timestamps (RFC 7323, including the TS.Recent rule), SACK and D-SACK on
  both sides (RFC 2018, RFC 2883).
- RTT estimation and RTO per RFC 6298 with Karn's rule, minimum 200 ms like Linux.
- Congestion control: slow start and congestion avoidance with byte counting (RFC 5681, RFC 3465),
  an initial window of 10 segments, loss recovery with SACK (RFC 6675) or NewReno (RFC 6582), and
  go-back-N after an RTO.
- Flow control: silly window avoidance on both sides, a persist timer with zero-window probes,
  optional Nagle, and delayed ACKs (200 ms).
- Robustness: RFC 5961 challenge ACKs for RSTs and SYNs, rate-limited replies to out-of-window
  segments, random ISNs, SYN cookies once a listener has 256 half-open connections, and keyed
  SipHash for every hash table and cookie.
- RSTs where the peer has to be told: segments for closed ports, close with unread data, a
  listener closing with connections still queued, and `stack_destroy`.

## Quick start

### Requirements

- Linux. The stack uses tap devices and `eventfd`, so it won't build or run elsewhere. It runs on
  x86-64 and on ARM (a Raspberry Pi, for instance).
- CMake 3.14 or newer, a C11 compiler (GCC or Clang) and a C++17 compiler for the tests.
- `clang-format`: configuring fails without it, because the `format` and `check-format` targets
  need it.
- Root, or `CAP_NET_ADMIN`, to create the tap device when you run an example.
- Network access on the first configure, which downloads googletest. Pass
  `-DBUILD_TESTING=OFF` to skip the tests, or `-DFETCHCONTENT_SOURCE_DIR_GOOGLETEST=<path>` to
  use a local copy.

### Build

```sh
cmake -S . -B build
cmake --build build          # the stack library and the three examples
```

### Run an example

Each example creates `tap0`: the host gets 192.168.100.1/24 and the stack is 192.168.100.2. The
device goes away again when the program exits.

**UDP echo server**, on port 9001:

```sh
sudo build/udp_echo
# in another terminal
ping 192.168.100.2
nc -u 192.168.100.2 9001       # type a line; it comes back
```

**Ping from the stack**, through a ping socket:

```sh
sudo build/ping                     # pings the host's end of the tap, 4 times
sudo build/ping 192.168.100.1 10    # an address and a count
```

**File transfer over loopback.** The stack sends a file to itself over TCP through 127.0.0.1, then
exits. It reads `testing_files/snd2.JPG` and writes `testing_files/rcv.JPG`, relative to the
current directory. That folder isn't in the repository, so put any file there first:

```sh
mkdir -p testing_files && cp some_picture.jpg testing_files/snd2.JPG
sudo build/file_transfer
cmp testing_files/snd2.JPG testing_files/rcv.JPG && echo identical
```

To watch the traffic, run `sudo tcpdump -ni tap0` while an example runs.

## Using the stack in a program

Link the `stack` library and include `api.h`. Everything a program needs is in `include/`:
`api.h`, `log.h` and the small type headers they use. `api.h` documents every call and its
return codes; this section is the overview.

### Lifecycle

```c
#include "api.h"

struct stack_config cfg = {
    .tap_name = "tap0",
    .tap_ip = {192, 168, 100, 1},   // the host's end of the tap, and the stack's gateway
    .stack_ip = {192, 168, 100, 2},
    .mask = {255, 255, 255, 0},
    .mac = {0x02, 0, 0, 0, 0, 0x01},
    .mtu = 1500,
};
struct stack *s = stack_create(&cfg);   // creates and configures the tap; nothing runs yet
if (!s || stack_start(s) < 0)           // starts the stack's four threads
    ...
// ... sockets ...
stack_destroy(s);                        // stops the threads, frees everything, removes the tap
```

- `stack_create` returns NULL on failure and logs why: a tap name longer than 15 characters, an MTU
  outside 68 to 1504, no permission to create the tap, or out of memory.
- `stack_start` may be called once.
- `stack_destroy` closes every socket still open. Peers of connections that are still open get a
  RST. It works on a stack that was never started. **No other thread may be inside a call on that
  stack, or make one afterwards.**

A process can run more than one stack, each on its own tap. They share one packet pool.

### Sockets

The calls follow BSD sockets, with the stack as the first argument. Every call returns a
negative errno value on failure, with the meaning Linux gives it: `-EBADF` for an fd that isn't
open (or that another thread closed during the call), `-EOPNOTSUPP` for something the socket's
type doesn't do, `-ENOTCONN` for data calls on a TCP socket that isn't connected,
`-ECONNREFUSED`, `-ECONNRESET` and `-ETIMEDOUT` for why a connection ended, and so on. `api.h`
lists the codes for each call. `strerror(-r)` turns one into a message.

| Call | What it does |
|---|---|
| `open_socket(s, SOCK_TCP / SOCK_UDP / SOCK_ICMP)` | A new, unbound socket; returns its fd |
| `socket_bind(s, fd, addr, port)` | `addr` NULL (or 0.0.0.0) for any address; `port` 0 for a free one (49152 to 65535) |
| `socket_listen(s, fd, backlog)` | TCP; `backlog` <= 0 means 128 |
| `accept_connection(s, fd)` | TCP; blocks until a connection is ready and returns its fd |
| `socket_connect(s, fd, addr, port)` | TCP; blocks until the handshake completes or fails. An unbound socket gets an ephemeral port (RFC 6056) |
| `send_down(s, fd, &req)` | TCP: blocks until there is room in the send buffer, then returns how much it took (it may be less than asked). UDP and ICMP: sends one datagram to `req.dest_ip` / `req.dest_port`, whole or not at all (`-EMSGSIZE` if it doesn't fit one packet) |
| `receive(s, fd, buf, len)` | TCP; blocks until data arrives. 0 means the peer closed its side |
| `receive_from(s, fd, buf, len, addr, &port)` | UDP and ICMP; one datagram and its sender |
| `tcp_end_send(s, fd)` | TCP; sends FIN, like `shutdown(SHUT_WR)`. Receiving continues |
| `tcp_set_nagle(s, fd, on)` | TCP; off by default. On a listener, applies to connections created after the call |
| `close_socket(s, fd)` | Closes and frees the fd. Threads blocked on it wake with `-EBADF`. A TCP connection with unread data is reset; otherwise it closes gracefully in the background |

Addresses work as on Linux. A socket bound to one of the stack's addresses receives only what is
sent to that address and sends from it. A wildcard socket receives what no exact-address socket
takes and sends from the outgoing interface's address. Two sockets can share a port when their
addresses differ.

A **ping socket's** "port" is its echo identifier. `send_down` takes the whole ICMP message (an
8-byte echo header followed by the payload), and the stack fills in the identifier and the
checksum. `receive_from` returns the echo replies carrying that identifier. `examples/ping` shows
the whole thing.

A minimal TCP echo server:

```c
int l = open_socket(s, SOCK_TCP);
socket_bind(s, l, NULL, 7000);
socket_listen(s, l, 0);
for (;;) {
    int c = accept_connection(s, l);
    unsigned char buf[4096];
    ssize_t n;
    while ((n = receive(s, c, buf, sizeof(buf))) > 0) {
        struct send_request req = {.data = buf, .len = (size_t)n};
        for (size_t done = 0; done < (size_t)n; ) {
            req.data = buf + done;
            req.len = (size_t)n - done;
            ssize_t w = send_down(s, c, &req);
            if (w <= 0)
                break;
            done += (size_t)w;
        }
    }
    close_socket(s, c);
}
```

### Threads

The API is blocking and thread-safe: call it from as many application threads as you like, and
each call blocks inside the stack the way a blocking socket call would. Closing a socket from one
thread wakes the threads blocked on it.

## How it works

### Threads and the packet path

```
                 host (Linux)
                      |  tap0
     +----------------+------------------------------------------------+
     |  tap reader   reads frames into pool packets                    |
     |      |                                                          |
     |      v                                                          |
     |  ingress queue (512)  <---------- loopback transmit             |
     |      |                                                          |
     |      v                                                          |
     |  ingress thread: Ethernet -> ARP | IPv4 -> ICMP | UDP | TCP     |
     |      |  delivers to socket buffers, sends replies               |
     |      v                                                          |
     |  application threads: receive / send_down / accept ...          |
     |      |  queue a socket that has something to send               |
     |      v                                                          |
     |  TX worker: builds segments and datagrams, sends them down      |
     |  through IPv4 -> ARP -> Ethernet -> interface (tap or loopback) |
     |                                                                 |
     |  timer thread: retransmissions, delayed ACKs, persist,          |
     |  TIME_WAIT, ARP retries                                         |
     +-----------------------------------------------------------------+
```

- **Tap reader** (`nw_interface.c`). Takes a packet from the pool, reads one frame into it, and
  pushes it on the ingress queue. When the queue is full the frame is dropped; the reader never
  blocks on it.
- **Ingress thread**. Runs each frame up through the layers. It is the only thread that processes
  received frames, so the receive path needs no ordering between packets. Loopback transmit puts
  frames on the same queue.
- **TX worker** (`stack_tx_worker.c`). Sockets with something to send (new data, a window opening,
  a retransmission) are put on the send queue. The worker takes each one and asks it for packets
  until it has nothing more to send.
- **Timer thread** (`timer_worker.c`). Sleeps in `poll` until the earliest timer expires, or until
  an earlier one is armed, and runs the callbacks.
- **Replies built on receive**, such as ACKs, RSTs and echo replies, are sent straight down from the
  ingress thread, without the TX worker.

`stack_lifecycle.c` starts and stops these threads. Their state lives in `struct stack_runtime`,
apart from `struct stack`, because it is the part a kernel or bare-metal port replaces.

### Layers

Each protocol is an `nw_layer` (`nw_layer.h`) with a `rcv_up` and a `send_down` function, a
context, and links to the layers above and below. `stack_constructor.c` builds the graph:

```
            ICMP   UDP   TCP
               \    |    /
                  IPv4      ARP
                    \       /
                    Ethernet
                       |
                   interface  (tap0, loopback)
```

All the layers, contexts and the socket manager live in one allocation. The parts with their own
create functions (routing table, timer manager, ARP table, hash tables, fd table) are each checked,
and a failure part-way through goes through the same teardown as `stack_destroy`.

### Packets

- **The pool** (`buffer_pool.c`). 1,000 packets of 1,536 bytes each, allocated once at startup. A
  packet holds one Ethernet frame, so jumbo frames don't fit.
- **One copy on receive.** A frame is read once into a packet and parsed in place: each layer moves
  `offset` past its header.
- **Built in place on send.** Each layer moves `offset` back and writes its header in front of the
  payload.
- **Reference counted.** Whoever holds a packet holds a reference; `release_pkt` returns it to the
  pool when the last one goes. A queue takes its own reference on push. After `send_down` returns,
  the sender may only release the packet. That rule is what lets loopback hand the sender's packet
  to the receive path without a copy.
- **`struct pkt_meta`** carries the per-packet data the layers pass to each other: addresses,
  ports, TCP fields and options, the route, and the interface. It is zeroed on every allocation,
  so nothing carries over from a packet's previous use.

### TCP connections

- **Deferred work.** All of a connection's state is changed under `conn->lock`. Anything that
  sends, moves the connection between tables, or wakes another thread is recorded in a
  `struct tcp_deferred_work` and run after the lock is dropped. Linux's `tcp_release_cb` does the
  same, so this carries over to a kernel port.
- **Lock order.** The connection lock is always taken before the timer manager's lock, and the ARP
  table's lock before the timer manager's.
- **Reference counting.** Connections, listeners, ARP entries and UDP sockets are reference
  counted. The fd table, the hash tables, the accept queue and every armed timer each hold a
  reference to their object, so none can be freed while it is in use.
- **Tables.** Connections are found through two hash tables: live connections and TIME_WAIT.
  Listeners and bound sockets are in tables keyed by port.
- **Buffers.** Each connection has a 512 KB send buffer and a 512 KB receive buffer. The receive
  buffer reassembles out-of-order segments and keeps the SACK blocks it reports.

### Timers

The timer manager (`timer.c`) is a binary heap of up to 65,535 timers behind one lock, with an
eventfd that wakes the timer thread when an earlier timer is armed. Each TCP connection owns five
timers (retransmission, delayed ACK, persist, send retry, TIME_WAIT/FIN_WAIT_2) and each pending
ARP entry one. An armed timer holds a reference to its owner, and `timer_should_execute` makes a
callback that lost a race with cancel or re-arm do nothing.

### Source map

| Files | Role |
|---|---|
| `include/api.h`, `src/api.c` | The public API |
| `stack_lifecycle.c`, `stack_runtime.h` | `stack_create`, `stack_start`, `stack_destroy`: tap setup and the threads |
| `stack_constructor.c` | Builds the layer graph and frees it |
| `tap.c` | Creates and configures the tap device |
| `nw_interface.c` | The interface layer: tap reader, ingress loop, tap and loopback transmit |
| `ethernet.c`, `arp.c`, `ipv4.c`, `routing_table.c` | Link and network layers |
| `icmp.c`, `icmp_socket.c` | ICMP and ping sockets |
| `udp.c`, `udp_socket.c`, `udp_hashtable.c` | UDP |
| `tcp.c` | TCP demultiplexing: connection and listener lookup, RSTs for closed ports |
| `tcp_conn_socket.c` | The TCP connection: state machine, input, output, timers |
| `tcp_listener_socket.c`, `syn_cookie.c` | Listeners, the accept queue, half-open limits, SYN cookies |
| `tcp_loss_recovery.c`, `window_helpers.c` | Congestion control and recovery, window arithmetic |
| `tcp_options.c`, `tcp_segment.c` | Option parsing and writing, segment building |
| `byte_ring_buffers.c` | TCP send buffer and reassembling receive buffer |
| `tcp_conn_htable.c`, `tcp_listener_htable.c` | Connection and listener hash tables |
| `socket_manager.c`, `sockfd_manager.c` | Socket types, binding and ports, the fd table, the TX send queue |
| `stack_tx_worker.c`, `timer.c`, `timer_worker.c`, `heap.c` | TX worker, timer manager and its thread |
| `buffer_pool.c`, `pkt_ring_buffer.c`, `queue.c` | Packet pool, datagram rings, the ingress queue |
| `checksum.c`, `hash.c`, `time_now.c`, `log.c`, `pkt_result.c` | Checksums, SipHash, clock, logging, drop-reason names |

## Limits and tunables

These are compile-time constants in the headers named.

| Constant | Value | Where |
|---|---|---|
| Packet pool | 1,000 packets of 1,536 bytes | `buffer_pool.h`, `pkt.h` |
| Ingress queue | 512 frames | `stack_constructor.c` |
| MTU | 68 to 1504 (one frame must fit a packet) | `stack_lifecycle.c` |
| Socket fds | 65,536 | `sockfd_manager.h` |
| Timers | 65,535 (5 per TCP connection) | `heap.h` |
| TCP buffers | 512 KB send and 512 KB receive per connection | `tcp_conn_socket.h` |
| Listen backlog | 128 by default | `tcp_listener_socket.h` |
| Half-open connections | 256 per listener, then SYN cookies | `tcp_listener_socket.c` |
| RTO | 1 s initial, 200 ms to 60 s | `tcp_conn_socket.h` |
| Give-up limits | 8 SYN retransmissions, 10 data retransmissions, 10 unanswered zero-window probes | `tcp_conn_socket.h` |
| TIME_WAIT | 60 s | `tcp_conn_socket.h` |
| UDP receive ring | 256 datagrams per socket | `udp_socket.h` |
| ARP | 3 retries, 1 s apart; 32 packets queued per pending entry | `arp.h` |

## Logging

`include/log.h` has four levels: ERR, WARN, INFO and DEBUG. The level is fixed when the stack is
compiled, and calls above it are removed, arguments included. The library and examples build at
INFO and the tests at DEBUG; override every target with
`cmake -DSTACK_LOG_LEVEL=DEBUG` (or ERR, WARN, INFO). At DEBUG the stack logs every state change,
ARP event, and the reason for every frame it drops.

Lines look like `[tcp] 10.0.0.1:80 > 10.0.0.2:40000 ESTABLISHED -> CLOSE_WAIT` and go to stderr.
`stack_log_set_output(FILE *)` sends them elsewhere, and NULL discards them.

## Testing

There are three suites. [tests/README.md](tests/README.md) explains each in detail: how to run
them, how to read the pcap captures written for failing tests, and how to choose loss patterns.

| Suite | What it is |
|---|---|
| `unit_tests` | About 300 tests on one stack with no threads and a fake clock. The test plays the peer and checks every frame the stack sends. After each passing test, the packet pool must be full again and the stack must free cleanly |
| `system_tests` | Two stacks on their real threads, joined by a simulated link that drops, duplicates, delays and reorders frames |
| `interop` | The stack on `tap0` against Linux's TCP, optionally with `tc netem` impairments (needs root) |

```sh
cmake --build build --target check                          # build and run unit and system tests
cmake -S . -B build-asan -DSTACK_SANITIZE=address           # AddressSanitizer + UBSan
cmake -S . -B build-tsan -DSTACK_SANITIZE=thread            # ThreadSanitizer
cmake --build build --target interop_peer && sudo tests/interop/run_interop.sh build/interop_peer
```

Both sanitizers run clean on both suites.

## Development

- **Formatting.** clang-format is enforced. Run `cmake --build build --target format` to format
  everything, or `git clang-format` to format only the lines you changed.
  `cmake --build build --target check-format` fails on any unformatted line. The style is
  Linux-like: tabs, 8 wide, 100 columns (`.clang-format`).
- **Comments** say why, not what, and cite the RFC section a rule comes from.
- **Tests with fixes.** A bug fix comes with a test that fails without it. The unit-test fixture
  (`tests/unit/stack_fixture.hpp`) makes most of these a few lines.
- **Headers in tests.** C++ can't compile the headers that use C11 atomics (`pkt.h`, `arp.h`,
  `tcp_conn_socket.h` and others). Tests reach those structures through the C harness
  (`tests/support/harness.c`).

## Roadmap

The stack is heading for a Linux kernel module and a bare-metal build. The main pieces still to
do:

- **Timers.** Replace the array heap with an intrusive, hierarchical timer wheel. The timers would
  be embedded in their owners, and the API would follow the kernel's `timer_list`
  (`timer_init`, `timer_mod`, `timer_cancel`), so arming can never fail.
- **Intrusive containers.** One list type and one hash table type, linked through nodes embedded in
  each object, in place of the wrapper nodes and the four hand-written tables.
- **Dispatch.** Replace the name-based `nw_layer` lookup with direct calls and tables indexed by
  ethertype and protocol number, the way the kernel's `dev_add_pack` and `inet_add_protocol`
  work.
- **Blocking out of the core.** The core would return "would block" and raise readiness events,
  leaving the waiting to the platform: wait queues in the kernel, an event loop on bare metal.
- **Interfaces.** Receive on every interface, not just the first, and take an interface down after
  a persistent read error.
- **Protocol features**, in rough order: ICMP errors and Path MTU discovery, the rest of the socket
  API (non-blocking mode, `poll`, `shutdown`, keepalive and other socket options), ARP aging,
  a DHCP client, IP fragment reassembly, and IPv6.

## License

There is no license file yet, so the code is under default copyright. A kernel module needs a
GPL-compatible license to use several of the kernel's networking symbols, so choose one before the
port.
