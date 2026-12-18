# Tests

Three levels, from fast and exact to slow and realistic:

| Suite | What it runs | Time | Finds |
|---|---|---|---|
| `unit_tests` | One stack, no threads, a fake clock. The test plays the remote peer: it builds every frame by hand and checks every frame the stack sends. About 300 tests. | seconds | protocol behaviour, timers, option handling, packet leaks, deadlocks |
| `system_tests` | Two stacks on their real RX, TX and timer threads, joined by a simulated link that drops, duplicates, delays and reorders frames. 14 tests. | ~30 s | data corruption, stalls under loss, races (with ThreadSanitizer) |
| `interop` | The stack on `tap0` against the Linux kernel's TCP, optionally with `tc netem` impairments. 14 scenarios. | a few minutes | interoperability with a real, independent TCP |

The tests build the stack from `src/` and link two replacements:
`tests/fakes/fake_time.c` (a clock the unit tests move by hand) and `tests/fakes/fake_random.c`
(the drop-rate control described below). The `stack` library, which the examples link, has
the real `time_now.c` and no deliberate drop.

### Where losses come from

Each suite loses packets in its own way; only `interop_peer` drops inside the stack.

| Suite | Losses | Set by |
|---|---|---|
| `unit_tests` | The test plays the peer, so it loses a segment by simply not delivering it. The stack's own send path never drops. | each test |
| `system_tests` | The simulated link between the two stacks (`tests/system/link.hpp`) drops, duplicates, delays and reorders frames, in both directions. The stacks' send paths never drop. | each test's link impairments |
| `interop` | `interop_peer` is the only build that defines `STACK_FAULT_INJECTION`, which compiles a send-side drop into `send_tcp_down` (stack → Linux). `netem` on `tap0` drops Linux → stack. | `STACK_DROP_PCT` and `STACK_DROP_SEED` (see "Choosing the stack's drops"), and the scenario's `netem` settings |

## Building and running

Run everything from the repository's top-level folder.

```sh
cmake -S . -B build                      # configure, once (the first run downloads googletest)
cmake --build build --target check       # build both suites, then run every test through ctest
```

`cmake --build build` on its own only builds the default targets, the `stack` library and the
examples: the test executables are excluded from it, so build them by name (`--target unit_tests`, `--target
system_tests`) or through `check`. Running `ctest` without building them first reports them as
`NOT_BUILT`.

`check` runs each test in its own process, so a crash or hang in one test can't take the others
with it. When any test fails, `ctest` exits with an error and the build ends with `gmake ... Error`
lines: look above them for the `The following tests FAILED:` list. To see why:

```sh
cd build && ctest --rerun-failed --output-on-failure
```

Don't build or run `ctest` with `sudo`. Files that root creates in `build/` can't be overwritten
later, and `ctest` then fails with "Permission denied" on `unit_tests[1]_tests.cmake`. To fix it:
`sudo chown -R "$USER": build`. Only the interop script needs root.

### Running a suite directly

Faster while you work on something, and you get the full gtest report:

```sh
cmake --build build --target unit_tests system_tests
./build/unit_tests
./build/system_tests

./build/unit_tests --gtest_filter='Window.*'            # one suite
./build/unit_tests --gtest_filter='Data.*Retransmit*'   # wildcards
./build/unit_tests --gtest_list_tests                   # every test name
```

The test builds log at the DEBUG level (`include/log.h`): state changes, ARP, and the reason for
every dropped frame. The log is thrown away unless you name a file for it, so the test report
on stderr stays readable:

```sh
STACK_LOG=stack.log ./build/unit_tests --gtest_filter='Data.*'
grep '\[tcp\]' stack.log      # e.g. [tcp] 10.0.0.1:80 > 10.0.0.2:40000 ESTABLISHED -> CLOSE_WAIT
```

`cmake -DSTACK_LOG_LEVEL=WARN` (or ERR, INFO, DEBUG) builds every target at one level instead.

### Sanitizers

Use a separate build directory per sanitizer:

```sh
cmake -S . -B build-asan -DSTACK_SANITIZE=address   # AddressSanitizer + UBSan
cmake --build build-asan --target unit_tests system_tests
./build-asan/unit_tests && ./build-asan/system_tests

cmake -S . -B build-tsan -DSTACK_SANITIZE=thread    # ThreadSanitizer
cmake --build build-tsan --target system_tests
./build-tsan/system_tests
```

Both run clean.

### Captures of failing tests

Every unit and system test records the frames its stacks send and receive, in memory. When a
test fails, they are written as pcap files, and the failure output says where:

```
  capture: test-captures/Transfer.TwoPercentLoss.a.test0.pcap (1235 frames)
```

The files go to `test-captures/` in the working directory (the build directory under ctest),
one per stack and interface: `<Suite>.<Test>.<stack>.<interface>.pcap`.

- **Unit tests:** the stack is `stack`, and the timestamps are the fake clock's: 1970-01-01 plus
  the test's simulated time, so a delayed ACK shows up exactly 200 ms after the data.
- **System tests:** stacks `a` and `b`, real time. Each file is that stack's view of the wire
  *after* the link's impairments: a frame in `a`'s file that is missing from `b`'s was lost on
  the link, and a frame that appears twice in `b`'s was duplicated.
- **Loopback** traffic goes to `<stack>.lo.pcap` (e.g. `Transfer.LoopbackOnOneStack`).

Only the last 4,096 frames per interface are kept; set `TEST_CAPTURE_FRAMES` for more. Set
`TEST_CAPTURE=always` to write the files for passing tests too:

```sh
TEST_CAPTURE=always build/system_tests --gtest_filter='Transfer.TwoPercentLoss'
tcpdump -nn -r test-captures/Transfer.TwoPercentLoss.a.test0.pcap | head
```

The recording happens in the test harness (`tests/support/capture.hpp`), not in the stack:
`src/` is unchanged, and the tests still run exactly the code that ships. Extra stacks a test
creates itself (some ARP and routing tests) aren't recorded.

### Interop with Linux

Needs root and `python3`. The scenarios with delay, loss, reordering or duplication also need
`iproute2` with the netem module (`sudo modprobe sch_netem`); without it they're skipped.
`tcpdump` is optional (captures go next to the logs), but without it the zero-window scenarios
can't check that a window actually closed.

```sh
cmake --build build --target interop_peer
sudo tests/interop/run_interop.sh build/interop_peer
```

`interop_peer` brings the stack up with `stack_create` and `stack_start`, like the file_transfer
example: tap0 + loopback and a default route via 192.168.100.1. On a kernel booted without IPv6,
`tap_setup` can't write `disable_ipv6` and only logs a warning.

Each scenario creates `tap0` (192.168.100.1, the stack is .2), runs an echo test and checks every
byte that comes back. In `stack-server` scenarios Linux is the client; in `stack-client` scenarios
the stack connects to a Linux echo server. `netem` impairs Linux → stack; `STACK_DROP_PCT` impairs
stack → Linux. In `zero_window_stack` and `zero_window_linux` the echo server (the stack, or
Linux on a 16 KB receive buffer) stops reading for 3 s after its first read, so its receive window
fills and closes and the sender has to wait it out with zero-window probes; the scenario fails if
the capture shows no zero window from that side. A scenario that produces no result within `CASE_TIMEOUT` seconds (default 120)
counts as stalled. `interop_peer` waits for its connections to finish closing before it exits,
so data still in the send buffer isn't lost when the process ends.

Logs and `.pcap` files land in `interop-logs/`; `tcpdump -nn -r interop-logs/<case>.pcap` shows
what happened. `<case>.stack.err` has the stack's DEBUG log, including a
`[tcp] fault injection: dropped seq=<n>` line for every segment `STACK_DROP_PCT` dropped. The script also fails a scenario if Linux counted TCP checksum errors
(`/proc/net/snmp`, `InCsumErrors`) on segments from the stack.

#### One scenario

To run a single scenario, set `ONLY` to its name (the name after `===` in the output, or the
first argument of a `run_case` line in `run_interop.sh`):

```sh
sudo ONLY=delay_stack_server tests/interop/run_interop.sh build/interop_peer
```

Without `ONLY`, every scenario runs. Scenarios that don't match are skipped silently and don't
count in the totals. `sudo` accepts `VAR=value` before the command, so the variable reaches the
script.

#### Choosing the stack's drops

`STACK_DROP_PCT` sets how many of the TCP segments the stack sends are dropped (every segment
counts: data, retransmissions and pure ACKs). `STACK_DROP_SEED` decides which ones:

| `STACK_DROP_SEED` | drops |
|---|---|
| unset, or `0` | the default seed: the same drops on every run |
| a number (decimal, or hex with `0x`) | that seed's drops; the same number repeats them |
| `random` | a new seed each run, written to `interop-logs/<case>.stack.err` as `STACK_DROP_SEED=<n>` |

`sudo` clears your environment, so put the variables after it, not before:

```sh
sudo STACK_DROP_SEED=3 ONLY=loss_from_stack tests/interop/run_interop.sh build/interop_peer
```

The scenario's header line shows the seed it ran with, e.g. `stack drop 3% (seed 3)`.

**Comparing builds.** One seed is one loss pattern, and the rate depends mostly on how many of
those losses end in an RTO, so a single run says little. Run each build over the same seeds and
compare the spread, not one number:

```sh
for seed in 1 2 3 4 5 6 7 8; do
  sudo STACK_DROP_SEED=$seed ONLY=loss_from_stack tests/interop/run_interop.sh build/interop_peer | grep MB/s
done
```

**Looking for new problems.** Run with `STACK_DROP_SEED=random` a few times. When a run fails or
looks odd, take its seed from the log and run it again:

```sh
sudo STACK_DROP_SEED=random ONLY=loss_from_stack tests/interop/run_interop.sh build/interop_peer
grep STACK_DROP_SEED interop-logs/loss_from_stack.stack.err   # e.g. STACK_DROP_SEED=384363570
sudo STACK_DROP_SEED=384363570 ONLY=loss_from_stack tests/interop/run_interop.sh build/interop_peer
```

A seed fixes which *sends* are dropped (the 30th, the 61st, ...), not which segments. In the echo
scenarios the stack's pure ACKs for Linux's data interleave with its data segments depending on
timing, so a repeat comes close to the original run but isn't always identical.

`fake_set_drop_percent` and `fake_set_drop_seed` (`tests/fakes/fake_env.h`) set the same controls
from C; `fake_set_drop_seed(0)` goes back to the default seed. `interop_peer` calls them through
`fake_drop_from_env()`, and the `FakeDrops` unit test uses them to check the generator itself.

#### What Linux's TCP did

To see how Linux's TCP behaved during a scenario, wrap it in `nstat`. Run `nstat` as your own
user, not with `sudo`, because it keeps its saved values per user:

```sh
nstat -n
sudo ONLY=delay_stack_server tests/interop/run_interop.sh build/interop_peer
nstat | grep -iE 'dsack|undo|retrans'
```

`nstat -n` saves the current counters; the second `nstat` shows only what changed since. The
counters are system-wide, so other TCP traffic on the machine adds a little noise.
`TcpRetransSegs` counts Linux's retransmissions, and `TcpExtTCPDSACKRecv` the D-SACKs it got
back. When the two are equal, every retransmission was unnecessary and the stack reported it.

To see bytes in flight and announced windows over time, read the capture with `tshark` (in the
`tshark` package):

```sh
tshark -r interop-logs/<case>.pcap -Y 'ip.src==192.168.100.2 && tcp.len>0' \
  -T fields -e frame.time_relative -e tcp.analysis.bytes_in_flight | awk 'NR%50==0'
```

`tcpdump` records packets from Linux after netem has delayed them, so bytes in flight computed
from the capture are too low for Linux's side. The stack's side is accurate.

#### Throughput

All scenarios pass. The rates say how well recovery works:

| Scenario | Rate | Limited by |
|---|---|---|
| clean scenarios | ~10 MB/s | the TAP link |
| `loss_from_stack` (the stack drops 3% of what it sends) | 1.7–6.2 MB/s over seeds 1–8 (median about 3.8) | the benchmark for the stack as a sender. SACK recovery resends every lost hole in one round trip and go-back-N follows an RTO. Was 0.06–0.18 MB/s with a fixed 1 s RTO, 0.7–0.9 MB/s with RTT estimation; on the same machine as these runs, 0.3–0.9 MB/s before loss recovery (25c, 25d) |
| `delay_stack_server` (20 ± 5 ms jitter, which reorders) | 2–3.5 MB/s | Linux's ramp-up after recovery; was 0.41 MB/s before the stack sent D-SACKs |
| `reorder_to_stack` (a quarter of the packets skip a 10 ms delay) | 0.9–3.4 MB/s | Linux treats reordering by a full round trip as loss, even with D-SACKs; a regression check, not a benchmark |

Rates vary between runs when netem adds randomness; compare several runs.

## Tests for review findings

No test is disabled: every review finding that had a test is fixed. The findings still open
(16, 36, 37, 49) came from reading the code and have no test yet.

For a new finding, write a test that describes the RFC behaviour and fails on current main for
the reason the finding gives. Put it in the suite it belongs to, disabled with the `DISABLED_`
prefix and named after the finding (`DISABLED_F55_...`), until the fix lands. Run disabled tests
on the binary directly (`ctest` and `check` only list them as "Not Run (Disabled)"):

```sh
./build/unit_tests --gtest_also_run_disabled_tests --gtest_filter='*F55*'   # F + the finding's number
```

When the fix lands and the test passes, remove the prefix, so it guards against regressions.
Fixed findings and their tests:

| Finding | Tests now in |
|---|---|
| 20, 21, 26 | `window_test.cpp` |
| 22, 32 | `close_test.cpp` |
| 23 | `timestamps_test.cpp` |
| 24 | `rtt_test.cpp` |
| 25a, 25b, 25c, 25d, 52, 53, 54 | `congestion_test.cpp` |
| 27 | `handshake_test.cpp` |
| 28 | `handshake_test.cpp`, `cookie_test.cpp` |
| 30 | `network_test.cpp` |
| 33 | `send_window_test.cpp` |
| 34 | `handshake_test.cpp`, `cookie_test.cpp` |
| 50 | `dsack_test.cpp` |

## How the unit tests work

`tests/unit/stack_fixture.hpp` is the fixture most unit tests use:

- `listen()`, `open_passive()`, `open_active()` set up a connection and return a `PeerConn`:
  the peer's view of sequence numbers, window and negotiated options.
- `peer_send(c, flags, payload)` sends a segment from the peer; `inject(seg)` sends any hand-built
  one.
- `next_out()` runs the TX worker and returns the next TCP segment the stack sent. Every segment is
  checked on the way out: IP and TCP checksums, option encoding, the 40-byte option limit, the
  data offset, the 1514-byte frame limit, and the IP length. `take_raw_frames()` returns every
  frame unparsed (ARP, UDP, ICMP).
- `advance(ms)` moves the fake clock in 10 ms steps, running timers and the TX worker at each step.
  `advance(ms, step)` takes a larger step for long waits.
- `app_read()` / `app_write()` call the socket API on another thread with a timeout.

Two checks run in every test without being asked:

- **Deadlock guard.** Every call into the stack runs on a helper thread. If it doesn't return
  within 2 s, the test fails with "stack did not return within 2 s while processing <segment>".
  Attach a debugger to see the stuck threads.
- **Packet-leak check.** After each test, the packet pool must be back to where it started. A
  failure here means a `retain_pkt` without a matching `release_pkt`. Other references, such as a
  listener's or a connection's, aren't counted.

Each test stack has two interfaces, like one from `stack_create`: `test0` (the "wire", whose transmit function
hands frames to the test) and loopback. Injected frames are marked as arriving on `test0`.
`th_stack_create_gw()` adds a default route via a gateway on `test0`'s subnet. Loopback has no RX
thread in the unit tests: `th_drain_ingress()` processes what loopback put on the ingress queue.

Frames are built and parsed by `tests/support/wire.cpp` (TCP) and `tests/unit/frames.hpp` (UDP,
ICMP, raw IPv4), which share no code with the stack, so a bug in the stack's checksum or option
code can't cancel itself out.

The tests never include stack headers that use C11 atomics (`pkt.h`, `arp.h`,
`tcp_conn_socket.h`, `tcp_listener_socket.h`): C++ can't compile them. Everything they need goes
through `harness.h`, including opaque `th_pkt_*` / `th_ring_*` functions for packets. The
data-structure tests include the plain headers (`heap.h`, `queue.h`, `routing_table.h`, ...)
directly.

## Layout

```
tests/
  fakes/       fake_time.c, fake_random.c, fake_env.h   link-time replacements
  support/     harness.c/.h   C glue: builds stacks without TAP, drives TX, timers and loopback
               wire.cpp/.hpp  independent TCP frame builder and parser
               blocking.hpp   blocking calls with timeouts
               capture.hpp    frame captures, written as pcap when a test fails
               test_main.cpp  gtest main (report to stderr, stack log to STACK_LOG)
  unit/        stack_fixture.hpp   the fixture
               frames.hpp          UDP / ICMP / raw IPv4 frame helpers
               handshake      both opens, half-open limits, RSTs for closed ports and listeners
               cookie         SYN cookies: when they're sent, checked, and when they expire
               data, close, robustness   TCP data transfer, closing (close() vs end_send:
                              RST for unread data, the orphan FIN_WAIT_2 timeout),
                              malformed input
               window         acceptability test, rate limit, zero window, window scaling,
                              SND.WL1/WL2
               timestamps     which TSval the stack echoes (RFC 7323)
               rtt            RTT estimation and the RTO (RFC 6298, Karn)
               congestion     ssthresh after a loss, cwnd growth, the initial window after a
                              lost SYN (RFC 5681, RFC 3465); loss recovery: SACK (RFC 6675),
                              NewReno (RFC 6582), go-back-N after an RTO
               dsack          D-SACK for duplicate segments (RFC 2883)
               send_window    sending into the peer's window: silly window avoidance (RFC 1122
                              4.2.3.4), the persist timer and zero-window probes, Nagle
               network        ARP retries and flushing, routing via a gateway, IPv4 options and
                              length, UDP checksums
               l3             ICMP echo, Ethernet demux, IPv4 input checks, strong host, loopback,
                              UDP and ping sockets, ARP pending queue and unsolicited replies
               socket         bind rules, the exact address before the wildcard, free ports
                              for sockets that don't bind one, close waking blocked calls
               structures     heap, queue, packet pool and ring, socket fds, checksums, routing
                              table
               timer          the timer manager and timer_should_execute() on their own
  system/      link.hpp (simulated link), transfer_test.cpp
  interop/     interop_peer.c, linux_peer.py, run_interop.sh
```

The tests only use the stack through public headers and structs. If you rename a struct field or
change a function the harness uses (`harness.c`: `construct_stack`, `set_nw_if_struct`,
`insert_incomplete_for_ip`, the fields read in `th_conn_lookup`), update it there.
