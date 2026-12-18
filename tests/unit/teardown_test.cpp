// Freeing a stack: construct_stack undoing a failed construction, and destruct_stack freeing a
// stack with live state.
//
// Lost heap memory is LeakSanitizer's job (cmake -DSTACK_SANITIZE=address, then run unit_tests;
// a leak makes it exit non-zero). These tests check what a sanitizer cannot:
//  - packets: the buffer pool is process-global and owns its packets, so a packet that is never
//    returned stays reachable and LSan never reports it
//  - error paths: allocation failure doesn't happen on its own, so the tests cause it
//  - behaviour: the RST sent to a peer whose connection is still open

#include "frames.hpp"
#include "nw_interface.h"
#include "routing_table.h"
#include "stack_constructor.h"
#include "stack_fixture.hpp"

class Teardown : public StackTest
{
      protected:
	// StackTest's SetUp without the frame capture, whose memory would count against the stack
	void SetUp() override
	{
		th_global_init();
		fake_set_drop_percent(0);
		// the first stack of the process initialises pool and libc state lazily; do that
		// before the baseline is taken
		th_stack_destroy(th_stack_create(STACK_IP, stack_mac.data(), nullptr, nullptr));
		pool_baseline = th_pool_free_count();
		create_stack();
	}

	// SYN and ACK from the peer, nothing from the app: the connection waits in the accept queue
	PeerConn handshake_only(uint16_t port, uint16_t peer_port)
	{
		PeerConn c;
		c.stack_port = port;
		c.peer_port = peer_port;
		c.peer_iss = c.peer_nxt = 7000;
		TcpSegment syn = seg_for(c, SYN);
		syn.opts = linux_syn_options();
		inject(syn);
		c.peer_nxt += 1;
		TcpSegment sa = next_out("SYN-ACK");
		c.stack_iss = sa.seq;
		c.stack_nxt = sa.seq + 1;
		c.ts = sa.opts.ts.has_value();
		peer_saw(c, sa);
		peer_send(c, ACK);
		return c;
	}

	void create_stack()
	{
		st = th_stack_create(STACK_IP, stack_mac.data(), &StackTest::on_tx, this);
		th_stack_add_arp(st, PEER_IP, peer_mac.data());
	}

	// Every kind of state a stack holds: sockets the app left open, connections in each stage,
	// buffered data both ways, armed timers, a packet waiting on ARP. This is also what makes
	// the ASan run meaningful: LSan only checks teardown code that actually runs.
	void make_live_state()
	{
		int l = listen(80);

		// data the app hasn't read, and data the peer hasn't acknowledged (retransmit
		// timer)
		PeerConn est = open_passive(l, 80, 40001);
		peer_send(est, ACK | PSH, pattern(1000));
		app_write(est, pattern(3000, 2));
		drain_out();

		// SYN_RCVD: the peer never completes the handshake
		PeerConn half;
		half.stack_port = 80;
		half.peer_port = 40003;
		half.peer_iss = half.peer_nxt = 9000;
		TcpSegment syn = seg_for(half, SYN);
		syn.opts = linux_syn_options();
		inject(syn);
		drain_out();

		// TIME_WAIT
		PeerConn tw = open_passive(l, 80, 40004);
		ASSERT_EQ(th_end_send(st, tw.fd), 0);
		TcpSegment fin = next_out("FIN");
		ASSERT_TRUE(fin.flags & FIN) << fin.describe();
		peer_saw(tw, fin);
		peer_send(tw, ACK);
		peer_send(tw, FIN | ACK);
		drain_out();
		ASSERT_EQ(info(tw).state, TH_TIME_WAIT);

		// orphan: the app closed it with data still unacknowledged
		PeerConn orphan = open_passive(l, 80, 40005);
		app_write(orphan, pattern(500, 3));
		ASSERT_EQ(th_close(st, orphan.fd), 0);
		drain_out();

		// accept queue: established, never accepted (last: open_passive accepts the oldest)
		handshake_only(80, 40002);
		drain_out();

		// a UDP socket holding a datagram, and a datagram waiting for an ARP reply
		int u = th_udp_open(st, 6800);
		ASSERT_GE(u, 0);
		auto d = build_udp(
		    peer_mac, stack_mac, ip(PEER_IP), ip(STACK_IP), 6100, 6800, {1, 2});
		th_inject(st, d.data(), d.size());
		const uint8_t x[4] = {1, 2, 3, 4};
		ASSERT_EQ(th_udp_sendto(st, u, x, sizeof(x), "10.0.0.77", 9), (long)sizeof(x));
		take_raw_frames(); // the ARP request
		EXPECT_LT(th_pool_free_count(), pool_baseline)
		    << "the stack should be holding packets";
	}

	// construct_stack with its allocation number n failing; true if it succeeded anyway
	static bool construct_with_failing_alloc(long n)
	{
		nw_interface ifs[2];
		const uint8_t mac[6] = {2, 0, 0, 0, 0, 2}, lo_mac[6] = {};
		const uint8_t ip[4] = {10, 0, 0, 2}, mask[4] = {255, 255, 255, 0};
		const uint8_t lo_ip[4] = {127, 0, 0, 1}, lo_mask[4] = {255, 0, 0, 0};
		set_nw_if_struct(&ifs[0], -1, "test0", mac, ip, mask, 1500, nullptr, 0);
		set_nw_if_struct(&ifs[1],
				 -1,
				 "lo",
				 lo_mac,
				 lo_ip,
				 lo_mask,
				 1500,
				 nullptr,
				 IF_NOARP | IF_LOOPBACK);
		static_route route{};
		route.gateway[0] = 10;
		route.gateway[3] = 1;

		fake_fail_alloc_after(n);
		struct stack *s = construct_stack(ifs, 2, &route, 1);
		fake_fail_alloc_after(-1);
		destruct_stack(s);
		return s != nullptr;
	}
};

// Destroying a stack with live state gives back every packet. Exact in every build. Lost heap
// memory is not checked here: LSan does that in the ASan build, and th_heap_in_use is too noisy
// elsewhere (mallinfo2 counts tcache chunks and misses other threads' arenas).
TEST_F(Teardown, DestroyingALiveStackReturnsEveryPacket)
{
	ASSERT_NO_FATAL_FAILURE(make_live_state());
	destroy_stack();
	EXPECT_EQ(th_pool_free_count(), pool_baseline);
}

// The stack won't answer again, so a peer that thinks its connection is open is told: one RST
// at the stack's next sequence number. Not for TIME_WAIT, where the peer has closed too
TEST_F(Teardown, DestroyingResetsOpenConnections)
{
	int l = listen(80);
	PeerConn est = open_passive(l, 80, 40001);
	PeerConn tw = open_passive(l, 80, 40002);
	ASSERT_EQ(th_end_send(st, tw.fd), 0);
	peer_saw(tw, next_out("FIN"));
	peer_send(tw, ACK);
	peer_send(tw, FIN | ACK);
	drain_out();
	ASSERT_EQ(info(tw).state, TH_TIME_WAIT);

	auto sent = destroy_stack();
	ASSERT_EQ(sent.size(), 1u);
	auto rst = parse(sent[0]);
	ASSERT_TRUE(rst.has_value());
	EXPECT_EQ(rst->flags, RST | ACK) << rst->describe();
	EXPECT_EQ(rst->dst_port, est.peer_port);
	EXPECT_EQ(rst->seq, est.stack_nxt);
}

// construct_stack checks every allocation: whichever one fails, it returns NULL and frees what
// it had made. Exact under ASan; in other builds th_heap_in_use is only as reliable as
// mallinfo2, so this is the one heap check worth running under the ASan job.
TEST_F(Teardown, ConstructionFailingAtAnyAllocationLeaksNothing)
{
	destroy_stack();
	long n = 0;
	for (;; n++) {
		size_t before = th_heap_in_use();
		bool built = construct_with_failing_alloc(n);
		ASSERT_EQ(th_heap_in_use(), before) << "allocation " << n << " failed";
		if (built)
			break;
		ASSERT_LT(n, 1000);
	}
	EXPECT_GE(n, 10) << "construct_stack makes more allocations than that";
	std::printf("construct_stack: %ld allocations, each failed once\n", n);
}