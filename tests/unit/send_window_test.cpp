// Sending into the peer's window:
// - sender-side silly window avoidance (RFC 1122 4.2.3.4, RFC 9293 3.8.6.2.1, finding 33): a
//   segment smaller than an MSS goes out when (1) a full segment fits, (2) everything queued
//   fits, (3) half the largest window the peer ever offered fits, or (4) the persist timer
//   fires while the window is open
// - the persist timer: only while data waits and nothing is in flight; probes a zero window
//   (RFC 9293 3.8.6.1), and isn't postponed by small window updates
// - Nagle's algorithm (RFC 9293 3.7.4), off by default, switched with tcp_set_nagle

#include "stack_fixture.hpp"

namespace
{
constexpr uint32_t MSS = 1460;
constexpr uint64_t SWS_OVERRIDE_MS = 200; // TCP_SWS_OVERRIDE_MS
} // namespace

class SendWindow : public StackTest
{
      protected:
	int l = -1;
	uint16_t next_port = 46000;

	void SetUp() override
	{
		StackTest::SetUp();
		l = listen(9000);
	}

	// A peer without window scaling, SACK or timestamps, so its window field is the window
	// in bytes. It offers `syn_window` in its SYN and in the handshake's ACK
	PeerConn open(uint16_t syn_window)
	{
		TcpOptions o;
		o.mss = MSS;
		return open_passive(l, 9000, next_port++, o, 1000, syn_window);
	}

	// the data segments the stack sent; the peer's view (stack_nxt) follows them
	std::vector<TcpSegment> data_out(PeerConn &p)
	{
		std::vector<TcpSegment> v;
		for (auto &s : drain_out()) {
			peer_saw(p, s);
			if (!s.payload.empty())
				v.push_back(s);
		}
		return v;
	}

	static uint32_t bytes(const std::vector<TcpSegment> &v)
	{
		uint32_t n = 0;
		for (auto &s : v)
			n += (uint32_t)s.payload.size();
		return n;
	}

	// the peer ACKs everything it has seen and announces `window`
	void ack_with_window(PeerConn &p, uint16_t window)
	{
		p.peer_window = window;
		peer_send(p, ACK);
	}

	bool persist_armed(const PeerConn &p)
	{
		return info(p).zero_window_probing;
	}
};

// ------------------------------------------------------------ the four send rules

// rule 1: full segments go out at once, and the rest by rule 2 (everything queued fits)
TEST_F(SendWindow, FullSegmentsGoOutAtOnce)
{
	PeerConn p = open(65535);
	app_write(p, pattern(3000));
	auto out = data_out(p);
	EXPECT_EQ(bytes(out), 3000u);
	ASSERT_GE(out.size(), 2u);
	EXPECT_EQ(out[0].payload.size(), MSS);
	EXPECT_FALSE(persist_armed(p));
}

// rule 2: a window smaller than an MSS takes a write that fits it whole, at once
TEST_F(SendWindow, SmallWriteThatFitsGoesOutAtOnce)
{
	PeerConn p = open(65535);
	ack_with_window(p, 500);
	app_write(p, pattern(300));
	EXPECT_EQ(bytes(data_out(p)), 300u);
	EXPECT_FALSE(persist_armed(p));
}

// rule 3: a peer that never offers more than 500 bytes (a small buffer) gets 500 at a time,
// without waiting for any timer
TEST_F(SendWindow, PeerWithSmallBufferGetsHalfItsLargestWindowAtOnce)
{
	PeerConn p = open(500);
	app_write(p, pattern(2000));
	auto out = data_out(p);
	EXPECT_EQ(bytes(out), 500u) << "fill the window: it is the largest the peer ever offered";
	ack_with_window(p, 500);
	EXPECT_EQ(bytes(data_out(p)), 500u) << "and the next 500 once it's ACKed";
}

// the largest window counts every offer, not only the handshake's: after 8000, a 1000-byte
// window is under half of it, so rule 3 doesn't apply
TEST_F(SendWindow, LargestWindowIncludesLaterOffers)
{
	PeerConn p = open(500);
	ack_with_window(p, 8000);
	ack_with_window(p, 1000);
	app_write(p, pattern(3000));
	EXPECT_EQ(bytes(data_out(p)), 0u) << "1000 is under half of the 8000 offered before";
	advance(SWS_OVERRIDE_MS + 50);
	EXPECT_EQ(bytes(data_out(p)), 1000u);
}

// rule 4 (finding 33): the peer offered 65535 and then shrank its window to 500. Rules 1-3
// refuse; the persist timer lets what fits out after the SWS override timeout
TEST_F(SendWindow, SmallWindowGetsDataAfterTheOverrideTimeout)
{
	PeerConn p = open(65535);
	ack_with_window(p, 500);
	app_write(p, pattern(2000));
	EXPECT_EQ(bytes(data_out(p)), 0u) << "500 is under half the largest window: wait";
	EXPECT_TRUE(persist_armed(p));

	advance(SWS_OVERRIDE_MS - 50);
	EXPECT_EQ(bytes(data_out(p)), 0u) << "not before the timeout";
	advance(100);
	auto out = data_out(p);
	EXPECT_EQ(bytes(out), 500u) << "then fill the window";
	EXPECT_FALSE(persist_armed(p)) << "data is in flight: its ACK drives the next decision";
}

// a peer sending small window updates must not keep postponing the rule 4 send: the timer is
// armed once, not restarted by every refused send
TEST_F(SendWindow, SmallWindowUpdatesDontPostponeTheOverride)
{
	PeerConn p = open(65535);
	ack_with_window(p, 500);
	app_write(p, pattern(4000));
	uint64_t waited = 0;
	uint32_t got = 0;
	for (int i = 1; i <= 8 && got == 0; i++) {
		advance(50);
		waited += 50;
		got = bytes(data_out(p));
		if (got == 0)
			ack_with_window(p, (uint16_t)(500 + 20 * i)); // grows, but stays small
	}
	EXPECT_GT(got, 0u) << "the window updates kept restarting the timer";
	EXPECT_LE(waited, SWS_OVERRIDE_MS + 50);
}

// ------------------------------------------------------------ the persist timer

// a zero window is probed (one byte the peer already has, snd_una - 1), with a backed-off
// interval, and nothing beyond the window is sent
TEST_F(SendWindow, ZeroWindowIsProbedWithBackoff)
{
	PeerConn p = open(65535);
	ack_with_window(p, 0);
	app_write(p, pattern(1000));
	EXPECT_EQ(bytes(data_out(p)), 0u);
	ASSERT_TRUE(persist_armed(p));
	uint32_t first = info(p).rto_ms;

	auto probes_in = [&](uint64_t ms) {
		advance(ms);
		int n = 0;
		for (auto &s : drain_out()) {
			EXPECT_EQ(s.seq, p.stack_nxt - 1)
			    << "probe outside the window: " << s.describe();
			EXPECT_LE(s.payload.size(), 1u);
			n++;
			peer_send(p, ACK); // a live peer answers every probe, window still 0
		}
		return n;
	};
	EXPECT_EQ(probes_in(first + 20), 1) << "first probe after the RTO";
	EXPECT_EQ(probes_in(first + 20), 0) << "the interval doubles";
	EXPECT_EQ(probes_in(first), 1);
	EXPECT_TRUE(persist_armed(p));
}

// the probe's answer opens the window a little (600, still under half of 65535): the data
// goes out after the short SWS override, not after the backed-off probe interval
TEST_F(SendWindow, ZeroWindowThatOpensSlightlyGetsDataSoon)
{
	PeerConn p = open(65535);
	ack_with_window(p, 0);
	app_write(p, pattern(2000));
	advance(info(p).rto_ms + 20); // first probe
	drain_out();
	ack_with_window(p, 600);
	advance(SWS_OVERRIDE_MS + 50);
	EXPECT_EQ(bytes(data_out(p)), 600u);
}

// the window-update ACK that opened the window is lost: the next probe's answer carries the
// open window, and the data flows
TEST_F(SendWindow, LostWindowUpdateIsRecoveredByTheNextProbe)
{
	PeerConn p = open(65535);
	ack_with_window(p, 0);
	app_write(p, pattern(3000));
	p.peer_window = 8000; // the peer opened its window; the ACK saying so never arrived
	bool probed = false;
	for (int i = 0; i < 20 && !probed; i++) {
		advance(100);
		for (auto &s : drain_out())
			if (s.seq == p.stack_nxt - 1)
				probed = true;
	}
	ASSERT_TRUE(probed) << "no probe: the stack would wait forever";
	peer_send(p, ACK); // the answer to the probe, window 8000
	EXPECT_EQ(bytes(data_out(p)), 3000u);
}

// with data in flight its ACKs re-run the send decision: no timer, and no small segment
// squeezed into what's left of the window
TEST_F(SendWindow, NoPersistTimerWhileDataIsInFlight)
{
	PeerConn p = open(3000);
	app_write(p, pattern(5000));
	EXPECT_EQ(bytes(data_out(p)), 2 * MSS) << "two full segments (rule 1)";
	EXPECT_FALSE(persist_armed(p)) << "data in flight: no timer";
	EXPECT_EQ(bytes(data_out(p)), 0u)
	    << "not the 80 bytes left in the window: rules 2 and 3 refuse, the ACK is coming";
	ack_with_window(p, 3000);
	EXPECT_EQ(bytes(data_out(p)), 5000u - 2 * MSS) << "the ACK opened the window";
}

// ------------------------------------------------------------ Nagle

TEST_F(SendWindow, WithoutNagleSmallWritesGoOutAtOnce)
{
	PeerConn p = open(65535);
	app_write(p, pattern(10));
	EXPECT_EQ(bytes(data_out(p)), 10u);
	app_write(p, pattern(10, 2));
	EXPECT_EQ(bytes(data_out(p)), 10u) << "Nagle is off by default: no wait for the ACK";
}

TEST_F(SendWindow, NagleHoldsSmallSegmentsWhileDataIsInFlight)
{
	PeerConn p = open(65535);
	ASSERT_EQ(th_set_nagle(st, p.fd, true), 0);
	app_write(p, pattern(10));
	EXPECT_EQ(bytes(data_out(p)), 10u) << "nothing in flight: goes at once";
	app_write(p, pattern(10, 2));
	app_write(p, pattern(10, 3));
	EXPECT_EQ(bytes(data_out(p)), 0u) << "held while the first 10 bytes are unACKed";
	EXPECT_FALSE(persist_armed(p)) << "Nagle needs no timer: the ACK will come";
	peer_send(p, ACK);
	auto out = data_out(p);
	EXPECT_EQ(out.size(), 1u) << "the held writes go out together";
	EXPECT_EQ(bytes(out), 20u);
}

TEST_F(SendWindow, NagleNeverHoldsFullSegments)
{
	PeerConn p = open(65535);
	ASSERT_EQ(th_set_nagle(st, p.fd, true), 0);
	app_write(p, pattern(10));
	data_out(p);
	app_write(p, pattern(2 * MSS + 10, 2));
	auto out = data_out(p);
	EXPECT_EQ(bytes(out), 2 * MSS) << "full segments go; only the 10-byte tail waits";
}

TEST_F(SendWindow, SwitchingNagleOffReleasesHeldData)
{
	PeerConn p = open(65535);
	ASSERT_EQ(th_set_nagle(st, p.fd, true), 0);
	app_write(p, pattern(10));
	data_out(p);
	app_write(p, pattern(10, 2));
	EXPECT_EQ(bytes(data_out(p)), 0u);
	ASSERT_EQ(th_set_nagle(st, p.fd, false), 0);
	EXPECT_EQ(bytes(data_out(p)), 10u) << "no need to wait for the ACK any more";
}

TEST_F(SendWindow, NagleDoesNotHoldTheFin)
{
	PeerConn p = open(65535);
	ASSERT_EQ(th_set_nagle(st, p.fd, true), 0);
	app_write(p, pattern(10));
	data_out(p);
	app_write(p, pattern(10, 2));
	ASSERT_EQ(th_end_send(st, p.fd), 0);
	bool fin = false;
	uint32_t n = 0;
	for (auto &s : drain_out()) {
		n += (uint32_t)s.payload.size();
		fin = fin || (s.flags & FIN);
	}
	EXPECT_EQ(n, 10u);
	EXPECT_TRUE(fin) << "holding the last segment would only delay the close";
}

// a listener takes it for the connections it accepts (socket_test.cpp); UDP has none
TEST_F(SendWindow, NagleIsOnlyForTcp)
{
	int u = th_udp_open(st, 6950);
	EXPECT_EQ(th_set_nagle(st, u, true), -EOPNOTSUPP) << "UDP has no Nagle";
	th_close(st, u);
}
