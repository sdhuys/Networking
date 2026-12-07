// Timestamps (RFC 7323): which TSval the stack echoes in TSecr.
// TS.Recent is only updated from a segment that is acceptable, not a RST, has
// TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent (RFC 7323 4.3). That last condition
// makes the stack echo the segment its last ACK was waiting for: the first of several
// segments covered by one delayed ACK, the hole-filling segment rather than a later
// out-of-order one. On the handshake, TS.Recent is taken from the SYN or SYN-ACK directly.

#include "stack_fixture.hpp"

class Timestamps : public StackTest
{
      protected:
	int l = -1;
	PeerConn c;
	uint32_t base_ts = 0; // a TSval above everything the peer sent during the handshake

	void SetUp() override
	{
		StackTest::SetUp();
		l = listen(9000);
		c = open_passive(l, 9000, 45000);
		ASSERT_TRUE(c.ts) << "the default SYN offers timestamps";
		base_ts = (uint32_t)fake_clock_ms() + 100000;
	}

	// peer data segment at `seq` with an explicit TSval; doesn't advance peer_nxt
	int send_with_ts(uint32_t seq, uint32_t tsval, const std::vector<uint8_t> &data,
			 uint8_t flags = ACK | PSH)
	{
		TcpSegment s = seg_for(c, flags);
		s.seq = seq;
		s.payload = data;
		s.opts.ts->first = tsval;
		return inject(s);
	}

	static uint32_t tsecr(const TcpSegment &s)
	{
		if (!s.opts.ts)
			throw std::runtime_error("segment has no timestamp option: " + s.describe());
		return s.opts.ts->second;
	}

	// the TSecr the stack echoes right now, without new peer data: provoke an ACK with
	// an old (duplicate) segment, which the stack ACKs immediately and must not use to
	// update TS.Recent (it is below the window)
	uint32_t current_echo()
	{
		TcpSegment s = seg_for(c, ACK);
		s.seq = c.peer_nxt - 1;
		s.payload = {0};
		s.opts.ts->first = 1; // older than anything: must not move TS.Recent
		inject(s);
		return tsecr(next_out("ACK for a duplicate segment"));
	}
};

// Finding 23: in-order data, one delayed ACK: echo the segment's TSval.
TEST_F(Timestamps, DelayedAckEchoesTheSegmentsTsval)
{
	send_with_ts(c.peer_nxt, base_ts, pattern(100));
	c.peer_nxt += 100;
	advance(500);
	TcpSegment a = next_out("delayed ACK");
	EXPECT_EQ(a.ack, c.peer_nxt);
	EXPECT_EQ(tsecr(a), base_ts) << "TSecr must echo the peer's latest in-order TSval";
	app_read(c, 100);
}

// Each ACK echoes the newest in-order segment it was waiting for: the echo keeps moving
// forward (the frozen echo broke Linux's RTT estimate in the interop "everything" run).
TEST_F(Timestamps, EchoFollowsThePeerAcrossManyAcks)
{
	for (uint32_t i = 0; i < 5; i++) {
		send_with_ts(c.peer_nxt, base_ts + i * 10, pattern(100, i));
		c.peer_nxt += 100;
		advance(500);
		TcpSegment a = next_out("delayed ACK");
		EXPECT_EQ(tsecr(a), base_ts + i * 10) << "ACK " << i;
		app_read(c, 100);
	}
}

// Two segments covered by one ACK: echo the first one, so the peer's RTT sample includes
// the time our ACK was held back (RFC 7323 4.3, case A).
TEST_F(Timestamps, OneAckForTwoSegmentsEchoesTheFirst)
{
	uint32_t mss = info(c).rcv_mss;
	ASSERT_GT(mss, 0u);
	send_with_ts(c.peer_nxt, base_ts, pattern(mss, 1), ACK);
	c.peer_nxt += mss;
	send_with_ts(c.peer_nxt, base_ts + 50, pattern(mss, 2), ACK);
	c.peer_nxt += mss;
	TcpSegment a = next_out("ACK for two full-sized segments");
	ASSERT_EQ(a.ack, c.peer_nxt) << "one ACK covers both segments";
	EXPECT_EQ(tsecr(a), base_ts) << "echo the first segment, not the second";
	app_read(c, 2 * mss);
}

// An out-of-order segment must not update TS.Recent; the segment that fills the hole does
// (RFC 7323 4.3, case C).
TEST_F(Timestamps, OutOfOrderSegmentDoesNotMoveTheEcho)
{
	uint32_t hole = c.peer_nxt;
	uint32_t before = current_echo();

	// the later segment arrives first, with the newer TSval
	send_with_ts(hole + 1000, base_ts + 50, pattern(1000, 2));
	TcpSegment dup = next_out("duplicate ACK for out-of-order data");
	ASSERT_EQ(dup.ack, hole);
	EXPECT_EQ(tsecr(dup), before) << "an out-of-order segment must not update TS.Recent";

	// the hole is filled by the older segment
	send_with_ts(hole, base_ts, pattern(1000, 1));
	TcpSegment a = next_out("ACK when the hole is filled");
	ASSERT_EQ(a.ack, hole + 2000);
	EXPECT_EQ(tsecr(a), base_ts) << "echo the segment that filled the hole";

	c.peer_nxt = hole + 2000;
	app_read(c, 2000);
}

// A RST never updates TS.Recent, even when it is in the window and draws a challenge ACK.
TEST_F(Timestamps, RstDoesNotMoveTheEcho)
{
	uint32_t before = current_echo();
	advance(1000); // past the challenge ACK rate limit
	TcpSegment rst = seg_for(c, RST);
	rst.seq = c.peer_nxt + 10; // in the window but not exact: challenge ACK (RFC 5961)
	rst.opts.ts->first = base_ts;
	inject(rst);
	TcpSegment a = next_out("challenge ACK for an in-window RST");
	EXPECT_EQ(tsecr(a), before) << "a RST must not update TS.Recent";
	EXPECT_TRUE(exists(c));
}

// A segment outside the window is rejected before TS.Recent is looked at.
TEST_F(Timestamps, RejectedSegmentDoesNotMoveTheEcho)
{
	uint32_t before = current_echo();
	advance(1000); // past the out-of-window ACK rate limit
	send_with_ts(c.peer_nxt + 10000000, base_ts, pattern(100));
	TcpSegment a = next_out("ACK for an out-of-window segment");
	EXPECT_EQ(a.ack, c.peer_nxt);
	EXPECT_EQ(tsecr(a), before) << "a rejected segment must not update TS.Recent";
}

// Active open: TS.Recent comes straight from the SYN-ACK. A TSval above 2^31 is "before" 0
// in wraparound order, so this fails if the SYN-ACK goes through the general update rule.
TEST_F(Timestamps, ActiveOpenEchoesTheSynAcksTsval)
{
	TcpOptions o = linux_syn_options();
	o.ts->first = 0x90000000u;
	PeerConn a = open_active(46000, 80, o);
	ASSERT_TRUE(a.ts);
	TcpSegment ack = next_out("ACK of the SYN-ACK");
	EXPECT_EQ(ack.flags, ACK);
	EXPECT_EQ(tsecr(ack), 0x90000000u) << "the ACK of the SYN-ACK echoes its TSval";
}
