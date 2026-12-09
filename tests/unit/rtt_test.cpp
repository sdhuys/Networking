// RTT estimation (RFC 6298): the RTO follows the measured round trip, backs off on a timeout,
// and the backoff ends at the next valid sample. Samples come from TSecr (RFC 7323) or, without
// timestamps, from one timed segment at a time, never from a retransmitted one (Karn).
// The RTO never goes below 200 ms (like Linux; RFC 6298 suggests 1 s).

#include "stack_fixture.hpp"

class Rtt : public StackTest
{
      protected:
	int l = -1;
	PeerConn c;

	void SetUp() override
	{
		StackTest::SetUp();
		l = listen(9000);
		c = open_passive(l, 9000, 44000);
	}

	// one round trip: the stack sends data, the peer ACKs it rtt_ms later
	void round_trip(PeerConn &p, uint32_t rtt_ms, int i = 0)
	{
		app_write(p, pattern(100, i));
		for (auto &s : drain_out())
			peer_saw(p, s);
		advance(rtt_ms);
		peer_send(p, ACK);
	}

	// round trips alternating between 20 and 180 ms: a jittery path whose RTO must rise well
	// above the 200 ms minimum, while staying below the 1 s initial value
	void jittery_round_trips(PeerConn &p)
	{
		for (int i = 0; i < 10; i++) {
			round_trip(p, 20, 2 * i);
			round_trip(p, 180, 2 * i + 1);
		}
	}

	uint32_t rto(const PeerConn &p) { return info(p).rto_ms; }
};

TEST_F(Rtt, RtoFollowsMeasuredRtt)
{
	for (int i = 0; i < 20; i++)
		round_trip(c, 10, i);
	EXPECT_LT(rto(c), 1000u) << "measured from 10 ms round trips, not the 1 s initial value";
	EXPECT_GE(rto(c), 200u) << "never below the minimum";
}

TEST_F(Rtt, JitterRaisesTheRtoAboveTheMinimum)
{
	jittery_round_trips(c);
	EXPECT_GT(rto(c), 300u) << "RTO = SRTT + 4*RTTVAR grows with the variation";
	EXPECT_LT(rto(c), 1000u);
}

// RFC 6298 5.5 and Karn: the doubled RTO stays until the next valid sample, then the computed
// value takes over again (not the 1 s initial value, and not the backed-off one).
TEST_F(Rtt, BackoffLastsUntilTheNextSample)
{
	for (int i = 0; i < 5; i++)
		round_trip(c, 10, i);
	uint32_t base = rto(c);

	app_write(c, pattern(100, 9));
	for (auto &s : drain_out())
		peer_saw(c, s);
	advance(base);
	TcpSegment r = next_out("retransmission after one RTO");
	peer_saw(c, r);
	EXPECT_EQ(rto(c), 2 * base) << "backed off";

	advance(10);
	peer_send(c, ACK); // echoes the retransmission's TSval: a valid 10 ms sample
	EXPECT_LT(rto(c), 2 * base) << "the sample ends the backoff";
	EXPECT_GE(rto(c), 200u);
}

// A TSecr of 0, from the future or older than any plausible RTT is not a sample.
TEST_F(Rtt, ImplausibleTsecrIsIgnored)
{
	jittery_round_trips(c);
	uint32_t before = rto(c);
	uint32_t now = (uint32_t)fake_clock_ms();
	uint32_t bad[] = {0, now + 100000, now - 120000};
	for (int i = 0; i < 3; i++) {
		app_write(c, pattern(100, 40 + i));
		for (auto &s : drain_out())
			peer_saw(c, s);
		advance(10);
		TcpSegment a = seg_for(c, ACK);
		a.opts.ts->second = bad[i];
		inject(a);
		EXPECT_EQ(rto(c), before) << "TSecr " << bad[i] << " must not be used";
	}
}

// Without timestamps, one segment per round trip is timed, so the RTO still follows the path.
TEST_F(Rtt, WithoutTimestampsOneSegmentIsTimed)
{
	TcpOptions o = linux_syn_options();
	o.ts.reset();
	PeerConn p = open_passive(l, 9000, 44001, o);
	ASSERT_FALSE(p.ts);
	jittery_round_trips(p);
	EXPECT_GT(rto(p), 300u);
	EXPECT_LT(rto(p), 1000u) << "a stuck 1 s would mean nothing was timed";
}

// Karn: without timestamps, the ACK of a retransmitted segment can't be timed (it could be for
// the original or the copy), so the backoff stays. The next segment sent fresh is timed again.
TEST_F(Rtt, KarnSkipsTheAckOfARetransmittedSegment)
{
	TcpOptions o = linux_syn_options();
	o.ts.reset();
	PeerConn p = open_passive(l, 9000, 44002, o);
	jittery_round_trips(p);
	uint32_t base = rto(p);

	app_write(p, pattern(100, 50));
	for (auto &s : drain_out())
		peer_saw(p, s);
	advance(base);
	peer_saw(p, next_out("retransmission after one RTO"));
	ASSERT_EQ(rto(p), 2 * base);

	advance(300);
	peer_send(p, ACK);
	EXPECT_EQ(rto(p), 2 * base) << "no sample from a retransmitted segment";

	round_trip(p, 20, 51);
	EXPECT_LT(rto(p), 2 * base) << "the next fresh segment is timed and ends the backoff";
}
