// Congestion control (RFC 5681): ssthresh after a loss comes from the data in flight, and
// congestion avoidance grows cwnd by one MSS per cwnd's worth of acknowledged bytes
// (byte counting, RFC 3465), however the peer splits its ACKs.
// Loss recovery: SACK-based (RFC 6675) when SACK was negotiated, NewReno (RFC 6582) when it
// wasn't, and go-back-N after an RTO.

#include "stack_fixture.hpp"

#include <algorithm>

class Congestion : public StackTest
{
      protected:
	int l = -1;
	PeerConn c;

	virtual TcpOptions syn_options()
	{
		return linux_syn_options();
	}
	void SetUp() override
	{
		StackTest::SetUp();
		l = listen(9000);
		c = open_passive(l, 9000, 44000, syn_options());
	}

	std::vector<TcpSegment> take_data()
	{
		std::vector<TcpSegment> v;
		for (auto &s : drain_out()) {
			peer_saw(c, s);
			if (!s.payload.empty())
				v.push_back(s);
		}
		return v;
	}
	void ack_up_to(uint32_t ack, std::vector<std::pair<uint32_t, uint32_t>> sacks = {})
	{
		TcpSegment a = seg_for(c, ACK);
		a.ack = ack;
		a.opts.sacks = std::move(sacks);
		inject(a);
	}
	// three duplicate ACKs for `hole`, SACKing [sacked_from, sacked_to) in three steps. With
	// SACK an ACK only counts as a duplicate when it SACKs something new, so each one moves
	// the right edge, as a real receiver's would
	void three_dupacks(uint32_t hole, uint32_t sacked_from, uint32_t sacked_to)
	{
		uint32_t span = sacked_to - sacked_from;
		for (uint32_t i = 1; i <= 3; i++)
			ack_up_to(hole, {{sacked_from, sacked_from + span * i / 3}});
	}
	// the app writes n bytes; returns the data segments it went out in
	std::vector<TcpSegment> send(size_t n, uint32_t seed)
	{
		app_write(c, pattern(n, seed));
		return take_data();
	}
	static std::vector<uint32_t> seqs(const std::vector<TcpSegment> &v)
	{
		std::vector<uint32_t> r;
		for (auto &s : v)
			r.push_back(s.seq);
		return r;
	}
	static bool sent(const std::vector<TcpSegment> &v, uint32_t seq)
	{
		for (auto &s : v)
			if (s.seq == seq)
				return true;
		return false;
	}
	// SACK fast recovery for a lost segment 1 of ten, then new data sent during the recovery
	// of which the first segment (n0) is lost too, with 4 segments SACKed above it.
	// Returns with n0 just resent
	struct LossAboveRecover {
		uint32_t seg1, old_recover, n0, n0_end, end;
		th_conn_info before; // right after the first cut
		std::vector<TcpSegment> resent;
	};
	LossAboveRecover loss_above_recover()
	{
		LossAboveRecover s;
		uint32_t mss = info(c).snd_mss;
		auto segs = send(10 * mss, 21); // ten full segments
		s.seg1 = segs[1].seq;
		s.old_recover = c.stack_nxt;
		ack_up_to(s.seg1, {{segs[2].seq, segs[5].seq}}); // 3 MSS above 1: recovery
		take_data();					 // segment 1 resent
		s.before = info(c);

		// the rest of the old window arrives: room for new data
		ack_up_to(s.seg1, {{segs[2].seq, s.old_recover}});
		// exactly n0..n4: nothing else in flight when n0 turns out lost, so its resend
		// only fits if pipe leaves the lost hole out
		auto fresh = send(5 * mss, 22);
		s.n0 = fresh.at(0).seq;
		s.n0_end = s.n0 + mss;
		// n1 and n2 arrive, n0 doesn't: 2 MSS above it isn't enough yet
		ack_up_to(s.seg1, {{segs[2].seq, s.old_recover}, {s.n0_end, s.n0_end + 2 * mss}});
		for (auto &f : take_data())
			fresh.push_back(f);
		if (fresh.size() < 5)
			throw std::runtime_error("not enough new data went out during recovery");
		// n1..n4 arrive: n0 is lost
		s.end = s.n0_end + 4 * mss;
		ack_up_to(s.seg1, {{segs[2].seq, s.old_recover}, {s.n0_end, s.end}});
		s.resent = take_data();
		return s;
	}
	// fast retransmit, a full ACK, then slow start back up to ssthresh: leaves the connection
	// in congestion avoidance. (The full ACK leaves cwnd at FlightSize + MSS, RFC 6582.)
	th_conn_info enter_congestion_avoidance()
	{
		app_write(c, pattern(10 * 1400, 2));
		auto segs = take_data();
		if (segs.size() < 5)
			throw std::runtime_error("expected at least 5 data segments");
		ack_up_to(segs[1].seq);
		three_dupacks(segs[1].seq, segs[2].seq, c.stack_nxt);
		take_data();
		ack_up_to(c.stack_nxt);
		take_data();
		for (int round = 0; info(c).cwnd < info(c).ssthresh; round++) {
			if (round == 20)
				throw std::runtime_error("slow start never reached ssthresh");
			app_write(c, pattern(info(c).cwnd, 7));
			take_data();
			ack_up_to(c.stack_nxt);
			take_data();
		}
		return info(c);
	}
};

// RFC 5681 (4): after an RTO, ssthresh = max(FlightSize / 2, 2 * MSS), so slow start doesn't
// run straight back into the window that caused the loss.
TEST_F(Congestion, RtoSetsSsthreshFromTheDataInFlight)
{
	app_write(c, pattern(10 * 1400, 1));
	take_data();
	uint32_t flight = c.stack_nxt - (c.stack_iss + 1);
	advance(info(c).rto_ms);
	drain_out();
	th_conn_info i = info(c);
	EXPECT_EQ(i.cwnd, i.snd_mss) << "loss window is one segment";
	EXPECT_EQ(i.ssthresh, std::max(flight / 2, 2 * i.snd_mss));
	ack_up_to(c.stack_nxt);
	drain_out();
}

// RFC 5681 3.1: a second timeout of the same segment doesn't lower ssthresh again.
TEST_F(Congestion, SecondRtoKeepsSsthresh)
{
	app_write(c, pattern(10 * 1400, 1));
	take_data();
	advance(info(c).rto_ms);
	take_data();
	uint32_t first = info(c).ssthresh;
	advance(info(c).rto_ms); // the backed-off RTO
	take_data();
	EXPECT_EQ(info(c).ssthresh, first);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// Fast retransmit also halves the data in flight, not cwnd: an application that sends less
// than cwnd allows must not keep a large ssthresh.
TEST_F(Congestion, FastRetransmitSetsSsthreshFromTheDataInFlight)
{
	th_conn_info start = info(c);
	app_write(c, pattern(5 * 1400, 4)); // well below the initial cwnd of 10 MSS
	auto segs = take_data();
	ASSERT_GE(segs.size(), 4u);
	ASSERT_GT(start.cwnd, c.stack_nxt - segs[0].seq)
	    << "the application must send less than cwnd";
	ack_up_to(segs[1].seq);
	uint32_t flight = c.stack_nxt - segs[1].seq;
	three_dupacks(segs[1].seq, segs[2].seq, c.stack_nxt);
	take_data();
	EXPECT_EQ(info(c).ssthresh, std::max(flight / 2, 2 * start.snd_mss));
	ack_up_to(c.stack_nxt);
	drain_out();
}

// Small ACKs: a full cwnd acknowledged 100 bytes at a time still grows cwnd by one MSS.
TEST_F(Congestion, CongestionAvoidanceGrowsWithSmallAcks)
{
	th_conn_info start = enter_congestion_avoidance();
	ASSERT_LT(start.ssthresh, 0xFFFFFFFFu);

	uint32_t base = c.stack_nxt;
	app_write(c, pattern(start.cwnd, 3));
	take_data();
	for (uint32_t acked = 100; acked <= start.cwnd; acked += 100)
		ack_up_to(base + acked);
	ack_up_to(base + start.cwnd);
	take_data();
	EXPECT_EQ(info(c).cwnd, start.cwnd + start.snd_mss)
	    << "a full cwnd of small ACKs grows cwnd by one MSS";
}

// Delayed ACKs (2 MSS each): still one MSS per cwnd, not two.
TEST_F(Congestion, CongestionAvoidanceGrowsOneMssPerCwndWithDelayedAcks)
{
	th_conn_info start = enter_congestion_avoidance();
	uint32_t mss = start.snd_mss;

	uint32_t base = c.stack_nxt;
	app_write(c, pattern(start.cwnd, 5));
	take_data();
	for (uint32_t acked = 2 * mss; acked <= start.cwnd; acked += 2 * mss)
		ack_up_to(base + acked);
	ack_up_to(base + start.cwnd);
	take_data();
	EXPECT_EQ(info(c).cwnd, start.cwnd + mss) << "one MSS per round trip, not one per ACK pair";
}

// ---- loss recovery with SACK (RFC 6675)

// fast recovery with SACK doesn't inflate cwnd: pipe already leaves out what the peer SACKed
TEST_F(Congestion, SackFastRecoverySetsCwndToSsthresh)
{
	auto segs = send(10 * 1400, 6);
	ack_up_to(segs[1].seq);
	three_dupacks(segs[1].seq, segs[2].seq, c.stack_nxt);
	auto r = take_data();
	ASSERT_FALSE(r.empty());
	EXPECT_EQ(r[0].seq, segs[1].seq) << "fast retransmit";
	th_conn_info i = info(c);
	EXPECT_TRUE(i.in_recovery);
	EXPECT_EQ(i.cwnd, i.ssthresh)
	    << "no +3 MSS inflation when SACK tells us what left the network";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// three holes, each with plenty SACKed above it: all three go out in the same round trip,
// instead of one per round trip (NewReno) or one per RTO (before)
TEST_F(Congestion, SackRetransmitsEveryLostHoleInOneRoundTrip)
{
	auto segs = send(10 * 1400, 7);
	ASSERT_GE(segs.size(), 10u);
	// segments 1, 3 and 5 are lost
	ack_up_to(segs[1].seq);
	std::vector<std::pair<uint32_t, uint32_t>> sacks = {
	    {segs[2].seq, segs[3].seq}, {segs[4].seq, segs[5].seq}, {segs[6].seq, c.stack_nxt}};
	for (int i = 0; i < 3; i++)
		ack_up_to(segs[1].seq, sacks);
	auto r = take_data();
	EXPECT_EQ(seqs(r), (std::vector<uint32_t>{segs[1].seq, segs[3].seq, segs[5].seq}))
	    << "every hole with more than 2 MSS SACKed above it, in order, and nothing SACKed";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// RFC 6675 IsLost: a hole with only 2 MSS SACKed above it may just be reordered. It's
// retransmitted once a third segment above it is SACKed.
TEST_F(Congestion, SackHoleIsLostOnceThreeSegmentsAboveItAreSacked)
{
	auto segs = send(10 * info(c).snd_mss, 8); // ten full segments
	ASSERT_EQ(segs.size(), 10u);
	// segments 1 and 7 are missing; 8 and 9 arrived (exactly 2 MSS above 7)
	ack_up_to(segs[1].seq);
	std::vector<std::pair<uint32_t, uint32_t>> sacks = {{segs[2].seq, segs[7].seq},
							    {segs[8].seq, c.stack_nxt}};
	for (int i = 0; i < 3; i++)
		ack_up_to(segs[1].seq, sacks);
	auto r = take_data();
	ASSERT_FALSE(r.empty());
	EXPECT_EQ(r[0].seq, segs[1].seq);
	EXPECT_FALSE(sent(r, segs[7].seq)) << "2 MSS SACKed above isn't enough to call it lost";

	// new data goes out (pipe has room), and the peer SACKs the first new segment
	auto fresh = send(3 * 1400, 9);
	ASSERT_FALSE(fresh.empty()) << "pipe leaves room for new data during recovery";
	uint32_t fresh_end = fresh[0].seq + (uint32_t)fresh[0].payload.size();
	ack_up_to(segs[1].seq, {{segs[2].seq, segs[7].seq}, {segs[8].seq, fresh_end}});
	auto r2 = take_data();
	EXPECT_TRUE(sent(r2, segs[7].seq)) << "3 segments SACKed above: lost, retransmit it";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// moved from open findings (25c): a partial ACK retransmits the next hole at once and stays
// in recovery (RFC 6582 3.2 step 3 / RFC 6675)
TEST_F(Congestion, PartialAckRetransmitsTheNextHole)
{
	auto segs = send(10 * 1400, 4);
	ASSERT_GE(segs.size(), 8u);
	// segments 1 and 3 are lost; 0, 2, 4.. arrive
	ack_up_to(segs[1].seq);
	three_dupacks(segs[1].seq, segs[2].seq, segs[3].seq);
	auto r1 = take_data();
	ASSERT_FALSE(r1.empty());
	EXPECT_EQ(r1[0].seq, segs[1].seq) << "fast retransmit of the first hole";

	// the retransmission arrives: ACK up to the second hole (a partial ACK)
	ack_up_to(segs[3].seq, {{segs[4].seq, c.stack_nxt}});
	EXPECT_TRUE(sent(take_data(), segs[3].seq))
	    << "the partial ACK must retransmit the next hole without waiting for three more "
	       "duplicate ACKs or an RTO";
	EXPECT_TRUE(info(c).in_recovery);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// RFC 6582: when everything up to recover is ACKed, cwnd = min(ssthresh, FlightSize + MSS),
// so the end of recovery doesn't send a burst of ssthresh bytes at once
TEST_F(Congestion, FullAckEndsRecoveryWithoutABurst)
{
	auto segs = send(10 * 1400, 10);
	ack_up_to(segs[1].seq);
	three_dupacks(segs[1].seq, segs[2].seq, c.stack_nxt);
	take_data();
	uint32_t ssthresh = info(c).ssthresh;
	ack_up_to(c.stack_nxt);
	take_data();
	th_conn_info i = info(c);
	EXPECT_FALSE(i.in_recovery);
	EXPECT_EQ(i.cwnd, std::min(ssthresh, 2 * i.snd_mss))
	    << "nothing left in flight: max(FlightSize, MSS) + MSS";
}

// ---- what counts as a duplicate ACK with SACK (RFC 5681 2, RFC 6675 5)

// finding 52: the peer is sending too, so its ACKs carry data. With SACK they still count as
// duplicates when they SACK something new. The SACKed bytes stay at 2 MSS or less here, so
// it's the count that starts recovery, not IsLost
TEST_F(Congestion, SackDupAcksCountWhenTheyCarryData)
{
	auto segs = send(10 * 1400, 16);
	ack_up_to(segs[1].seq);
	for (uint32_t i = 1; i <= 3; i++) {
		TcpSegment a = seg_for(c, ACK);
		a.ack = segs[1].seq;
		a.payload = pattern(100, i);
		a.opts.sacks = {{segs[2].seq, segs[2].seq + 400 * i}};
		inject(a);
		c.peer_nxt += 100;
	}
	auto r = take_data();
	EXPECT_TRUE(sent(r, segs[1].seq)) << "three new SACKs on data segments: fast retransmit";
	EXPECT_TRUE(info(c).in_recovery);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// the same with pure ACKs whose window changes each time (the peer's application reads)
TEST_F(Congestion, SackDupAcksCountWhenTheWindowChanges)
{
	auto segs = send(10 * 1400, 17);
	ack_up_to(segs[1].seq);
	for (uint32_t i = 1; i <= 3; i++) {
		c.peer_window = (uint16_t)(60000 - 1000 * i);
		ack_up_to(segs[1].seq, {{segs[2].seq, segs[2].seq + 400 * i}});
	}
	c.peer_window = 65535;
	EXPECT_TRUE(sent(take_data(), segs[1].seq)) << "a window change doesn't stop the count";
	EXPECT_TRUE(info(c).in_recovery);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// an ACK that SACKs nothing new isn't evidence of another arrival: duplicates of segments
// the peer already had come back with only a D-SACK (netem duplicate does this)
TEST_F(Congestion, DSackOnlyAcksAreNotDuplicates)
{
	auto segs = send(10 * 1400, 18);
	ack_up_to(segs[1].seq);
	for (int i = 0; i < 3; i++)
		ack_up_to(segs[1].seq, {{segs[0].seq, segs[1].seq}}); // D-SACK of segment 0
	EXPECT_FALSE(sent(take_data(), segs[1].seq)) << "no new SACK information, no recovery";
	EXPECT_FALSE(info(c).in_recovery);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// RFC 6675 5: an ACK that moves snd_una and SACKs new data counts as the first duplicate
TEST_F(Congestion, CumulativeAckWithNewSackCountsAsADuplicate)
{
	auto segs = send(10 * 1400, 19);
	// segment 0 arrived, 1 is lost, the start of 2 arrived
	ack_up_to(segs[1].seq, {{segs[2].seq, segs[2].seq + 400}});
	for (uint32_t i = 2; i <= 3; i++)
		ack_up_to(segs[1].seq, {{segs[2].seq, segs[2].seq + 400 * i}});
	EXPECT_TRUE(sent(take_data(), segs[1].seq)) << "1 cumulative + 2 duplicates = 3";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// RFC 6675 5, step 2: one ACK SACKing more than 2 MSS above snd_una is enough
TEST_F(Congestion, OneAckSackingThreeSegmentsStartsRecovery)
{
	auto segs = send(10 * 1400, 20);
	ack_up_to(segs[1].seq);
	ack_up_to(segs[1].seq, {{segs[2].seq, segs[5].seq}});
	auto r = take_data();
	ASSERT_FALSE(r.empty());
	EXPECT_EQ(r[0].seq, segs[1].seq) << "IsLost(snd_una): no need to wait for 3 ACKs";
	EXPECT_TRUE(info(c).in_recovery);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// finding 53: the retransmission couldn't be built (packet pool empty). The cursor stays on
// the hole, and the next chance to send resends it, without waiting for the RTO
TEST_F(Congestion, RetransmissionWaitsForAFreePacket)
{
	auto segs = send(10 * 1400, 25);
	ack_up_to(segs[1].seq, {{segs[2].seq, segs[5].seq}}); // 3 MSS above 1: recovery
	std::vector<void *> held; // the stack sends when pumped: empty the pool first
	while (void *p = th_pkt_alloc())
		held.push_back(p);
	auto r = take_data();
	for (void *p : held)
		th_pkt_release(p);
	ASSERT_FALSE(sent(r, segs[1].seq)) << "precondition: no packet for the retransmission";
	ASSERT_TRUE(info(c).in_recovery);

	ack_up_to(segs[1].seq, {{segs[2].seq, segs[6].seq}}); // new SACK info: try again
	EXPECT_TRUE(sent(take_data(), segs[1].seq)) << "the hole is resent once a packet is free";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// ---- losses in data sent during recovery (above recover)

// RFC 6675 NextSeg looks for lost holes up to snd_nxt: a hole in data sent during the recovery
// is resent in this recovery, not after it ends
TEST_F(Congestion, SackHoleAboveRecoverIsResentDuringRecovery)
{
	auto s = loss_above_recover();
	EXPECT_TRUE(sent(s.resent, s.n0)) << "n0 has 4 MSS SACKed above it: lost, resend it now";
	EXPECT_TRUE(info(c).in_recovery);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// that loss is a new event: one more cut when it's found, and recover moves past it
TEST_F(Congestion, LossAboveRecoverCutsOnceWhenFound)
{
	auto s = loss_above_recover();
	th_conn_info i = info(c);
	uint32_t want = std::max(s.before.cwnd / 2, 2 * i.snd_mss);
	EXPECT_EQ(i.ssthresh, want) << "halve the reduced rate";
	EXPECT_EQ(i.cwnd, want);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// the resent segment 1 arrives before the resent n0: the ACK reaches the old recover with n0
// still missing. Recovery goes on (recover moved), and there is no third cut
TEST_F(Congestion, LossAboveRecoverNoExtraCutWhenItsResendArrivesLate)
{
	auto s = loss_above_recover();
	uint32_t ssthresh = info(c).ssthresh;
	ack_up_to(s.n0, {{s.n0_end, s.end}});
	take_data();
	EXPECT_TRUE(info(c).in_recovery) << "recover moved past n0";
	EXPECT_EQ(info(c).ssthresh, ssthresh);
	ack_up_to(c.stack_nxt);
	take_data();
	EXPECT_FALSE(info(c).in_recovery);
	EXPECT_EQ(info(c).ssthresh, ssthresh);
	drain_out();
}

// ... or both resends arrive together: the same single extra cut
TEST_F(Congestion, LossAboveRecoverNoExtraCutWhenBothResendsArriveTogether)
{
	auto s = loss_above_recover();
	uint32_t ssthresh = info(c).ssthresh;
	ack_up_to(s.end);
	take_data();
	EXPECT_EQ(info(c).ssthresh, ssthresh);
	ack_up_to(c.stack_nxt);
	drain_out();
	EXPECT_EQ(info(c).ssthresh, ssthresh);
}

// after an RTO the same: once go-back-N has passed recover and new data went out, a hole in
// that new data with 3 segments SACKed above it is resent without waiting for recovery to end.
// No extra cut there: the RTO already started over from 1 MSS
TEST_F(Congestion, SackHoleAboveRecoverAfterAnRtoIsResent)
{
	uint32_t mss = info(c).snd_mss;
	auto segs = send(4 * mss, 23);
	advance(info(c).rto_ms);
	ASSERT_EQ(seqs(take_data()), std::vector<uint32_t>{segs[0].seq});
	app_write(c, pattern(10 * mss, 24)); // waits behind go-back-N
	ack_up_to(segs[1].seq);
	take_data(); // 1, 2
	ack_up_to(segs[3].seq);
	auto r = take_data(); // 3, then new data
	ASSERT_FALSE(r.empty());
	ASSERT_EQ(r[0].seq, segs[3].seq);
	ASSERT_GE(r.size(), 3u) << "new data goes out once go-back-N reached recover";
	uint32_t n0 = r[1].seq, n0_end = n0 + mss;
	// n0 is lost; SACK each new segment as it goes out, so pipe drops and more go out
	for (int round = 0; seq_lt(c.stack_nxt, n0_end + 3 * mss); round++) {
		ASSERT_LT(round, 10) << "new data stopped flowing";
		ack_up_to(segs[3].seq, {{n0_end, c.stack_nxt}});
		auto more = take_data();
		ASSERT_FALSE(sent(more, n0)) << "under 3 MSS SACKed above n0: not lost yet";
	}
	uint32_t ssthresh = info(c).ssthresh;
	// n1 and n2 SACKed; n0 isn't lost yet, so it still counts as in flight
	EXPECT_EQ(info(c).pipe, (c.stack_nxt - segs[3].seq) - 2 * mss);
	ack_up_to(segs[3].seq, {{n0_end, n0_end + 3 * mss}}); // n1..n3: n0 is lost
	EXPECT_TRUE(sent(take_data(), n0)) << "resent before go-back-N's recovery ends";
	EXPECT_TRUE(info(c).in_recovery);
	EXPECT_EQ(info(c).ssthresh, ssthresh) << "no extra cut after an RTO";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// ---- go-back-N after an RTO

// moved from open findings (25d): after an RTO everything in flight counts as lost. Once the
// first retransmission is ACKed, the next unacked segments are resent before new data,
// as many as slow start allows.
TEST_F(Congestion, AfterAnRtoTheUnackedSegmentsAreResentPacedBySlowStart)
{
	auto segs = send(6 * 1400, 5);
	ASSERT_GE(segs.size(), 5u);
	advance(info(c).rto_ms); // RTO: nothing was acked
	auto r = take_data();
	ASSERT_EQ(seqs(r), std::vector<uint32_t>{segs[0].seq}) << "cwnd is one segment";
	app_write(c, pattern(1400, 11)); // new data waits behind the retransmissions
	ack_up_to(segs[1].seq);		 // only the first segment arrived
	auto next = take_data();
	EXPECT_EQ(seqs(next), (std::vector<uint32_t>{segs[1].seq, segs[2].seq}))
	    << "cwnd grew to 2: the next two missing segments, not new data, and not after their "
	       "own RTO";
	ack_up_to(segs[3].seq);
	next = take_data();
	ASSERT_GE(next.size(), 3u);
	EXPECT_EQ(seqs({next.begin(), next.begin() + 3}),
		  (std::vector<uint32_t>{segs[3].seq, segs[4].seq, segs[5].seq}))
	    << "cwnd grew to 4: the rest of the old window first, then new data";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// RFC 6582 3.2 step 1: duplicate ACKs for the old window arriving after an RTO don't start a
// fast recovery, which would cut ssthresh a second time for the same loss
TEST_F(Congestion, DupAcksBelowRecoverDontCutTheWindowAgain)
{
	auto segs = send(10 * 1400, 12);
	advance(info(c).rto_ms);
	take_data();
	th_conn_info after_rto = info(c);
	ack_up_to(segs[1].seq);
	take_data();
	three_dupacks(segs[1].seq, segs[5].seq, segs[6].seq);
	take_data();
	th_conn_info i = info(c);
	EXPECT_EQ(i.ssthresh, after_rto.ssthresh) << "one loss, one cut";
	EXPECT_NE(i.cwnd, i.ssthresh + 3 * i.snd_mss) << "no fast recovery";
	EXPECT_TRUE(i.in_recovery) << "go-back-N continues";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// an RTO clears the SACK scoreboard (RFC 2018: the receiver may renege), so go-back-N resends
// segments the peer SACKed before the timeout too
TEST_F(Congestion, RtoForgetsSackedSegments)
{
	auto segs = send(6 * 1400, 13);
	ASSERT_GE(segs.size(), 5u);
	// one duplicate ACK SACKing 2 and 3: exactly 2 MSS above the holes, not enough for recovery
	ack_up_to(segs[0].seq, {{segs[2].seq, segs[4].seq}});
	ASSERT_FALSE(info(c).in_recovery);
	advance(info(c).rto_ms);
	auto r = take_data();
	ASSERT_EQ(seqs(r), std::vector<uint32_t>{segs[0].seq});
	ack_up_to(segs[1].seq);
	EXPECT_EQ(seqs(take_data()), (std::vector<uint32_t>{segs[1].seq, segs[2].seq}))
	    << "segment 2 was SACKed before the RTO, but that SACK no longer counts";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// ---- loss recovery without SACK: NewReno (RFC 6582)

class CongestionNewReno : public Congestion
{
      protected:
	TcpOptions syn_options() override
	{
		TcpOptions o = linux_syn_options();
		o.sack_permitted = false;
		return o;
	}
};

TEST_F(CongestionNewReno, SackIsOff)
{
	EXPECT_FALSE(info(c).sack_enabled);
}

// Reno: cwnd = ssthresh + 3 MSS on entry (the three segments that left the network), and
// one MSS more for every further duplicate ACK (RFC 5681 3.2)
TEST_F(CongestionNewReno, FastRecoveryInflatesCwnd)
{
	auto segs = send(10 * 1400, 14);
	ack_up_to(segs[1].seq);
	for (int i = 0; i < 3; i++)
		ack_up_to(segs[1].seq);
	auto r = take_data();
	ASSERT_FALSE(r.empty());
	EXPECT_EQ(r[0].seq, segs[1].seq) << "fast retransmit";
	th_conn_info i = info(c);
	EXPECT_EQ(i.cwnd, i.ssthresh + 3 * i.snd_mss);
	ack_up_to(segs[1].seq);
	EXPECT_EQ(info(c).cwnd, i.cwnd + i.snd_mss);
	ack_up_to(c.stack_nxt);
	drain_out();
}

// without SACK we only know about the hole the ACKs point at: one retransmission per partial
// ACK, and the rest of the window isn't resent blindly
// Reno: the inflation is what keeps the ACK clock running during recovery. Once the
// duplicate ACKs have lifted cwnd one MSS above what's in flight, new data goes out on that
// duplicate ACK, not only when recovery ends
TEST_F(CongestionNewReno, InflationSendsNewDataOnceCwndExceedsFlight)
{
	auto segs = send(10 * 1400, 26);
	app_write(c, pattern(5 * 1400, 27)); // waits: no room yet
	ack_up_to(segs[1].seq);
	for (int i = 0; i < 3; i++)
		ack_up_to(segs[1].seq);
	auto r = take_data();
	ASSERT_FALSE(r.empty());
	ASSERT_EQ(r[0].seq, segs[1].seq) << "fast retransmit";

	bool got_new = false;
	for (int k = 0; k < 12 && !got_new; k++) {
		th_conn_info b = info(c);
		ack_up_to(segs[1].seq);
		auto out = take_data();
		th_conn_info a = info(c);
		bool fits = a.cwnd >= (b.snd_nxt - b.snd_una) + a.snd_mss;
		for (auto &s : out)
			if (!seq_lt(s.seq, b.snd_nxt))
				got_new = true;
		EXPECT_EQ(got_new, fits) << "duplicate ACK " << k + 4 << ": cwnd " << a.cwnd
					 << ", in flight " << b.snd_nxt - b.snd_una;
	}
	EXPECT_TRUE(got_new) << "inflation never let new data out";
	ack_up_to(c.stack_nxt);
	drain_out();
}

TEST_F(CongestionNewReno, PartialAckRetransmitsOneSegment)
{
	auto segs = send(10 * 1400, 15);
	ASSERT_GE(segs.size(), 8u);
	// segments 1 and 3 are lost
	ack_up_to(segs[1].seq);
	for (int i = 0; i < 3; i++)
		ack_up_to(segs[1].seq);
	auto r1 = take_data();
	ASSERT_FALSE(r1.empty());
	EXPECT_EQ(r1[0].seq, segs[1].seq);
	EXPECT_FALSE(sent(r1, segs[3].seq)) << "NewReno can't know segment 3 is missing yet";

	th_conn_info before = info(c);
	ack_up_to(segs[3].seq); // partial ACK
	auto r2 = take_data();
	EXPECT_TRUE(sent(r2, segs[3].seq)) << "the partial ACK points at the next hole";
	for (auto &s : r2)
		EXPECT_FALSE(seq_lt(segs[3].seq, s.seq) && seq_lt(s.seq, segs[9].seq + 1))
		    << "only the hole is resent, not what follows it: " << s.describe();
	th_conn_info i = info(c);
	EXPECT_TRUE(i.in_recovery);
	uint32_t acked = segs[3].seq - segs[1].seq;
	EXPECT_EQ(i.cwnd, before.cwnd - acked + i.snd_mss)
	    << "deflate by what was ACKed, plus one MSS";
	ack_up_to(c.stack_nxt);
	drain_out();
}

// ---- a lost SYN or SYN-ACK (RFC 5681 3.1): the initial window is one segment, and the
// connection still starts in slow start (a timeout during the handshake doesn't set ssthresh)

class CongestionHandshake : public StackTest
{
};

TEST_F(CongestionHandshake, ActiveOpenWithoutLossStartsWithTheFullInitialWindow)
{
	PeerConn c = open_active(50020, 96);
	th_conn_info i = info(c);
	EXPECT_EQ(i.cwnd, 10 * i.snd_mss) << "initial window of 10 segments (RFC 6928)";
	EXPECT_EQ(i.ssthresh, 0xFFFFFFFFu);
}

TEST_F(CongestionHandshake, ActiveOpenAfterALostSynStartsWithOneSegmentInSlowStart)
{
	Pending<int> connect([this] { return th_connect(st, 50021, PEER_IP, 97); });
	TcpSegment syn = wait_out("SYN");
	advance(1000); // initial RTO: the SYN is lost
	TcpSegment again = next_out("retransmitted SYN");
	ASSERT_EQ(again.seq, syn.seq);

	PeerConn c;
	c.stack_port = 50021;
	c.peer_port = 97;
	c.peer_iss = c.peer_nxt = 8000;
	c.stack_iss = syn.seq;
	c.stack_nxt = syn.seq + 1;
	TcpSegment sa = seg_for(c, SYN | ACK);
	sa.opts = linux_syn_options();
	inject(sa);
	c.peer_nxt++;
	next_out("ACK of the SYN-ACK");
	auto fd = connect.wait(2000);
	ASSERT_TRUE(fd.has_value() && *fd >= 0);

	th_conn_info i = info(c);
	EXPECT_EQ(i.cwnd, i.snd_mss) << "after a lost SYN the initial window is one segment";
	EXPECT_EQ(i.ssthresh, 0xFFFFFFFFu) << "the SYN timeout must not set ssthresh: slow start";
}

TEST_F(CongestionHandshake, PassiveOpenAfterALostSynAckStartsWithOneSegmentInSlowStart)
{
	listen(9000);
	PeerConn c;
	c.stack_port = 9000;
	c.peer_port = 44100;
	c.peer_iss = c.peer_nxt = 3000;
	TcpSegment syn = seg_for(c, SYN);
	syn.opts = linux_syn_options();
	inject(syn);
	c.peer_nxt++;
	TcpSegment sa = next_out("SYN-ACK");
	advance(1000); // initial RTO: the SYN-ACK is lost
	TcpSegment again = next_out("retransmitted SYN-ACK");
	ASSERT_EQ(again.seq, sa.seq);
	c.stack_iss = sa.seq;
	c.stack_nxt = sa.seq + 1;
	peer_saw(c, again);
	peer_send(c, ACK);

	th_conn_info i = info(c);
	EXPECT_EQ(i.cwnd, i.snd_mss) << "after a lost SYN-ACK the initial window is one segment";
	EXPECT_EQ(i.ssthresh, 0xFFFFFFFFu)
	    << "the SYN-ACK timeout must not set ssthresh: slow start";
}
