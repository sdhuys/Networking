// Congestion control (RFC 5681): ssthresh after a loss comes from the data in flight, and
// congestion avoidance grows cwnd by one MSS per cwnd's worth of acknowledged bytes
// (byte counting, RFC 3465), however the peer splits its ACKs.

#include "stack_fixture.hpp"

#include <algorithm>

class Congestion : public StackTest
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
	// three duplicate ACKs for `hole`, SACKing what came after it
	void three_dupacks(uint32_t hole, uint32_t sacked_from, uint32_t sacked_to)
	{
		for (int i = 0; i < 3; i++)
			ack_up_to(hole, {{sacked_from, sacked_to}});
	}
	// fast retransmit, then a full ACK: leaves the connection in congestion avoidance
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
	ASSERT_GT(start.cwnd, c.stack_nxt - segs[0].seq) << "the application must send less than cwnd";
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
	EXPECT_EQ(i.ssthresh, 0xFFFFFFFFu) << "the SYN-ACK timeout must not set ssthresh: slow start";
}
