// D-SACK (RFC 2883): a segment that arrives twice is reported as the first SACK block of an
// immediate ACK, once. When the duplicate lies inside a stored out-of-order block, that block
// follows it. Recent duplicates carrying data always get their ACK, without the out-of-window
// rate limit; with SACK, that ACK also carries the D-SACK.

#include "stack_fixture.hpp"

using Block = std::pair<uint32_t, uint32_t>;

class Dsack : public StackTest
{
      protected:
	int l = -1;
	PeerConn c;
	uint32_t n = 0; // peer's sequence number right after the handshake

	void SetUp() override
	{
		StackTest::SetUp();
		l = listen(9000);
		c = open_passive(l, 9000, 45000);
		n = c.peer_nxt;
	}

	// peer data at an explicit sequence number; doesn't move peer_nxt
	void send_at(PeerConn &p, uint32_t seq, size_t len, uint8_t flags = ACK | PSH)
	{
		TcpSegment s = seg_for(p, flags);
		s.seq = seq;
		s.payload = pattern(len, seq & 0xff);
		inject(s);
	}

	// in-order data the stack has acknowledged and the application has read
	void deliver(PeerConn &p, size_t len)
	{
		send_at(p, p.peer_nxt, len);
		p.peer_nxt += len;
		advance(500);
		drain_out();
		app_read(p, len);
	}

	static Block blk(uint32_t s, uint32_t e) { return {s, e}; }
};

// The whole segment is below rcv_nxt.
TEST_F(Dsack, FullyOldDuplicateIsReportedAtOnce)
{
	deliver(c, 100);
	send_at(c, n, 100);
	TcpSegment a = next_out("immediate ACK for the duplicate");
	EXPECT_EQ(a.ack, n + 100);
	ASSERT_EQ(a.opts.sacks.size(), 1u) << a.describe();
	EXPECT_EQ(a.opts.sacks[0], blk(n, n + 100));
}

// Only the part below rcv_nxt is a duplicate; the rest is new in-order data.
TEST_F(Dsack, PartlyOldSegmentReportsOnlyTheOldPart)
{
	deliver(c, 100);
	send_at(c, n, 200);
	c.peer_nxt += 100;
	TcpSegment a = next_out("immediate ACK for a partly old segment");
	EXPECT_EQ(a.ack, n + 200);
	ASSERT_FALSE(a.opts.sacks.empty()) << a.describe();
	EXPECT_EQ(a.opts.sacks[0], blk(n, n + 100)) << "the old part, not an empty block";
	app_read(c, 100);
}

// The most common case: a retransmission of a segment already held out of order.
TEST_F(Dsack, ExactDuplicateOfAnOutOfOrderSegment)
{
	send_at(c, n + 1000, 1000);
	next_out("duplicate ACK for the out-of-order segment");
	send_at(c, n + 1000, 1000);
	TcpSegment a = next_out("immediate ACK for the duplicate");
	EXPECT_EQ(a.ack, n);
	ASSERT_EQ(a.opts.sacks.size(), 2u) << a.describe();
	EXPECT_EQ(a.opts.sacks[0], blk(n + 1000, n + 2000)) << "the D-SACK";
	EXPECT_EQ(a.opts.sacks[1], blk(n + 1000, n + 2000)) << "the block holding it";
}

// A duplicate in the middle of a block: the D-SACK, then the whole block (RFC 2883 section 4).
TEST_F(Dsack, DuplicateInsideABlockIsFollowedByThatBlock)
{
	send_at(c, n + 1000, 1000);
	next_out("first out-of-order segment");
	send_at(c, n + 2000, 1000);
	next_out("second, merged into one block");
	send_at(c, n + 2000, 1000);
	TcpSegment a = next_out("immediate ACK for the duplicate");
	ASSERT_EQ(a.opts.sacks.size(), 2u) << a.describe();
	EXPECT_EQ(a.opts.sacks[0], blk(n + 2000, n + 3000));
	EXPECT_EQ(a.opts.sacks[1], blk(n + 1000, n + 3000));
}

// The block holding the duplicate comes second even when it isn't the newest block.
TEST_F(Dsack, DuplicateInAnOlderBlockIsFollowedByThatBlock)
{
	send_at(c, n + 1000, 1000);
	next_out("block A");
	send_at(c, n + 5000, 1000);
	next_out("block B, now the newest");
	send_at(c, n + 1000, 1000);
	TcpSegment a = next_out("immediate ACK for a duplicate in A");
	ASSERT_EQ(a.opts.sacks.size(), 3u) << a.describe();
	EXPECT_EQ(a.opts.sacks[0], blk(n + 1000, n + 2000)) << "the D-SACK";
	EXPECT_EQ(a.opts.sacks[1], blk(n + 1000, n + 2000)) << "block A, which holds it";
	EXPECT_EQ(a.opts.sacks[2], blk(n + 5000, n + 6000));
}

// A D-SACK goes in one ACK only.
TEST_F(Dsack, IsReportedOnce)
{
	deliver(c, 100);
	send_at(c, n, 100);
	TcpSegment a = next_out("ACK with the D-SACK");
	ASSERT_EQ(a.opts.sacks.size(), 1u) << a.describe();

	send_at(c, n + 1100, 100); // out of order: the next ACK goes out at once
	TcpSegment b = next_out("next ACK");
	ASSERT_EQ(b.opts.sacks.size(), 1u) << b.describe();
	EXPECT_EQ(b.opts.sacks[0], blk(n + 1100, n + 1200)) << "only the new block";
}

// Every recent duplicate gets its ACK, however close together: the peer retransmitted
// because it missed one, and data can't be part of an ACK loop.
TEST_F(Dsack, BackToBackDuplicatesAreAllAcked)
{
	deliver(c, 100);
	for (int i = 0; i < 3; i++) {
		send_at(c, n, 100);
		TcpSegment a = next_out("ACK for duplicate " + std::to_string(i));
		ASSERT_EQ(a.opts.sacks.size(), 1u) << a.describe();
		EXPECT_EQ(a.opts.sacks[0], blk(n, n + 100));
	}
}

// Without SACK there's no D-SACK, but the ACK itself still goes out every time.
TEST_F(Dsack, WithoutSackDuplicatesAreStillAckedEveryTime)
{
	TcpOptions o = linux_syn_options();
	o.sack_permitted = false;
	PeerConn p = open_passive(l, 9000, 45001, o);
	uint32_t pn = p.peer_nxt;
	deliver(p, 100);
	for (int i = 0; i < 3; i++) {
		send_at(p, pn, 100);
		TcpSegment a = next_out("ACK for duplicate " + std::to_string(i));
		EXPECT_EQ(a.ack, pn + 100);
		EXPECT_TRUE(a.opts.sacks.empty()) << a.describe();
	}
}

// A retransmitted FIN carries no data: an ACK, but no (empty) D-SACK block.
TEST_F(Dsack, RetransmittedFinGetsNoDsack)
{
	send_at(c, n, 0, FIN | ACK);
	c.peer_nxt += 1;
	next_out("ACK of the FIN");
	send_at(c, n, 0, FIN | ACK);
	TcpSegment a = next_out("ACK of the retransmitted FIN");
	EXPECT_EQ(a.ack, n + 1);
	EXPECT_TRUE(a.opts.sacks.empty()) << a.describe();
}

// Data beyond the window is not a duplicate: no D-SACK, and its ACKs stay rate-limited.
TEST_F(Dsack, DataBeyondTheWindowIsNotADuplicate)
{
	send_at(c, n + 100000000u, 100);
	TcpSegment a = next_out("ACK for data beyond the window");
	EXPECT_EQ(a.ack, n);
	EXPECT_TRUE(a.opts.sacks.empty()) << a.describe();

	send_at(c, n + 100000000u, 100);
	expect_nothing_out("a second one within 500 ms is rate-limited");
}
