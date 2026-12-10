// Tests for review findings that are still open. They describe the RFC behaviour and are
// expected to fail until the finding is fixed, so they're disabled by default.
// Run them with:   ./unit_tests --gtest_also_run_disabled_tests --gtest_filter='OpenFinding*'
// When one passes, move it to the suite it belongs to (without the DISABLED_ prefix) so it
// guards against regressions.

#include "stack_fixture.hpp"

class OpenFinding : public StackTest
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
};

// Finding 32: FIN_WAIT_2 must not last forever if the peer never sends its FIN.
TEST_F(OpenFinding, DISABLED_F32_FinWait2TimesOut)
{
	int fd = c.fd;
	guarded("end_send", [this, fd] { return th_end_send(st, fd); });
	for (auto &s : drain_out())
		peer_saw(c, s);
	peer_send(c, ACK);
	ASSERT_EQ(info(c).state, TH_FIN_WAIT_2);
	advance(10 * 60 * 1000, 1000);
	EXPECT_FALSE(exists(c));
}

// Finding 33: a window smaller than one MSS still takes data (RFC 1122 4.2.3.4).
TEST_F(OpenFinding, DISABLED_F33_DataFlowsIntoASmallWindow)
{
	PeerConn p = open_passive(l, 9000, 44200, [] {
		TcpOptions o;
		o.mss = 1460;
		return o;
	}());
	p.peer_window = 500;
	peer_send(p, ACK);
	app_write(p, pattern(2000)); // more than the window
	advance(6000);
	// count distinct bytes: retransmissions of the same range don't count twice
	uint32_t first = p.stack_iss + 1, end = first;
	for (auto &s : drain_out())
		if (!s.payload.empty() && seq_lt(end, s.seq + (uint32_t)s.payload.size())
		    && seq_le(first, s.seq))
			end = s.seq + (uint32_t)s.payload.size();
	EXPECT_EQ(end - first, 500u)
	    << "fill the 500-byte window (RFC 1122 4.2.3.4: usable window >= half the max)";
}
