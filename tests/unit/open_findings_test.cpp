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
