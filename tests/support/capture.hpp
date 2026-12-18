#pragma once
// Frame captures for failing tests. A FrameCapture records the last frames each attached stack
// sent and received (th_set_capture) in memory, and writes them as classic pcap files when the
// test failed, or for every test with TEST_CAPTURE=always:
//
//   test-captures/<Suite>.<Test>.<stack>.<interface>.pcap   (interface: test0 or lo)
//
// relative to the working directory (the build directory under ctest). Each file holds both
// directions, as tcpdump on that interface would. Open it in Wireshark or with tcpdump -r.
// TEST_CAPTURE_FRAMES sets how many frames per interface are kept (default 4096: the last ones).

#include "harness.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <vector>

class FrameCapture
{
      public:
	using Clock = std::function<uint64_t()>; // microseconds since 1970

	static uint64_t real_clock_us()
	{
		using namespace std::chrono;
		return (uint64_t)duration_cast<microseconds>(system_clock::now().time_since_epoch())
		    .count();
	}

	explicit FrameCapture(Clock clock = real_clock_us) : clock_(std::move(clock))
	{
		const char *n = std::getenv("TEST_CAPTURE_FRAMES");
		limit_ = n && std::atoi(n) > 0 ? (size_t)std::atoi(n) : 4096;
	}
	~FrameCapture()
	{
		detach_all();
	}
	FrameCapture(const FrameCapture &) = delete;
	FrameCapture &operator=(const FrameCapture &) = delete;

	// name: how the stack appears in file names, e.g. "a", "b" or "stack"
	void attach(th_stack *s, const std::string &name)
	{
		auto src = std::make_unique<Source>();
		src->owner = this;
		src->stack = s;
		src->name = name;
		th_set_capture(s, &FrameCapture::on_frame, src.get());
		sources_.push_back(std::move(src));
	}

	// stops recording; afterwards no callback is running or will run (stacks of finished
	// system tests keep their threads)
	void detach_all()
	{
		for (auto &src : sources_)
			if (src->stack)
				th_set_capture(src->stack, nullptr, nullptr);
	}

	// detaches, and forgets the stacks, which are about to be destroyed. The frames stay
	void forget_stacks()
	{
		detach_all();
		for (auto &src : sources_)
			src->stack = nullptr;
	}

	// at the end of a test: writes the files if it failed or TEST_CAPTURE=always, and says
	// where they are
	void write_for_current_test(bool failed)
	{
		detach_all();
		const char *mode = std::getenv("TEST_CAPTURE");
		if (!failed && !(mode && std::strcmp(mode, "always") == 0))
			return;
		const auto *info = ::testing::UnitTest::GetInstance()->current_test_info();
		std::string base = std::string("test-captures/") + info->test_suite_name() + "." +
				   info->name();
		::mkdir("test-captures", 0755);
		for (auto &src : sources_)
			for (int i = 0; i < 2; i++) {
				std::lock_guard<std::mutex> g(mu_);
				if (src->frames[i].empty())
					continue;
				std::string path = base + "." + src->name + "." + if_names[i] + ".pcap";
				if (write_pcap(path, src->frames[i]))
					std::fprintf(stderr,
						     "  capture: %s (%zu frames)\n",
						     path.c_str(),
						     src->frames[i].size());
			}
	}

      private:
	struct Frame {
		uint64_t us;
		std::vector<uint8_t> bytes;
	};
	struct Source {
		FrameCapture *owner;
		th_stack *stack;
		std::string name;
		std::deque<Frame> frames[2]; // [0] test0, [1] loopback
	};
	static constexpr const char *if_names[2] = {"test0", "lo"};

	static void on_frame(void *user, int ifindex, int dir, const uint8_t *f, size_t n)
	{
		(void)dir; // classic pcap has no direction: both go in one file, as in tcpdump's
		auto *src = static_cast<Source *>(user);
		FrameCapture *self = src->owner;
		if (ifindex < 0 || ifindex > 1)
			return;
		std::lock_guard<std::mutex> g(self->mu_);
		auto &q = src->frames[ifindex];
		q.push_back(Frame{self->clock_(), std::vector<uint8_t>(f, f + n)});
		if (q.size() > self->limit_)
			q.pop_front();
	}

	// classic pcap: a 24-byte global header, then a 16-byte record header and the frame for
	// each frame, all fields in host byte order (the magic number tells readers which)
	static bool write_pcap(const std::string &path, const std::deque<Frame> &frames)
	{
		FILE *f = std::fopen(path.c_str(), "wb");
		if (!f)
			return false;
		struct {
			uint32_t magic;	       // 0xa1b2c3d4: microsecond timestamps
			uint16_t major, minor; // format version 2.4
			int32_t zone;	       // timezone offset, always 0
			uint32_t sigfigs;      // timestamp accuracy, always 0
			uint32_t snaplen;      // largest frame kept: what tcpdump writes
			uint32_t linktype;     // 1: Ethernet
		} gh = {0xa1b2c3d4, 2, 4, 0, 0, 262144, 1};
		std::fwrite(&gh, sizeof(gh), 1, f);
		for (const auto &fr : frames) {
			uint32_t rec[4] = {(uint32_t)(fr.us / 1000000),
					   (uint32_t)(fr.us % 1000000),
					   (uint32_t)fr.bytes.size(),  // bytes saved
					   (uint32_t)fr.bytes.size()}; // bytes the frame had
			std::fwrite(rec, sizeof(rec), 1, f);
			std::fwrite(fr.bytes.data(), 1, fr.bytes.size(), f);
		}
		return std::fclose(f) == 0;
	}

	Clock clock_;
	size_t limit_;
	std::mutex mu_;
	std::vector<std::unique_ptr<Source>> sources_;
};
