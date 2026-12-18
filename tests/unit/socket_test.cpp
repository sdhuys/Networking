// Opening, binding, listening and connecting: the addresses and ports a socket can take, which
// socket gets a segment or datagram when a specific address and the wildcard share a port, and
// the ports picked for sockets that don't bind one.

#include "frames.hpp"
#include "stack_fixture.hpp"

class Sockets : public StackTest
{
      protected:
	struct Datagram {
		std::vector<uint8_t> data;
		Ip src;
		uint16_t port;
	};

	int inject_frame(const std::vector<uint8_t> &f)
	{
		return guarded("injecting a frame",
			       [this, f] { return th_inject(st, f.data(), f.size()); });
	}
	// a datagram from the peer to the stack
	std::vector<uint8_t> udp_in(uint16_t sport, uint16_t dport, const std::vector<uint8_t> &d)
	{
		return build_udp(peer_mac, stack_mac, ip(PEER_IP), ip(STACK_IP), sport, dport, d);
	}
	long udp_send(int fd, const std::vector<uint8_t> &d, const char *dst, uint16_t port)
	{
		return th_udp_sendto(st, fd, d.data(), d.size(), dst, port);
	}
	// reads one datagram, or fails the test if none arrives within 2 s
	Datagram udp_read(int fd)
	{
		auto buf = std::make_shared<std::vector<uint8_t>>(2048);
		auto src = std::make_shared<std::array<uint8_t, 4>>();
		auto port = std::make_shared<uint16_t>(0);
		auto r = call_with_timeout<long>(
		    [this, fd, buf, src, port] {
			    return th_udp_recvfrom(
				st, fd, buf->data(), buf->size(), src->data(), port.get());
		    },
		    2000);
		if (!r || *r < 0)
			throw std::runtime_error("no datagram on fd " + std::to_string(fd));
		buf->resize((size_t)*r);
		return {*buf, Ip(*src), *port};
	}
	// the frames of one IP protocol that the stack sent
	std::vector<std::vector<uint8_t>> sent(bool (*is)(const std::vector<uint8_t> &))
	{
		std::vector<std::vector<uint8_t>> v;
		for (auto &f : take_raw_frames())
			if (is(f))
				v.push_back(f);
		return v;
	}
	static bool ephemeral(uint16_t port)
	{
		return port >= 49152;
	}
};

// ------------------------------------------------------------------ bind rules

TEST_F(Sockets, BindTakesAnAddressOnlyOnce)
{
	int a = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, a, nullptr, 6810), 0);
	EXPECT_EQ(th_bind(st, a, nullptr, 6811), -EINVAL) << "a socket binds once";

	int b = th_udp_socket(st);
	EXPECT_EQ(th_bind(st, b, nullptr, 6810), -EADDRINUSE) << "any address twice on one port";
	EXPECT_EQ(th_bind(st, b, "0.0.0.0", 6810), -EADDRINUSE) << "0.0.0.0 is any address too";
	EXPECT_EQ(th_bind(st, b, "10.0.0.9", 6810), -EADDRNOTAVAIL)
	    << "not one of the stack's addresses";
	EXPECT_EQ(th_bind(st, b, "127.0.0.1", 6810), 0)
	    << "a specific address next to the wildcard";

	int c = th_udp_socket(st);
	EXPECT_EQ(th_bind(st, c, "127.0.0.1", 6810), -EADDRINUSE)
	    << "the same specific address twice";
	EXPECT_EQ(th_bind(st, c, STACK_IP, 6810), 0) << "another specific address";

	int d = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, d, STACK_IP, 6812), 0);
	int e = th_udp_socket(st);
	EXPECT_EQ(th_bind(st, e, nullptr, 6812), 0) << "the wildcard next to a specific address";

	int t = th_tcp_socket(st);
	EXPECT_EQ(th_bind(st, t, nullptr, 6810), 0) << "TCP ports are apart from UDP's";
	int t2 = th_tcp_socket(st);
	EXPECT_EQ(th_bind(st, t2, nullptr, 6810), -EADDRINUSE) << "the same rules for TCP";
	EXPECT_EQ(th_bind(st, t2, STACK_IP, 6810), 0);

	EXPECT_EQ(th_bind(st, -1, nullptr, 6813), -EBADF) << "not an open socket";
	for (int fd : {a, b, c, d, e, t, t2})
		th_close(st, fd);

	int again = th_udp_socket(st);
	EXPECT_EQ(th_bind(st, again, nullptr, 6810), 0) << "closing frees the address";
	th_close(st, again);
}

TEST_F(Sockets, LoopbackAddressNeverLeavesThroughTheWire)
{
	int u = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, u, "127.0.0.1", 6814), 0);
	EXPECT_EQ(udp_send(u, {1}, PEER_IP, 7777), -EINVAL);
	EXPECT_TRUE(take_raw_frames().empty());

	int t = th_tcp_socket(st);
	ASSERT_EQ(th_bind(st, t, "127.0.0.1", 6814), 0);
	EXPECT_EQ(th_sock_connect(st, t, PEER_IP, 80), -EINVAL);
	EXPECT_TRUE(take_raw_frames().empty());
	th_close(st, u);
	th_close(st, t);
}

// the stack takes in all of 127/8 on loopback, so any of it can be bound
TEST_F(Sockets, AnyLoopbackAddressCanBeBound)
{
	int lo2 = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, lo2, "127.0.0.2", 6818), 0);
	int any = th_udp_open(st, 6818);
	int sender = th_udp_socket(st);

	ASSERT_EQ(udp_send(sender, {1}, "127.0.0.2", 6818), 1);
	ASSERT_EQ(udp_send(sender, {2}, "127.0.0.1", 6818), 1);
	EXPECT_TRUE(take_raw_frames().empty()) << "loopback";
	EXPECT_EQ(th_drain_ingress(st), 2u);
	Datagram d = udp_read(lo2);
	EXPECT_EQ(d.data, std::vector<uint8_t>{1}) << "sent to its address";
	EXPECT_EQ(d.src, ip("127.0.0.2"))
	    << "an unbound socket talking to ourselves sends from dest";
	EXPECT_EQ(udp_read(any).data, std::vector<uint8_t>{2}) << "not its address: the wildcard's";

	ASSERT_EQ(udp_send(lo2, {3}, "127.0.0.1", 6818), 1);
	take_raw_frames();
	EXPECT_EQ(th_drain_ingress(st), 1u);
	EXPECT_EQ(udp_read(any).src, ip("127.0.0.2")) << "and it sends from it";
	EXPECT_EQ(udp_send(lo2, {4}, PEER_IP, 7777), -EINVAL) << "but never through the wire";

	int t = th_tcp_socket(st);
	EXPECT_EQ(th_bind(st, t, "127.200.1.1", 6818), 0) << "TCP too";
	int outside = th_udp_socket(st);
	EXPECT_EQ(th_bind(st, outside, "128.0.0.1", 6818), -EADDRNOTAVAIL)
	    << "just past the loopback range";
	for (int fd : {lo2, any, sender, t, outside})
		th_close(st, fd);
}

// a bind that fails takes nothing: the socket stays unbound, on any address
TEST_F(Sockets, FailedBindLeavesTheSocketUnbound)
{
	int owner = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, owner, "127.0.0.1", 6816), 0);
	int u = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, u, "127.0.0.1", 6816), -EADDRINUSE);
	ASSERT_EQ(udp_send(u, {1}, PEER_IP, 7777), 1) << "not left on 127.0.0.1";
	auto out = sent(is_udp);
	ASSERT_EQ(out.size(), 1u);
	EXPECT_EQ(Ip({out[0][26], out[0][27], out[0][28], out[0][29]}), ip(STACK_IP));
	EXPECT_TRUE(ephemeral(be16(out[0], 34)));

	int t_owner = th_tcp_socket(st);
	ASSERT_EQ(th_bind(st, t_owner, "127.0.0.1", 6816), 0);
	int t = th_tcp_socket(st);
	ASSERT_EQ(th_bind(st, t, "127.0.0.1", 6816), -EADDRINUSE);
	Pending<int> conn([this, t] { return th_sock_connect(st, t, PEER_IP, 80); });
	TcpSegment syn = wait_out("SYN");
	EXPECT_EQ(syn.src_ip, ip(STACK_IP)) << "not left on 127.0.0.1";
	EXPECT_TRUE(ephemeral(syn.src_port)) << syn.src_port;

	PeerConn c;
	c.stack_port = syn.src_port;
	c.peer_port = 80;
	c.stack_nxt = syn.seq + 1;
	peer_send(c, RST | ACK);
	auto r = conn.wait(2000);
	ASSERT_TRUE(r.has_value());
	EXPECT_EQ(*r, -ECONNREFUSED) << "refused";
	for (int fd : {owner, u, t_owner, t})
		th_close(st, fd);
}

// ------------------------------------------------------------------ UDP lookups and ports

TEST_F(Sockets, UdpExactAddressBeatsTheWildcard)
{
	int exact = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, exact, STACK_IP, 6820), 0);
	int any = th_udp_open(st, 6820); // whichever binds first

	inject_frame(udp_in(6100, 6820, {1}));
	EXPECT_EQ(udp_read(exact).data, std::vector<uint8_t>{1}) << "sent to its address";

	// to 127.0.0.1, not the exact socket's address: the wildcard's
	ASSERT_EQ(udp_send(exact, {2}, "127.0.0.1", 6820), 1);
	EXPECT_TRUE(take_raw_frames().empty()) << "loopback";
	EXPECT_EQ(th_drain_ingress(st), 1u);
	Datagram d = udp_read(any);
	EXPECT_EQ(d.data, std::vector<uint8_t>{2})
	    << "the wildcard got only what wasn't the other's";
	EXPECT_EQ(d.src, ip(STACK_IP)) << "a socket bound to an address sends from it";
	EXPECT_EQ(d.port, 6820);

	th_close(st, exact);
	inject_frame(udp_in(6100, 6820, {3}));
	EXPECT_EQ(udp_read(any).data, std::vector<uint8_t>{3})
	    << "its address falls to the wildcard";
	th_close(st, any);
}

TEST_F(Sockets, UnboundUdpSocketSendsFromAFreePort)
{
	int u = th_udp_socket(st);
	ASSERT_EQ(udp_send(u, {1, 2, 3}, PEER_IP, 7777), 3);
	ASSERT_EQ(udp_send(u, {4}, PEER_IP, 7777), 1);
	auto out = sent(is_udp);
	ASSERT_EQ(out.size(), 2u);
	uint16_t port = be16(out[0], 34);
	EXPECT_TRUE(ephemeral(port)) << port;
	EXPECT_EQ(be16(out[1], 34), port) << "the first send binds it: the port stays";
	EXPECT_EQ(Ip({out[0][26], out[0][27], out[0][28], out[0][29]}), ip(STACK_IP));

	inject_frame(udp_in(7777, port, {9}));
	Datagram d = udp_read(u);
	EXPECT_EQ(d.data, std::vector<uint8_t>{9}) << "replies reach it";
	EXPECT_EQ(d.src, ip(PEER_IP));
	EXPECT_EQ(d.port, 7777);

	int v = th_udp_socket(st);
	ASSERT_EQ(udp_send(v, {5}, PEER_IP, 7777), 1);
	out = sent(is_udp);
	ASSERT_EQ(out.size(), 1u);
	EXPECT_TRUE(ephemeral(be16(out[0], 34)));
	EXPECT_NE(be16(out[0], 34), port) << "another socket, another port";

	int w = th_udp_socket(st);
	ASSERT_EQ(th_bind(st, w, nullptr, 0), 0) << "port 0 picks a free one";
	ASSERT_EQ(udp_send(w, {6}, PEER_IP, 7777), 1);
	out = sent(is_udp);
	ASSERT_EQ(out.size(), 1u);
	EXPECT_TRUE(ephemeral(be16(out[0], 34)));
	for (int fd : {u, v, w})
		th_close(st, fd);
}

TEST_F(Sockets, PingSocketPicksAnIdentifierOnItsFirstSend)
{
	int p = th_ping_socket(st);
	std::vector<uint8_t> m = {8, 0, 0, 0, 0, 0, 0, 1, 0xAA, 0xBB};
	ASSERT_EQ(udp_send(p, m, PEER_IP, 0), (long)m.size());
	auto out = sent(is_icmp);
	ASSERT_EQ(out.size(), 1u);
	uint16_t id = be16(out[0], 38);
	EXPECT_TRUE(ephemeral(id)) << id;

	inject_frame(build_icmp_echo(
	    peer_mac, stack_mac, ip(PEER_IP), ip(STACK_IP), 0, id, 1, {0xAA, 0xBB}));
	Datagram d = udp_read(p);
	ASSERT_EQ(d.data.size(), 10u) << "the reply, header included";
	EXPECT_EQ(d.port, id);
	th_close(st, p);
}

// ------------------------------------------------------------------ TCP lookups and ports

TEST_F(Sockets, TcpExactAddressListenerBeatsTheWildcard)
{
	int exact = th_tcp_socket(st);
	ASSERT_EQ(th_bind(st, exact, STACK_IP, 7000), 0);
	ASSERT_EQ(th_sock_listen(st, exact, 0), 0);
	int any = listen(7000); // whichever listens first
	int lo = th_tcp_socket(st);
	ASSERT_EQ(th_bind(st, lo, "127.0.0.1", 7000), 0);
	ASSERT_EQ(th_sock_listen(st, lo, 0), 0);
	open_passive(exact, 7000, 40100); // accepted there: the exact address won

	th_close(st, exact);
	open_passive(any, 7000, 40101); // its address falls to the wildcard, not to lo's
	th_close(st, lo);
	th_close(st, any);
}

TEST_F(Sockets, BoundSocketGetsNoConnectionsUntilItListens)
{
	int t = th_tcp_socket(st);
	ASSERT_EQ(th_bind(st, t, nullptr, 7001), 0);
	auto a = call_with_timeout<int>([this, t] { return th_accept(st, t); }, 2000);
	ASSERT_TRUE(a.has_value()) << "accept on a socket that isn't listening returns at once";
	EXPECT_EQ(*a, -EINVAL);

	PeerConn c;
	c.stack_port = 7001;
	c.peer_port = 40110;
	c.peer_nxt = 500;
	inject(seg_for(c, SYN));
	TcpSegment r = next_out("RST");
	EXPECT_EQ(r.flags, RST | ACK) << "only bound, it's a closed port to the peer";

	int other = th_tcp_socket(st);
	EXPECT_EQ(th_bind(st, other, nullptr, 7001), -EADDRINUSE) << "but it owns the port";

	ASSERT_EQ(th_sock_listen(st, t, 0), 0);
	open_passive(t, 7001, 40111);
	EXPECT_EQ(th_bind(st, t, nullptr, 7002), -EINVAL) << "a listening socket is bound";
	EXPECT_EQ(th_sock_connect(st, t, PEER_IP, 80), -EISCONN)
	    << "a listening socket doesn't connect";
	th_close(st, other);
	th_close(st, t);
}

TEST_F(Sockets, ConnectWithoutBindPicksAFreePort)
{
	uint16_t first = 0;
	for (int i = 0; i < 2; i++) {
		Pending<int> conn([this] { return th_connect(st, 0, PEER_IP, 80); });
		TcpSegment syn = wait_out("SYN");
		EXPECT_EQ(syn.flags, SYN);
		EXPECT_EQ(syn.src_ip, ip(STACK_IP));
		EXPECT_TRUE(ephemeral(syn.src_port)) << syn.src_port;
		if (i == 0)
			first = syn.src_port;
		else
			EXPECT_NE(syn.src_port, first) << "the next connect, the next port";

		PeerConn c;
		c.stack_port = syn.src_port;
		c.peer_port = 80;
		c.stack_nxt = syn.seq + 1;
		peer_send(c, RST | ACK);
		auto r = conn.wait(2000);
		ASSERT_TRUE(r.has_value());
		EXPECT_EQ(*r, -ECONNREFUSED) << "refused";
	}
}

TEST_F(Sockets, BoundPortIsUsedForTheConnection)
{
	Pending<int> conn([this] { return th_connect(st, 7003, PEER_IP, 80); });
	TcpSegment syn = wait_out("SYN");
	EXPECT_EQ(syn.src_port, 7003);
	PeerConn c;
	c.stack_port = 7003;
	c.peer_port = 80;
	c.stack_nxt = syn.seq + 1;
	peer_send(c, RST | ACK);
	ASSERT_TRUE(conn.wait(2000).has_value());

	int again = th_tcp_socket(st);
	EXPECT_EQ(th_bind(st, again, nullptr, 7003), 0) << "the connection gave the port back";
	th_close(st, again);
}

TEST_F(Sockets, CloseStopsAConnectThatIsWaiting)
{
	int fd = th_tcp_socket(st);
	Pending<int> conn([this, fd] { return th_sock_connect(st, fd, PEER_IP, 85); });
	TcpSegment syn = wait_out("SYN");
	EXPECT_EQ(th_close(st, fd), 0);
	auto r = conn.wait(2000);
	ASSERT_TRUE(r.has_value()) << "closing the socket must wake its connect";
	EXPECT_EQ(*r, -EBADF);

	PeerConn c;
	c.stack_port = syn.src_port;
	c.peer_port = 85;
	EXPECT_FALSE(exists(c)) << "and remove the connection";
	advance(5000);
	EXPECT_EQ(pending_frames(), 0u) << "no more SYNs";
}

TEST_F(Sockets, BacklogLimitsTheAcceptQueue)
{
	int l = th_tcp_socket(st);
	ASSERT_EQ(th_bind(st, l, nullptr, 7020), 0);
	ASSERT_EQ(th_sock_listen(st, l, 2), 0);
	// two handshakes complete without an accept, the third SYN is dropped
	for (int i = 0; i < 3; i++) {
		PeerConn c;
		c.stack_port = 7020;
		c.peer_port = (uint16_t)(40140 + i);
		c.peer_nxt = 100;
		inject(seg_for(c, SYN));
		c.peer_nxt++;
		if (i == 2) {
			expect_nothing_out("a backlog of 2 is full: the SYN is dropped");
			EXPECT_FALSE(exists(c));
			break;
		}
		TcpSegment sa = next_out("SYN-ACK");
		c.stack_nxt = sa.seq + 1;
		peer_send(c, ACK);
	}
	ASSERT_EQ(th_sock_listen(st, l, 3), 0) << "listening again changes the backlog";
	PeerConn more;
	more.stack_port = 7020;
	more.peer_port = 40150;
	more.peer_nxt = 100;
	inject(seg_for(more, SYN));
	EXPECT_EQ(next_out("SYN-ACK").flags, SYN | ACK);
	th_close(st, l);
}

// ------------------------------------------------------------------ Nagle before connect

TEST_F(Sockets, NagleSetBeforeConnectCarriesOver)
{
	int fd = th_tcp_socket(st);
	ASSERT_EQ(th_set_nagle(st, fd, true), 0) << "an unconnected socket takes the option";
	Pending<int> conn([this, fd] { return th_sock_connect(st, fd, PEER_IP, 86); });
	TcpSegment syn = wait_out("SYN");

	PeerConn c;
	c.stack_port = syn.src_port;
	c.peer_port = 86;
	c.peer_iss = c.peer_nxt = 5000;
	c.stack_iss = syn.seq;
	c.stack_nxt = syn.seq + 1;
	inject(seg_for(c, SYN | ACK));
	c.peer_nxt++;
	auto r = conn.wait(2000);
	ASSERT_TRUE(r.has_value());
	ASSERT_EQ(*r, 0);
	EXPECT_TRUE(info(c).nagle) << "the connection starts with it";
}

TEST_F(Sockets, NagleOnAListenerCarriesToAcceptedConnections)
{
	int plain = listen(7021);
	EXPECT_FALSE(info(open_passive(plain, 7021, 40160)).nagle) << "off by default";

	int l = listen(7022);
	ASSERT_EQ(th_set_nagle(st, l, true), 0);
	EXPECT_TRUE(info(open_passive(l, 7022, 40161)).nagle);
	th_close(st, plain);
	th_close(st, l);
}

// ------------------------------------------------------------------ close

// receive on its own thread; the result once it returns
static Pending<long> receive_in_background(th_stack *st, int fd, bool datagram)
{
	return Pending<long>([st, fd, datagram] {
		std::vector<uint8_t> buf(2048);
		uint8_t src[4];
		uint16_t port;
		return datagram ? th_udp_recvfrom(st, fd, buf.data(), buf.size(), src, &port)
				: th_recv(st, fd, buf.data(), buf.size());
	});
}

TEST_F(Sockets, CloseWakesABlockedUdpReceive)
{
	int u = th_udp_open(st, 6840);
	Pending<long> r = receive_in_background(st, u, true);
	ASSERT_FALSE(r.wait(50).has_value()) << "nothing to read yet: it blocks";
	EXPECT_EQ(th_close(st, u), 0);
	auto got = r.wait(2000);
	ASSERT_TRUE(got.has_value()) << "close must wake it";
	EXPECT_EQ(*got, -EBADF);
}

TEST_F(Sockets, CloseWakesABlockedPingReceive)
{
	int p = th_ping_open(st, 0x5151);
	Pending<long> r = receive_in_background(st, p, true);
	ASSERT_FALSE(r.wait(50).has_value());
	EXPECT_EQ(th_close(st, p), 0);
	auto got = r.wait(2000);
	ASSERT_TRUE(got.has_value()) << "close must wake it";
	EXPECT_EQ(*got, -EBADF);
}

TEST_F(Sockets, CloseWakesABlockedTcpReceive)
{
	int l = listen(7010);
	PeerConn c = open_passive(l, 7010, 40120);
	Pending<long> r = receive_in_background(st, c.fd, false);
	ASSERT_FALSE(r.wait(50).has_value());
	EXPECT_EQ(th_close(st, c.fd), 0);
	auto got = r.wait(2000);
	ASSERT_TRUE(got.has_value()) << "close must wake it";
	EXPECT_EQ(*got, -EBADF);
	TcpSegment fin = next_out("FIN");
	EXPECT_TRUE(fin.flags & FIN) << "and the close goes on as usual: " << fin.describe();
	th_close(st, l);
}

TEST_F(Sockets, CloseDropsDatagramsNobodyRead)
{
	int u = th_udp_open(st, 6841);
	for (uint8_t i = 0; i < 3; i++)
		inject_frame(udp_in(6100, 6841, {i}));
	EXPECT_EQ(th_close(st, u), 0);
	// TearDown checks that their packets went back to the pool
}

// ------------------------------------------------------------------ error codes (api.h)

TEST_F(Sockets, CallsASocketTypeDoesNotHaveSayWhy)
{
	uint8_t b[8] = {};
	int u = th_udp_open(st, 6850);
	EXPECT_EQ(th_sock_listen(st, u, 0), -EOPNOTSUPP) << "UDP doesn't listen";
	EXPECT_EQ(th_accept(st, u), -EOPNOTSUPP);
	EXPECT_EQ(th_sock_connect(st, u, PEER_IP, 80), -EOPNOTSUPP);
	EXPECT_EQ(th_end_send(st, u), -EOPNOTSUPP);

	int t = th_tcp_socket(st);
	EXPECT_EQ(th_recv(st, t, b, sizeof b), -ENOTCONN) << "not connected yet";
	EXPECT_EQ(th_send_once(st, t, b, sizeof b), -ENOTCONN);
	EXPECT_EQ(th_end_send(st, t), -ENOTCONN);

	int l = listen(7030);
	PeerConn c = open_passive(l, 7030, 40150);
	EXPECT_EQ(th_bind(st, c.fd, nullptr, 7031), -EINVAL) << "a connection is bound";
	EXPECT_EQ(th_sock_listen(st, c.fd, 0), -EINVAL);
	EXPECT_EQ(th_sock_connect(st, c.fd, PEER_IP, 80), -EISCONN);
	EXPECT_EQ(th_accept(st, c.fd), -EINVAL) << "a connection isn't listening";

	EXPECT_EQ(th_recv(st, 4242, b, sizeof b), -EBADF);
	EXPECT_EQ(th_close(st, 4242), -EBADF);
	for (int fd : {u, t, c.fd, l})
		th_close(st, fd);
	drain_out();
}

TEST_F(Sockets, ResetConnectionReportsConnReset)
{
	int l = listen(7032);
	PeerConn c = open_passive(l, 7032, 40151);
	peer_send(c, RST | ACK);
	uint8_t b[8] = {};
	EXPECT_EQ(th_recv(st, c.fd, b, sizeof b), -ECONNRESET);
	EXPECT_EQ(th_send_once(st, c.fd, b, sizeof b), -ECONNRESET);
	th_close(st, c.fd);
	th_close(st, l);
}

TEST_F(Sockets, SendAfterEndSendIsBrokenPipe)
{
	int l = listen(7033);
	PeerConn c = open_passive(l, 7033, 40152);
	ASSERT_EQ(th_end_send(st, c.fd), 0);
	uint8_t b[8] = {};
	EXPECT_EQ(th_send_once(st, c.fd, b, sizeof b), -EPIPE);
	th_close(st, c.fd);
	th_close(st, l);
	drain_out();
}

TEST_F(Sockets, DatagramTooBigForAPacketIsRefusedWhole)
{
	int u = th_udp_socket(st);
	std::vector<uint8_t> big(2000, 0xAB);
	EXPECT_EQ(udp_send(u, big, PEER_IP, 7777), -EMSGSIZE) << "it used to be cut short silently";
	EXPECT_TRUE(take_raw_frames().empty());
	th_close(st, u);
}
