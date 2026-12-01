/* SPDX-License-Identifier: BSD-3-Clause */

/* Copyright (c) 2026, Sheng. */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <uk/config.h>
#include <uk/print.h>
#include <uk/test.h>

static socklen_t lwip_test_address_init(struct sockaddr_storage *addr,
					int family)
{
	struct sockaddr_in *in = (struct sockaddr_in *)addr;

	memset(addr, 0, sizeof(*addr));
#ifdef CONFIG_LWIP_IPV6
	if (family == AF_INET6) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)addr;

		in6->sin6_family = AF_INET6;
		in6->sin6_addr = in6addr_loopback;
		return sizeof(*in6);
	}
#endif

	in->sin_family = AF_INET;
	in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return sizeof(*in);
}

static int lwip_test_address_match(const struct sockaddr_storage *addr,
				   const struct sockaddr_storage *expected,
				   socklen_t len)
{
	const struct sockaddr_in *in = (const void *)addr;
	const struct sockaddr_in *expected_in = (const void *)expected;

	if (addr->ss_family != expected->ss_family)
		return 0;
#ifdef CONFIG_LWIP_IPV6
	if (addr->ss_family == AF_INET6) {
		const struct sockaddr_in6 *in6 = (const void *)addr;
		const struct sockaddr_in6 *want_in6 = (const void *)expected;

		return len == sizeof(*in6) &&
		       in6->sin6_port == want_in6->sin6_port &&
		       IN6_ARE_ADDR_EQUAL(&in6->sin6_addr,
					  &want_in6->sin6_addr);
	}
#endif

	return len == sizeof(*in) && in->sin_port == expected_in->sin_port &&
	       in->sin_addr.s_addr == expected_in->sin_addr.s_addr;
}

static int lwip_test_socket_bind(int fd, int family,
				 struct sockaddr_storage *addr)
{
	struct sockaddr_storage expected;
	socklen_t len = lwip_test_address_init(&expected, family);
	socklen_t actual = sizeof(*addr);

	memset(addr, 0, sizeof(*addr));
	if (bind(fd, (struct sockaddr *)&expected, len) < 0 ||
	    getsockname(fd, (struct sockaddr *)addr, &actual) < 0 ||
	    actual != len || addr->ss_family != family)
		return -1;
	return 0;
}

static int lwip_test_tcp_addresses(int family)
{
	struct sockaddr_storage local, peer, connected, actual;
	int listener = -1, client = -1, server = -1;
	socklen_t len;
	int ret = -1;
	const char *stage = "socket/bind/listen";

	listener = socket(family, SOCK_STREAM, 0);
	client = socket(family, SOCK_STREAM, 0);
	if (listener < 0 || client < 0 ||
	    lwip_test_socket_bind(listener, family, &local) ||
	    lwip_test_socket_bind(client, family, &connected) ||
	    listen(listener, 1))
		goto out;
	stage = "connect";
	len = lwip_test_address_init(&actual, family);
	if (connect(client, (struct sockaddr *)&local, len))
		goto out;
	stage = "accept";
	memset(&peer, 0, sizeof(peer));
	len = sizeof(peer);
	server = accept(listener, (struct sockaddr *)&peer, &len);
	if (server < 0 || !lwip_test_address_match(&peer, &connected, len))
		goto out;
	stage = "getpeername(client)";
	memset(&actual, 0, sizeof(actual));
	len = sizeof(actual);
	if (getpeername(client, (struct sockaddr *)&actual, &len) ||
	    !lwip_test_address_match(&actual, &local, len))
		goto out;
	stage = "getpeername(server)";
	memset(&actual, 0, sizeof(actual));
	len = sizeof(actual);
	if (getpeername(server, (struct sockaddr *)&actual, &len) ||
	    !lwip_test_address_match(&actual, &connected, len))
		goto out;
	ret = 0;
out:
	if (ret)
		uk_pr_err("TCP address test failed at %s\n", stage);
	if (server >= 0)
		close(server);
	if (client >= 0)
		close(client);
	if (listener >= 0)
		close(listener);
	return ret;
}

#ifdef CONFIG_LWIP_UDP
static int lwip_test_udp_addresses(int family)
{
	struct sockaddr_storage local, peer, actual;
	int receiver = -1, sender = -1;
	socklen_t len, actual_len;
	struct pollfd ready;
	char byte = 'x';
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = {
		.msg_name = &actual, .msg_namelen = sizeof(actual),
		.msg_iov = &iov, .msg_iovlen = 1
	};
	int ret = -1;
	const char *stage = "socket/bind";

	receiver = socket(family, SOCK_DGRAM, 0);
	sender = socket(family, SOCK_DGRAM, 0);
	if (receiver < 0 || sender < 0 ||
	    lwip_test_socket_bind(receiver, family, &local) ||
	    lwip_test_socket_bind(sender, family, &peer))
		goto out;
	len = lwip_test_address_init(&actual, family);
	stage = "sendto/poll (recvfrom)";
	ready = (struct pollfd){ .fd = receiver, .events = POLLIN };
	if (sendto(sender, "x", 1, 0, (struct sockaddr *)&local, len) != 1 ||
	    poll(&ready, 1, 1000) != 1)
		goto out;
	stage = "recvfrom";
	memset(&actual, 0, sizeof(actual));
	actual_len = sizeof(actual);
	if (recvfrom(receiver, &byte, 1, 0, (struct sockaddr *)&actual,
		     &actual_len) != 1 || byte != 'x' ||
	    !lwip_test_address_match(&actual, &peer, actual_len))
		goto out;
	stage = "sendto/poll (recvmsg)";
	if (sendto(sender, "y", 1, 0, (struct sockaddr *)&local, len) != 1 ||
	    poll(&ready, 1, 1000) != 1)
		goto out;
	stage = "recvmsg";
	memset(&actual, 0, sizeof(actual));
	if (recvmsg(receiver, &msg, 0) != 1 || byte != 'y' ||
	    !lwip_test_address_match(&actual, &peer, msg.msg_namelen))
		goto out;
	ret = 0;
out:
	if (ret)
		uk_pr_err("UDP address test failed at %s\n", stage);
	if (sender >= 0)
		close(sender);
	if (receiver >= 0)
		close(receiver);
	return ret;
}
#endif

#ifdef CONFIG_LWIP_IPV4
UK_TESTCASE(lwip_socket_addresses, ipv4_tcp_addresses)
{
	UK_TEST_EXPECT_SNUM_EQ(lwip_test_tcp_addresses(AF_INET), 0);
}

#ifdef CONFIG_LWIP_UDP
UK_TESTCASE(lwip_socket_addresses, ipv4_udp_addresses)
{
	UK_TEST_EXPECT_SNUM_EQ(lwip_test_udp_addresses(AF_INET), 0);
}
#endif
#endif

#ifdef CONFIG_LWIP_IPV6
UK_TESTCASE(lwip_socket_addresses, ipv6_tcp_addresses)
{
	UK_TEST_EXPECT_SNUM_EQ(lwip_test_tcp_addresses(AF_INET6), 0);
}

#ifdef CONFIG_LWIP_UDP
UK_TESTCASE(lwip_socket_addresses, ipv6_udp_addresses)
{
	UK_TEST_EXPECT_SNUM_EQ(lwip_test_udp_addresses(AF_INET6), 0);
}
#endif
#endif

uk_testsuite_register(lwip_socket_addresses, NULL);
