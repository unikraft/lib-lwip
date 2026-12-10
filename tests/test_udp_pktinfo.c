/* SPDX-License-Identifier: BSD-3-Clause */

/* Copyright (c) 2026, Sheng. */

#define _GNU_SOURCE

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <uk/config.h>
#include <uk/test.h>

UK_TESTCASE(lwip_udp_pktinfo, receive_packet_info)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	union {
		struct cmsghdr align;
		char data[CMSG_SPACE(sizeof(struct in_pktinfo))];
	} control = {0};
	char tx = 'x', rx = 0;
	struct iovec iov = { .iov_base = &rx, .iov_len = sizeof(rx) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = control.data,
		.msg_controllen = sizeof(control.data),
	};
#if CONFIG_LWIP_NETBUF_RECVINFO
	struct cmsghdr *cmsg;
	struct in_pktinfo info;
#else
	int opt_errno;
#endif
	socklen_t addrlen = sizeof(addr);
	struct pollfd p;
	int opt = 1;
	int rfd, sfd, ret;
	ssize_t n;

	rfd = socket(AF_INET, SOCK_DGRAM, 0);
	UK_TEST_EXPECT(rfd >= 0);
	if (rfd < 0)
		return;
	sfd = socket(AF_INET, SOCK_DGRAM, 0);
	UK_TEST_EXPECT(sfd >= 0);
	if (sfd < 0)
		goto out;

	errno = 0;
	ret = setsockopt(rfd, IPPROTO_IP, IP_PKTINFO, &opt, sizeof(opt));
#if CONFIG_LWIP_NETBUF_RECVINFO
	UK_TEST_EXPECT_SNUM_EQ(ret, 0);
	if (ret)
		goto out;
#else
	opt_errno = errno;
	UK_TEST_EXPECT_SNUM_EQ(ret, -1);
	UK_TEST_EXPECT_SNUM_EQ(opt_errno, ENOPROTOOPT);
#endif
	ret = bind(rfd, (struct sockaddr *)&addr, sizeof(addr));
	UK_TEST_EXPECT_SNUM_EQ(ret, 0);
	if (ret)
		goto out;
	ret = getsockname(rfd, (struct sockaddr *)&addr, &addrlen);
	UK_TEST_EXPECT_SNUM_EQ(ret, 0);
	if (ret)
		goto out;
	n = sendto(sfd, &tx, sizeof(tx), 0, (struct sockaddr *)&addr,
		   sizeof(addr));
	UK_TEST_EXPECT_SNUM_EQ(n, sizeof(tx));
	if (n != sizeof(tx))
		goto out;
	p = (struct pollfd){ .fd = rfd, .events = POLLIN };
	ret = poll(&p, 1, 1000);
	UK_TEST_EXPECT_SNUM_EQ(ret, 1);
	if (ret != 1)
		goto out;
	UK_TEST_EXPECT(p.revents & POLLIN);
	if (!(p.revents & POLLIN))
		goto out;
	n = recvmsg(rfd, &msg, MSG_DONTWAIT);
	UK_TEST_EXPECT_SNUM_EQ(n, sizeof(rx));
	if (n != sizeof(rx))
		goto out;
	UK_TEST_EXPECT_SNUM_EQ(rx, tx);
	UK_TEST_EXPECT(!(msg.msg_flags & MSG_CTRUNC));

#if CONFIG_LWIP_NETBUF_RECVINFO
	UK_TEST_EXPECT_SNUM_EQ(msg.msg_controllen, CMSG_SPACE(sizeof(info)));
	if (msg.msg_controllen != CMSG_SPACE(sizeof(info)))
		goto out;
	cmsg = CMSG_FIRSTHDR(&msg);
	UK_TEST_EXPECT_NOT_NULL(cmsg);
	if (!cmsg)
		goto out;
	UK_TEST_EXPECT_SNUM_EQ(cmsg->cmsg_level, IPPROTO_IP);
	UK_TEST_EXPECT_SNUM_EQ(cmsg->cmsg_type, IP_PKTINFO);
	UK_TEST_EXPECT_SNUM_EQ(cmsg->cmsg_len, CMSG_LEN(sizeof(info)));
	if (cmsg->cmsg_len != CMSG_LEN(sizeof(info)))
		goto out;
	memcpy(&info, CMSG_DATA(cmsg), sizeof(info));
	UK_TEST_EXPECT(info.ipi_addr.s_addr == addr.sin_addr.s_addr);
	UK_TEST_EXPECT(info.ipi_ifindex > 0);
#else
	UK_TEST_EXPECT(msg.msg_controllen == 0);
	UK_TEST_EXPECT(!CMSG_FIRSTHDR(&msg));
#endif
out:
	if (sfd >= 0)
		close(sfd);
	close(rfd);
}

uk_testsuite_register(lwip_udp_pktinfo, NULL);
