/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2026, Unikraft GmbH and The Unikraft Authors.
 * Licensed under the BSD-3-Clause License (the "License").
 * You may not use this file except in compliance with the License.
 */

#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <uk/arch/time.h>
#include <uk/plat/time.h>
#include <uk/test.h>

#define TEST_PORT	7350

static int test_connect(int port, int *cli, int *srv)
{
	struct sockaddr_in sa = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int lfd;

	*cli = -1;
	*srv = -1;
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0)
		return -1;
	if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) ||
	    listen(lfd, 1))
		goto out;
	*cli = socket(AF_INET, SOCK_STREAM, 0);
	if (*cli < 0 || connect(*cli, (struct sockaddr *)&sa, sizeof(sa)))
		goto out;
	*srv = accept(lfd, NULL, NULL);
out:
	close(lfd);
	return *srv < 0 ? -1 : 0;
}

static ssize_t test_read_eof(int cli, int srv)
{
	char c;

	close(cli);
	return read(srv, &c, 1);
}

UK_TESTCASE(lwip_sockets, read_at_eof_keeps_errno)
{
	int cli, srv;
	ssize_t n;
	char c;

	UK_TEST_ASSERT(test_connect(TEST_PORT, &cli, &srv) == 0);
	close(cli);

	errno = EDOM;
	n = read(srv, &c, 1);

	UK_TEST_EXPECT_SNUM_EQ(n, 0);
	UK_TEST_EXPECT_SNUM_EQ(errno, EDOM);

	close(srv);
}

UK_TESTCASE(lwip_sockets, socket_at_eof_is_readable)
{
	struct pollfd p;
	int cli, srv;

	UK_TEST_ASSERT(test_connect(TEST_PORT + 1, &cli, &srv) == 0);
	UK_TEST_EXPECT_SNUM_EQ(test_read_eof(cli, srv), 0);

	p = (struct pollfd){ .fd = srv, .events = POLLIN | POLLRDHUP };
	UK_TEST_EXPECT_SNUM_EQ(poll(&p, 1, 0), 1);
	UK_TEST_EXPECT(p.revents & POLLIN);
	UK_TEST_EXPECT(p.revents & POLLRDHUP);

	close(srv);
}

UK_TESTCASE(lwip_sockets, reset_socket_reports_err_and_hup)
{
	struct pollfd p;
	int cli, srv;

	UK_TEST_ASSERT(test_connect(TEST_PORT + 2, &cli, &srv) == 0);
	UK_TEST_EXPECT_SNUM_EQ(test_read_eof(cli, srv), 0);

	UK_TEST_EXPECT_SNUM_EQ(write(srv, "x", 1), 1);
	p = (struct pollfd){ .fd = srv, .events = 0 };
	UK_TEST_EXPECT_SNUM_EQ(poll(&p, 1, 1000), 1);

	p = (struct pollfd){ .fd = srv, .events = POLLIN | POLLOUT };
	UK_TEST_EXPECT_SNUM_EQ(poll(&p, 1, 0), 1);
	UK_TEST_EXPECT(p.revents & POLLERR);
	UK_TEST_EXPECT(p.revents & POLLHUP);
	UK_TEST_EXPECT(p.revents & POLLIN);

	close(srv);
}

UK_TESTCASE(lwip_sockets, socket_shut_in_both_directions_reports_hup)
{
	struct pollfd p;
	int cli, srv;

	UK_TEST_ASSERT(test_connect(TEST_PORT + 14, &cli, &srv) == 0);

	/* A socket that only shut its send side stays open and writable */
	UK_TEST_EXPECT_ZERO(shutdown(srv, SHUT_WR));
	p = (struct pollfd){ .fd = srv, .events = POLLOUT | POLLRDHUP };
	UK_TEST_EXPECT_SNUM_EQ(poll(&p, 1, 0), 1);
	UK_TEST_EXPECT_SNUM_EQ(p.revents, POLLOUT);

	close(cli);
	p = (struct pollfd){ .fd = srv, .events = POLLIN };
	UK_TEST_EXPECT_SNUM_EQ(poll(&p, 1, 1000), 1);
	p = (struct pollfd){ .fd = srv, .events = POLLIN | POLLRDHUP };
	UK_TEST_EXPECT_SNUM_EQ(poll(&p, 1, 0), 1);
	UK_TEST_EXPECT_SNUM_EQ(p.revents, POLLIN | POLLRDHUP | POLLHUP);

	close(srv);
}

UK_TESTCASE(lwip_sockets, partially_read_socket_is_readable)
{
	struct pollfd p;
	int cli, srv;
	char c;

	UK_TEST_ASSERT(test_connect(TEST_PORT + 15, &cli, &srv) == 0);
	UK_TEST_EXPECT_SNUM_EQ(write(cli, "ab", 2), 2);
	UK_TEST_EXPECT_SNUM_EQ(read(srv, &c, 1), 1);

	p = (struct pollfd){ .fd = srv, .events = POLLIN };
	UK_TEST_EXPECT_SNUM_EQ(poll(&p, 1, 0), 1);
	UK_TEST_EXPECT_SNUM_EQ(p.revents, POLLIN);

	UK_TEST_EXPECT_SNUM_EQ(read(srv, &c, 1), 1);
	UK_TEST_EXPECT_ZERO(poll(&p, 1, 0));

	close(cli);
	close(srv);
}

UK_TESTCASE(lwip_sockets, edge_triggered_epoll_reports_each_arrival)
{
	struct epoll_event ev = { .events = EPOLLIN | EPOLLET };
	int cli, srv, epfd;

	UK_TEST_ASSERT(test_connect(TEST_PORT + 16, &cli, &srv) == 0);
	epfd = epoll_create1(0);
	UK_TEST_ASSERT(epfd >= 0);
	UK_TEST_EXPECT_ZERO(epoll_ctl(epfd, EPOLL_CTL_ADD, srv, &ev));
	UK_TEST_EXPECT_ZERO(epoll_wait(epfd, &ev, 1, 0));

	UK_TEST_EXPECT_SNUM_EQ(write(cli, "a", 1), 1);
	UK_TEST_EXPECT_SNUM_EQ(epoll_wait(epfd, &ev, 1, 1000), 1);
	UK_TEST_EXPECT_ZERO(epoll_wait(epfd, &ev, 1, 0));

	/* The first byte is still unread */
	UK_TEST_EXPECT_SNUM_EQ(write(cli, "b", 1), 1);
	UK_TEST_EXPECT_SNUM_EQ(epoll_wait(epfd, &ev, 1, 1000), 1);
	UK_TEST_EXPECT_ZERO(epoll_wait(epfd, &ev, 1, 0));

	close(epfd);
	close(cli);
	close(srv);
}

UK_TESTCASE(lwip_sockets, edge_triggered_epoll_reports_drained_send_buffer)
{
	struct epoll_event ev = { .events = EPOLLOUT | EPOLLET };
	static char buf[4096];
	int cli, srv, epfd;
	size_t sent = 0;
	ssize_t n;

	UK_TEST_ASSERT(test_connect(TEST_PORT + 18, &cli, &srv) == 0);
	epfd = epoll_create1(0);
	UK_TEST_ASSERT(epfd >= 0);
	UK_TEST_EXPECT_ZERO(epoll_ctl(epfd, EPOLL_CTL_ADD, cli, &ev));
	UK_TEST_EXPECT_SNUM_EQ(epoll_wait(epfd, &ev, 1, 0), 1);

	while ((n = send(cli, buf, sizeof(buf), MSG_DONTWAIT)) > 0)
		sent += n;
	UK_TEST_EXPECT_SNUM_EQ(errno, EAGAIN);
	UK_TEST_EXPECT_ZERO(epoll_wait(epfd, &ev, 1, 0));

	while (sent) {
		n = read(srv, buf, sizeof(buf));
		if (n <= 0)
			break;
		sent -= n;
	}
	UK_TEST_EXPECT_ZERO(sent);
	UK_TEST_EXPECT_SNUM_EQ(epoll_wait(epfd, &ev, 1, 1000), 1);
	UK_TEST_EXPECT(ev.events & EPOLLOUT);

	close(epfd);
	close(cli);
	close(srv);
}

#if CONFIG_LWIP_SO_TIMEOUTS
UK_TESTCASE(lwip_sockets, timeouts_are_kept_per_direction)
{
	const struct timeval rcv = { .tv_sec = 2, .tv_usec = 500000 };
	const struct timeval snd = { .tv_sec = 1 };
	struct timeval tv = { 0 };
	socklen_t len = sizeof(tv);
	int fd;

	fd = socket(AF_INET, SOCK_STREAM, 0);
	UK_TEST_ASSERT(fd >= 0);
	UK_TEST_EXPECT_ZERO(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv,
				       sizeof(rcv)));
	UK_TEST_EXPECT_ZERO(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd,
				       sizeof(snd)));
	UK_TEST_EXPECT_ZERO(getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &len));
	UK_TEST_EXPECT_SNUM_EQ(tv.tv_sec, rcv.tv_sec);
	UK_TEST_EXPECT_SNUM_EQ(tv.tv_usec, rcv.tv_usec);
	UK_TEST_EXPECT_ZERO(getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &len));
	UK_TEST_EXPECT_SNUM_EQ(tv.tv_sec, snd.tv_sec);
	UK_TEST_EXPECT_SNUM_EQ(tv.tv_usec, snd.tv_usec);
	close(fd);
}

UK_TESTCASE(lwip_sockets, receive_timeout_ends_blocking_read)
{
	const struct timeval rcv = { .tv_usec = 50000 };
	int cli, srv;
	__nsec start;
	ssize_t n;
	char c;

	UK_TEST_ASSERT(test_connect(TEST_PORT + 17, &cli, &srv) == 0);
	UK_TEST_ASSERT(setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, &rcv,
				  sizeof(rcv)) == 0);

	start = ukplat_monotonic_clock();
	errno = 0;
	n = read(srv, &c, 1);

	UK_TEST_EXPECT_SNUM_EQ(n, -1);
	UK_TEST_EXPECT_SNUM_EQ(errno, EAGAIN);
	UK_TEST_EXPECT(ukplat_monotonic_clock() - start >=
		       (__nsec)ukarch_time_usec_to_nsec(rcv.tv_usec));

	/* The timeout does not affect data that arrives later. */
	UK_TEST_EXPECT_SNUM_EQ(write(cli, "x", 1), 1);
	UK_TEST_EXPECT_SNUM_EQ(read(srv, &c, 1), 1);

	close(cli);
	close(srv);
}
#endif /* CONFIG_LWIP_SO_TIMEOUTS */

uk_testsuite_register(lwip_sockets, NULL);
