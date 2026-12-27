/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2026, Unikraft GmbH and The Unikraft Authors.
 * Licensed under the BSD-3-Clause License (the "License").
 * You may not use this file except in compliance with the License.
 */

/* netinet/tcp.h uses the BSD types from sys/types.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <errno.h>
#include <sys/types.h>
#include <poll.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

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

UK_TESTCASE(lwip_sockets, tcp_user_timeout)
{
	int fd, timeout = -1;
	socklen_t len = sizeof(timeout);

	fd = socket(AF_INET, SOCK_STREAM, 0);
	UK_TEST_EXPECT(fd >= 0);
	if (fd < 0)
		return;
	UK_TEST_EXPECT_SNUM_EQ(getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT,
					  &timeout, &len), 0);
	UK_TEST_EXPECT_SNUM_EQ(timeout, 0);
	timeout = 15000;
	UK_TEST_EXPECT_SNUM_EQ(setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT,
					  &timeout, sizeof(timeout)), 0);
	timeout = -1;
	UK_TEST_EXPECT(setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT,
				  &timeout, sizeof(timeout)) < 0 &&
		       errno == EINVAL);
	UK_TEST_EXPECT_SNUM_EQ(getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT,
					  &timeout, &len), 0);
	UK_TEST_EXPECT_SNUM_EQ(len, sizeof(timeout));
	UK_TEST_EXPECT_SNUM_EQ(timeout, 15000);
	close(fd);
}

/* Reconnect from the same port while the server side is in TIME_WAIT. */
UK_TESTCASE(lwip_sockets, reuse_time_wait_tuple)
{
	struct sockaddr_in to = {
		.sin_family = AF_INET,
		.sin_port = htons(TEST_PORT + 12),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct sockaddr_in from = to;
	struct pollfd idle = { .fd = -1 };
	int lfd, cli, srv, rc, i;
	char byte;

	from.sin_port = htons(TEST_PORT + 13);
	lfd = socket(AF_INET, SOCK_STREAM, 0);
	UK_TEST_ASSERT(lfd >= 0);
	UK_TEST_ASSERT(bind(lfd, (struct sockaddr *)&to, sizeof(to)) == 0);
	UK_TEST_ASSERT(listen(lfd, 1) == 0);

	for (i = 0; i < 2; i++) {
		cli = socket(AF_INET, SOCK_STREAM, 0);
		UK_TEST_ASSERT(cli >= 0);
		UK_TEST_ASSERT(bind(cli, (struct sockaddr *)&from,
				    sizeof(from)) == 0);
		rc = connect(cli, (struct sockaddr *)&to, sizeof(to));
		UK_TEST_EXPECT_SNUM_EQ(rc, 0);
		if (rc) {
			close(cli);
			break;
		}
		srv = accept(lfd, NULL, NULL);
		UK_TEST_ASSERT(srv >= 0);

		/* Initial sequence numbers advance with the slow timer. */
		if (i == 0)
			poll(&idle, 1, 1600);

		/* The side that closes first keeps the TIME_WAIT state. */
		close(srv);
		UK_TEST_EXPECT_SNUM_EQ(read(cli, &byte, 1), 0);
		close(cli);

		/* Let the last segments of the client side arrive. */
		poll(&idle, 1, 200);
	}
	close(lfd);
}

/* Avoid a two-minute boot delay with the default MSL. */
#if CONFIG_LWIP_TCP_MSL <= 5000
UK_TESTCASE(lwip_sockets, close_after_time_wait)
{
	struct pollfd idle = { .fd = -1 };
	struct sockaddr_in peer;
	socklen_t len = sizeof(peer);
	int cli = -1, srv = -1, next_cli = -1, next_srv = -1;
	char byte;
	int ret = -1;

	if (test_connect(TEST_PORT + 10, &cli, &srv) ||
	    shutdown(cli, SHUT_WR) || read(srv, &byte, 1) != 0)
		goto out;
	close(srv);
	srv = -1;
	/* Leave the read side open until two ticks past expiry. */
	if (poll(&idle, 1, 2 * CONFIG_LWIP_TCP_MSL + 1000) != 0)
		goto out;
	/* The PCB is gone, so the socket must not report a peer. */
	if (getpeername(cli, (struct sockaddr *)&peer, &len) != -1 ||
	    errno != ENOTCONN)
		goto out;
	if (test_connect(TEST_PORT + 11, &next_cli, &next_srv))
		goto out;
	if (close(cli))
		goto out;
	cli = -1;
	if (write(next_cli, "x", 1) == 1 && read(next_srv, &byte, 1) == 1 &&
	    byte == 'x')
		ret = 0;
out:
	UK_TEST_EXPECT_SNUM_EQ(ret, 0);
	if (srv >= 0)
		close(srv);
	if (cli >= 0)
		close(cli);
	if (next_srv >= 0)
		close(next_srv);
	if (next_cli >= 0)
		close(next_cli);
}

#endif /* CONFIG_LWIP_TCP_MSL <= 5000 */

uk_testsuite_register(lwip_sockets, NULL);
