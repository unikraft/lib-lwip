/* SPDX-License-Identifier: BSD-3-Clause */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <uk/test.h>

static int set_reuseport(int fd, int enabled)
{
	int value = -1;
	socklen_t len = sizeof(value);

	if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &enabled,
		       sizeof(enabled)) ||
	    getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &value, &len))
		return -1;
	return len == sizeof(value) && value == enabled ? 0 : -1;
}

static int bind_loopback(int fd, struct sockaddr_in *addr)
{
	socklen_t len = sizeof(*addr);

	if (bind(fd, (struct sockaddr *)addr, len) ||
	    getsockname(fd, (struct sockaddr *)addr, &len))
		return -1;
	return len == sizeof(*addr) && addr->sin_port ? 0 : -1;
}

static int accept_one(struct pollfd *listeners, struct sockaddr_in *addr)
{
	int client, server = -1, index = -1;

	client = socket(AF_INET, SOCK_STREAM, 0);
	if (client < 0)
		return -1;
	if (connect(client, (struct sockaddr *)addr, sizeof(*addr)) ||
	    poll(listeners, 2, 1000) != 1)
		goto out;
	index = !!(listeners[1].revents & POLLIN);
	if (!(listeners[index].revents & POLLIN)) {
		index = -1;
		goto out;
	}
	server = accept(listeners[index].fd, NULL, NULL);
	if (server < 0)
		index = -1;
out:
	close(client);
	if (server >= 0)
		close(server);
	return index;
}

UK_TESTCASE(lwip_reuseport, shared_listeners)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct pollfd listeners[2] = {
		{ .fd = -1, .events = POLLIN },
		{ .fd = -1, .events = POLLIN },
	};
	int accepted[2] = { 0, 0 };
	int exclusive = -1;
	int i, index;

	for (i = 0; i < 2; i++) {
		listeners[i].fd = socket(AF_INET, SOCK_STREAM, 0);
		if (listeners[i].fd < 0 ||
		    set_reuseport(listeners[i].fd, 1) ||
		    bind_loopback(listeners[i].fd, &addr) ||
		    listen(listeners[i].fd, 1))
			goto out;
	}
	exclusive = socket(AF_INET, SOCK_STREAM, 0);
	if (exclusive < 0)
		goto out;
	UK_TEST_EXPECT(bind(exclusive, (struct sockaddr *)&addr,
			    sizeof(addr)) == -1 && errno == EADDRINUSE);
	for (i = 0; i < 16; i++) {
		index = accept_one(listeners, &addr);
		if (index < 0)
			goto out;
		accepted[index]++;
	}
	UK_TEST_EXPECT(accepted[0] > 0 && accepted[1] > 0);
	close(listeners[0].fd);
	listeners[0].fd = -1;
	for (i = 0; i < 4; i++)
		UK_TEST_EXPECT_SNUM_EQ(accept_one(listeners, &addr), 1);
out:
	UK_TEST_EXPECT_SNUM_EQ(accepted[0] + accepted[1], 16);
	if (exclusive >= 0)
		close(exclusive);
	for (i = 0; i < 2; i++)
		if (listeners[i].fd >= 0)
			close(listeners[i].fd);
}

static int check_late_option(int initial, int enabled, int listening,
			     int second_enabled, int second_first, int toggle)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int first = -1, second = -1, ret = -1;
	int first_result = 0, second_result = -1;

	first = socket(AF_INET, SOCK_STREAM, 0);
	second = socket(AF_INET, SOCK_STREAM, 0);
	if (first < 0 || second < 0 ||
	    set_reuseport(first, initial) || bind_loopback(first, &addr) ||
	    (listening && listen(first, 1)) ||
	    set_reuseport(first, enabled) ||
	    set_reuseport(second, second_enabled))
		goto out;
	if (!second_enabled || (!initial && !enabled)) {
		if (bind(second, (struct sockaddr *)&addr, sizeof(addr)) < 0 &&
		    errno == EADDRINUSE)
			ret = 0;
		goto out;
	}
	if (bind_loopback(second, &addr))
		goto out;
	if (toggle) {
		enabled = 0;
		if (set_reuseport(first, enabled))
			goto out;
	}
	if (second_first)
		second_result = listen(second, 1);
	if (!listening && listen(first, 1))
		first_result = errno;
	if (!second_first)
		second_result = listen(second, 1);
	if (!second_result &&
	    first_result == (listening || enabled ? 0 : EADDRINUSE))
		ret = 0;
out:
	if (first >= 0)
		close(first);
	if (second >= 0)
		close(second);
	return ret;
}

UK_TESTCASE(lwip_reuseport, option_after_bind)
{
	int initial, enabled, second;
	int passed = 0;

	for (initial = 0; initial <= 1; initial++) {
		for (enabled = 0; enabled <= 1; enabled++) {
			for (second = 0; second <= 1; second++) {
				passed += !check_late_option(initial, enabled,
							    0, second, 0, 0);
				passed += !check_late_option(initial, enabled,
							    0, second, 1, 0);
				passed += !check_late_option(initial, enabled,
							    1, second, 0, 0);
			}
		}
	}
	/* Enable sharing between the binds and disable it before listen. */
	passed += !check_late_option(0, 1, 0, 1, 0, 1);
	passed += !check_late_option(0, 1, 0, 1, 1, 1);
	UK_TEST_EXPECT_SNUM_EQ(passed, 26);
}

UK_TESTCASE(lwip_reuseport, option_cleared_before_listen)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int first, second, rc;

	first = socket(AF_INET, SOCK_STREAM, 0);
	second = socket(AF_INET, SOCK_STREAM, 0);
	UK_TEST_EXPECT(first >= 0 && second >= 0);
	if (first < 0 || second < 0)
		goto out;
	UK_TEST_EXPECT_ZERO(set_reuseport(first, 1));
	UK_TEST_EXPECT_ZERO(bind_loopback(first, &addr));
	UK_TEST_EXPECT_ZERO(set_reuseport(first, 0));
	UK_TEST_EXPECT_ZERO(listen(first, 1));

	/* The listener does not share its port, although it did at bind(). */
	UK_TEST_EXPECT_ZERO(set_reuseport(second, 1));
	rc = bind(second, (struct sockaddr *)&addr, sizeof(addr));
	UK_TEST_EXPECT(rc == -1 && errno == EADDRINUSE);
	if (!rc)
		goto out;
	close(first);
	first = -1;
	UK_TEST_EXPECT_ZERO(bind(second, (struct sockaddr *)&addr,
				 sizeof(addr)));
out:
	if (first >= 0)
		close(first);
	if (second >= 0)
		close(second);
}

uk_testsuite_register(lwip_reuseport, NULL);
