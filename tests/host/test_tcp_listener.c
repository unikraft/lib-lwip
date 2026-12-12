/* SPDX-License-Identifier: BSD-3-Clause */

#include <stdio.h>
#include <stdlib.h>

#include "lwip/init.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"

u32_t sys_now(void)
{
	return 0;
}

void test_lwip_assert_fail(const char *message, const char *file, int line)
{
	fprintf(stderr, "%s:%d: %s\n", file, line, message);
	abort();
}

static int check_listener_reuse(void)
{
	const u16_t port = 4242;

	for (unsigned int cycle = 0; cycle < 8; cycle++) {
		struct tcp_pcb *listener;
		struct tcp_pcb *pcb = tcp_new();

		if (!pcb || tcp_bind(pcb, IP_ADDR_ANY, port) != ERR_OK)
			return EXIT_FAILURE;
		listener = tcp_listen(pcb);
		if (!listener || tcp_close(listener) != ERR_OK)
			return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}

static int check_reuseport_listeners(void)
{
	const u16_t port = 4243;
	struct tcp_pcb *first = tcp_new();
	struct tcp_pcb *second = tcp_new();
	struct tcp_pcb *exclusive = tcp_new();

	if (!first || !second || !exclusive)
		return EXIT_FAILURE;

	ip_set_option(first, SOF_REUSEPORT);
	ip_set_option(second, SOF_REUSEPORT);
	if (tcp_bind(first, IP_ADDR_ANY, port) != ERR_OK)
		return EXIT_FAILURE;
	first = tcp_listen(first);
	if (!first || tcp_bind(exclusive, IP_ADDR_ANY, port) != ERR_USE ||
	    tcp_bind(second, IP_ADDR_ANY, port) != ERR_OK)
		return EXIT_FAILURE;
	second = tcp_listen(second);
	if (!second || tcp_close(first) != ERR_OK ||
	    tcp_bind(exclusive, IP_ADDR_ANY, port) != ERR_USE ||
	    tcp_close(second) != ERR_OK ||
	    tcp_bind(exclusive, IP_ADDR_ANY, port) != ERR_OK ||
	    tcp_close(exclusive) != ERR_OK)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}

static int check_reuseport_cleared(void)
{
	const u16_t port = 4244;
	struct tcp_pcb *first = tcp_new();
	struct tcp_pcb *second = tcp_new();

	if (!first || !second)
		return EXIT_FAILURE;

	ip_set_option(first, SOF_REUSEPORT);
	ip_set_option(second, SOF_REUSEPORT);
	if (tcp_bind(first, IP_ADDR_ANY, port) != ERR_OK)
		return EXIT_FAILURE;
	ip_reset_option(first, SOF_REUSEPORT);
	first = tcp_listen(first);
	if (!first || tcp_bind(second, IP_ADDR_ANY, port) != ERR_USE ||
	    tcp_close(first) != ERR_OK ||
	    tcp_bind(second, IP_ADDR_ANY, port) != ERR_OK ||
	    tcp_close(second) != ERR_OK)
		return EXIT_FAILURE;

	return EXIT_SUCCESS;
}

int main(void)
{
	lwip_init();
	if (check_listener_reuse() != EXIT_SUCCESS) {
		fputs("TCP listener lifecycle failed\n", stderr);
		return EXIT_FAILURE;
	}
	if (check_reuseport_listeners() != EXIT_SUCCESS) {
		fputs("SO_REUSEPORT listener lifecycle failed\n", stderr);
		return EXIT_FAILURE;
	}

	if (check_reuseport_cleared() != EXIT_SUCCESS) {
		fputs("Listener without SO_REUSEPORT shares its port\n",
		      stderr);
		return EXIT_FAILURE;
	}

	puts("TCP and SO_REUSEPORT listener lifecycle passed");
	return EXIT_SUCCESS;
}
