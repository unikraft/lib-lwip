/* SPDX-License-Identifier: BSD-3-Clause */

/* Copyright (c) 2026, Sheng. */

#include <string.h>
#include <sys/socket.h>

#include <uk/config.h>
#include <uk/socket_driver.h>
#include <uk/test.h>

static int lwip_family_registered(int family)
{
	struct posix_socket_driver *driver = posix_socket_driver_get(family);

	return driver && !strcmp(driver->libname, "liblwip");
}

UK_TESTCASE(lwip_socket_families, configured_families)
{
#ifdef CONFIG_LWIP_IPV4
	UK_TEST_EXPECT(lwip_family_registered(AF_INET));
#else
	UK_TEST_EXPECT(!lwip_family_registered(AF_INET));
#endif

#ifdef CONFIG_LWIP_IPV6
	UK_TEST_EXPECT(lwip_family_registered(AF_INET6));
#else
	UK_TEST_EXPECT(!lwip_family_registered(AF_INET6));
#endif
}

uk_testsuite_register(lwip_socket_families, NULL);
