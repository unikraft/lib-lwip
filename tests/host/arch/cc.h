/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef LWIP_HOST_TEST_ARCH_CC_H
#define LWIP_HOST_TEST_ARCH_CC_H

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef LITTLE_ENDIAN
#define LITTLE_ENDIAN 1234
#endif
#ifndef BIG_ENDIAN
#define BIG_ENDIAN 4321
#endif
#ifndef BYTE_ORDER
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define BYTE_ORDER BIG_ENDIAN
#else
#define BYTE_ORDER LITTLE_ENDIAN
#endif
#endif

#define PACK_STRUCT_FIELD(x) x
#define PACK_STRUCT_BEGIN
#define PACK_STRUCT_END

void test_lwip_assert_fail(const char *msg, const char *file, int line);

#define LWIP_PLATFORM_DIAG(x) ((void)printf x)
#define LWIP_PLATFORM_ASSERT(x) test_lwip_assert_fail((x), __FILE__, __LINE__)

#define LWIP_RAND() ((u32_t)0x12345678U)

#endif /* LWIP_HOST_TEST_ARCH_CC_H */
