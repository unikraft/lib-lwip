/* SPDX-License-Identifier: BSD-3-Clause */

/* Copyright (c) 2026, Sheng. */

#define _GNU_SOURCE

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <uk/config.h>
#include <uk/test.h>

#if CONFIG_LWIP_NETBUF_RECVINFO
#include <lwip/ip4.h>
#include <lwip/netif.h>
#include <lwip/tcpip.h>
#endif

static const char *receive_packet_info(in_addr_t destination, bool broadcast,
				       struct in_pktinfo *info)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = broadcast ? htonl(INADDR_ANY) : destination,
	};
	union {
		struct cmsghdr align;
		char data[CMSG_SPACE(sizeof(struct in_pktinfo))];
	} control;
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
#endif
	socklen_t addrlen = sizeof(addr);
	struct pollfd p;
	int opt = 1;
	const char *failure;
	int rfd, sfd, ret;

	memset(control.data, 0x5a, sizeof(control.data));
	rfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (rfd < 0)
		return "create receiver socket";
	failure = "create sender socket";
	sfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (sfd < 0)
		goto out;

	failure = "set IP_PKTINFO";
	errno = 0;
	ret = setsockopt(rfd, IPPROTO_IP, IP_PKTINFO, &opt, sizeof(opt));
#if CONFIG_LWIP_NETBUF_RECVINFO
	if (ret)
		goto out;
#else
	if (ret != -1 || errno != ENOPROTOOPT)
		goto out;
#endif
	failure = "bind receiver";
	if (bind(rfd, (struct sockaddr *)&addr, sizeof(addr)) ||
	    getsockname(rfd, (struct sockaddr *)&addr, &addrlen))
		goto out;
	failure = "enable broadcast";
	if (broadcast && setsockopt(sfd, SOL_SOCKET, SO_BROADCAST, &opt,
				    sizeof(opt)))
		goto out;

	failure = "send UDP datagram";
	addr.sin_addr.s_addr = destination;
	if (sendto(sfd, &tx, sizeof(tx), 0, (struct sockaddr *)&addr,
		   sizeof(addr)) != sizeof(tx))
		goto out;
	failure = "wait for UDP datagram";
	p = (struct pollfd){ .fd = rfd, .events = POLLIN };
	if (poll(&p, 1, 1000) != 1 || !(p.revents & POLLIN))
		goto out;
	failure = "receive UDP datagram";
	if (recvmsg(rfd, &msg, MSG_DONTWAIT) != sizeof(rx) || rx != tx ||
	    (msg.msg_flags & MSG_CTRUNC))
		goto out;

	failure = "validate IP_PKTINFO control message";
#if CONFIG_LWIP_NETBUF_RECVINFO
	if (msg.msg_controllen != CMSG_SPACE(sizeof(*info)))
		goto out;
	cmsg = CMSG_FIRSTHDR(&msg);
	if (!cmsg || cmsg->cmsg_level != IPPROTO_IP ||
	    cmsg->cmsg_type != IP_PKTINFO ||
	    cmsg->cmsg_len != CMSG_LEN(sizeof(*info)))
		goto out;
	memcpy(info, CMSG_DATA(cmsg), sizeof(*info));
#else
	(void)info;
	if (msg.msg_controllen || CMSG_FIRSTHDR(&msg))
		goto out;
#endif
	failure = NULL;
out:
	if (sfd >= 0)
		close(sfd);
	close(rfd);
	return failure;
}

UK_TESTCASE(lwip_udp_pktinfo, receive_packet_info)
{
	in_addr_t loopback = htonl(INADDR_LOOPBACK);
	struct in_pktinfo info;
	const char *failure;

	failure = receive_packet_info(loopback, false, &info);
	UK_TEST_ASSERTF(!failure, "%s", failure ? failure : "packet info");
#if CONFIG_LWIP_NETBUF_RECVINFO
	if (failure)
		return;
	UK_TEST_EXPECT(info.ipi_addr.s_addr == loopback);
	UK_TEST_EXPECT(info.ipi_spec_dst.s_addr == loopback);
	UK_TEST_EXPECT(info.ipi_ifindex > 0);
#endif
}

#if CONFIG_LWIP_NETBUF_RECVINFO && LWIP_TCPIP_CORE_LOCKING
/* Reflect regular IPv4 output into the test interface without a real NIC. */
static err_t pktinfo_reflect_output(struct netif *netif, struct pbuf *packet,
				    const ip4_addr_t *destination)
{
	struct pbuf *copy;

	(void)destination;
	copy = pbuf_clone(PBUF_RAW, PBUF_RAM, packet);
	if (!copy)
		return ERR_MEM;
	copy->if_idx = netif_get_index(netif);
	return netif->input(copy, netif);
}

static err_t pktinfo_test_netif_init(struct netif *netif)
{
	netif->name[0] = 'p';
	netif->name[1] = 'i';
	netif->flags = NETIF_FLAG_BROADCAST;
	netif->output = pktinfo_reflect_output;
	netif->mtu = 1500;
	return ERR_OK;
}

UK_TESTCASE(lwip_udp_pktinfo, receive_broadcast_packet_info)
{
	struct netif netif = {0};
	struct netif *added;
	ip4_addr_t local, netmask, broadcast;
	struct in_pktinfo info;
	const char *failure;

	IP4_ADDR(&local, 192, 0, 2, 1);
	IP4_ADDR(&netmask, 255, 255, 255, 0);
	IP4_ADDR(&broadcast, 192, 0, 2, 255);
	LOCK_TCPIP_CORE();
	added = netif_add(&netif, &local, &netmask, NULL, NULL,
			  pktinfo_test_netif_init, ip4_input);
	if (added) {
		netif_set_link_up(added);
		netif_set_up(added);
	}
	UNLOCK_TCPIP_CORE();
	UK_TEST_EXPECT_NOT_NULL(added);
	if (!added)
		return;

	failure = receive_packet_info(ip4_addr_get_u32(&broadcast), true,
				      &info);
	UK_TEST_ASSERTF(!failure, "%s", failure ? failure : "packet info");
	if (!failure) {
		UK_TEST_EXPECT(info.ipi_addr.s_addr ==
			       ip4_addr_get_u32(&broadcast));
		UK_TEST_EXPECT(info.ipi_spec_dst.s_addr ==
			       ip4_addr_get_u32(&local));
		UK_TEST_EXPECT_SNUM_EQ(info.ipi_ifindex,
				       netif_get_index(added));
	}

	LOCK_TCPIP_CORE();
	netif_remove(added);
	UNLOCK_TCPIP_CORE();
}
#endif

uk_testsuite_register(lwip_udp_pktinfo, NULL);
