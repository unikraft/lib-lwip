/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Authors: Alexander Jung <alexander.jung@neclab.eu>
 *          Marc Rittinghaus <marc.rittinghaus@kit.edu>
 *
 * Copyright (c) 2020, NEC Laboratories Europe GmbH, NEC Corporation.
 *                     All rights reserved.
 * Copyright (c) 2021, Karlsruhe Institute of Technology (KIT).
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <uk/config.h>
#include <uk/assert.h>
#include <uk/print.h>
#include <uk/essentials.h>
#include <uk/socket_driver.h>
#include <uk/alloc.h>
#include <uk/init.h>
#include <uk/isr/semaphore.h>
#include <uk/list.h>

#include <lwip/sockets.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <lwip/priv/sockets_priv.h>
#include <lwip/api.h>
#include <lwip/sys.h>

/* Call an lwip function and keep the errno of the caller. On failure,
 * return -errno, or -EIO if lwip did not set a valid errno.
 */
#define LWIP_ERR(func, ...)						\
	({								\
		ssize_t __rc;						\
		int __err = errno;					\
									\
		errno = 0;						\
		__rc = func(__VA_ARGS__);				\
		if (unlikely(__rc < 0))					\
			__rc = errno > 0 ? -errno : -EIO;		\
		errno = __err;						\
		__rc;							\
	})
#define LWIP_READ_EVENTS (EPOLLIN | EPOLLRDNORM)
#define LWIP_WRITE_EVENTS (EPOLLOUT | EPOLLWRNORM)

static inline
int _lwip_ignore_noncrit_msgflags(int flags)
{
	return flags & ~(MSG_NOSIGNAL);
}

/* Pending notifications are protected by SYS_ARCH_PROTECT.
 * A queued entry owns a file reference until notification completes.
 */
struct lwip_posix_socket {
	int fd;
	posix_sock *file;
	struct uk_list_head pending;
	unsigned int last_events;
	unsigned int pending_edges;
	unsigned int write_generation;
};

static UK_LIST_HEAD(lwip_poll_pending);
static struct uk_semaphore lwip_poll_available;

static void lwip_posix_socket_refresh_read(const struct uk_file *file);
static void lwip_refresh_write(posix_sock *file, unsigned int generation);

static inline
int _lwip_getfd(posix_sock *sock)
{
	struct lwip_posix_socket *state = posix_sock_get_data(sock);

	return state->fd;
}

static unsigned int lwip_write_generation(posix_sock *file)
{
	struct lwip_posix_socket *state = posix_sock_get_data(file);

	return __atomic_load_n(&state->write_generation, __ATOMIC_RELAXED);
}

static void *lwip_posix_socket_alloc(struct uk_alloc *allocator, int fd)
{
	struct lwip_posix_socket *state;

	state = uk_calloc(allocator, 1, sizeof(*state));
	if (unlikely(!state)) {
		(void)LWIP_ERR(lwip_close, fd);
		return ERR2PTR(-ENOMEM);
	}
	state->fd = fd;
	UK_INIT_LIST_HEAD(&state->pending);
	return state;
}

static int
lwip_socket_apply_flags(int lwip_fd, int flags)
{
	int val = 1;

	/* Set FIONBIO unconditionally, as posix-socket handles blocking
	 * internally and expects lwip sockets to be always non-blocking.
	 */
	val = LWIP_ERR(lwip_ioctl, lwip_fd, FIONBIO, &val);
	if (unlikely(val < 0))
		return val;

	/* Ignore SOCK_CLOEXEC */

	return 0;
}

static void *
lwip_posix_socket_create(struct posix_socket_driver *d, int family, int type,
			 int protocol)
{
	int lwip_fd;
	int flags, rc;

	flags = type & SOCK_FLAGS;
	type = type & ~SOCK_FLAGS;

	lwip_fd = LWIP_ERR(lwip_socket, family, type, protocol);
	if (unlikely(lwip_fd < 0))
		return ERR2PTR(lwip_fd);

	rc = lwip_socket_apply_flags(lwip_fd, flags);
	if (unlikely(rc)) {
		(void)LWIP_ERR(lwip_close, lwip_fd);
		return ERR2PTR(rc);
	}

	return lwip_posix_socket_alloc(d->allocator, lwip_fd);
}

static void *
lwip_posix_socket_accept4(posix_sock *file,
			  struct sockaddr *restrict addr,
			  socklen_t *restrict addr_len, int flags)
{
	int listen_fd, new_fd;
	int rc;

	listen_fd = _lwip_getfd(file);
	UK_ASSERT(listen_fd >= 0);

	new_fd = LWIP_ERR(lwip_accept, listen_fd, addr, addr_len);
	if (unlikely(new_fd < 0)) {
		if (new_fd == -EAGAIN || new_fd == -EWOULDBLOCK)
			lwip_posix_socket_refresh_read(file);
		return ERR2PTR(new_fd);
	}

	rc = lwip_socket_apply_flags(new_fd, flags);
	if (unlikely(rc)) {
		(void)LWIP_ERR(lwip_close, new_fd);
		return ERR2PTR(rc);
	}

	return lwip_posix_socket_alloc(posix_sock_get_driver(file)->allocator,
				       new_fd);
}

static int
lwip_posix_socket_bind(posix_sock *file,
		       const struct sockaddr *addr,
		       socklen_t addr_len)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_bind, lwip_fd, addr, addr_len);
}

static int
lwip_posix_socket_shutdown(posix_sock *file, int how)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_shutdown, lwip_fd, how);
}

static int
lwip_posix_socket_getpeername(posix_sock *file,
			      struct sockaddr *restrict addr,
			      socklen_t *restrict addr_len)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_getpeername, lwip_fd, addr, addr_len);
}

static int
lwip_posix_socket_getsockname(posix_sock *file,
			      struct sockaddr *restrict addr,
			      socklen_t *restrict addr_len)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_getsockname, lwip_fd, addr, addr_len);
}

static int
lwip_posix_socket_getsockopt(posix_sock *file, int level,
			     int optname, void *restrict optval,
			     socklen_t *restrict optlen)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_getsockopt, lwip_fd, level, optname, optval,
			optlen);
}

#define LINUX_SOL_TCP 6
#define LINUX_TCP_FASTOPEN 23

static int
lwip_posix_socket_setsockopt(posix_sock *file, int level,
			     int optname, const void *optval, socklen_t optlen)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	if ((level == LINUX_SOL_TCP && optname == LINUX_TCP_FASTOPEN) ||
	    (level == SOL_IP && optname == IP_RECVERR)) {
		/* Ignore stuff that LWIP doesn't support */
		return 0;
	}
	return LWIP_ERR(lwip_setsockopt, lwip_fd, level, optname, optval,
			optlen);
}

static int
lwip_posix_socket_connect(posix_sock *file,
			  const struct sockaddr *addr, socklen_t addr_len)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_connect, lwip_fd, addr, addr_len);
}

static int
lwip_posix_socket_listen(posix_sock *file, int backlog)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_listen, lwip_fd, backlog);
}

static ssize_t
lwip_posix_socket_recvfrom(posix_sock *file, void *restrict buf,
			   size_t len, int flags, struct sockaddr *from,
			   socklen_t *restrict fromlen)
{
	int lwip_fd;
	ssize_t ret;

	flags = _lwip_ignore_noncrit_msgflags(flags);

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	ret = LWIP_ERR(lwip_recvfrom, lwip_fd, buf, len, flags, from, fromlen);

	if (ret == -EAGAIN || ret == -EWOULDBLOCK)
		lwip_posix_socket_refresh_read(file);

	return ret;
}

static ssize_t
lwip_posix_socket_recvmsg(posix_sock *file, struct msghdr *msg,
			  int flags)
{
	int lwip_fd;
	ssize_t ret;

	flags = _lwip_ignore_noncrit_msgflags(flags);

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	ret = LWIP_ERR(lwip_recvmsg, lwip_fd, msg, flags);

	if (ret == -EAGAIN || ret == -EWOULDBLOCK)
		lwip_posix_socket_refresh_read(file);

	return ret;
}

static ssize_t
lwip_posix_socket_sendmsg(posix_sock *file,
			  const struct msghdr *msg, int flags)
{
	unsigned int generation = lwip_write_generation(file);
	int lwip_fd;
	ssize_t ret;

	flags = _lwip_ignore_noncrit_msgflags(flags);

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);
	ret = LWIP_ERR(lwip_sendmsg, lwip_fd, msg, flags);
	if (ret == -EAGAIN || ret == -EWOULDBLOCK)
		lwip_refresh_write(file, generation);

	return ret;
}

static ssize_t
lwip_posix_socket_sendto(posix_sock *file, const void *buf,
			 size_t len, int flags,
			 const struct sockaddr *dest_addr,
			 socklen_t addrlen)
{
	unsigned int generation = lwip_write_generation(file);
	int lwip_fd;
	ssize_t ret;

	flags = _lwip_ignore_noncrit_msgflags(flags);

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	ret = LWIP_ERR(lwip_sendto, lwip_fd, buf, len, flags,
		       dest_addr, addrlen);
	if (ret == -EAGAIN || ret == -EWOULDBLOCK)
		lwip_refresh_write(file, generation);

	return ret;
}

static ssize_t
lwip_posix_socket_read(posix_sock *file, const struct iovec *iov,
		       size_t iovcnt)
{
	int lwip_fd;
	ssize_t ret;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	ret = LWIP_ERR(lwip_readv, lwip_fd, iov, iovcnt);

	if (ret == -EAGAIN || ret == -EWOULDBLOCK)
		lwip_posix_socket_refresh_read(file);

	return ret;
}

static ssize_t
lwip_posix_socket_write(posix_sock *file, const struct iovec *iov,
			size_t iovcnt)
{
	unsigned int generation = lwip_write_generation(file);
	int lwip_fd;
	ssize_t ret;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	ret = LWIP_ERR(lwip_writev, lwip_fd, iov, iovcnt);
	if (ret == -EAGAIN || ret == -EWOULDBLOCK)
		lwip_refresh_write(file, generation);

	return ret;
}

static int
lwip_posix_socket_close(posix_sock *file)
{
	SYS_ARCH_DECL_PROTECT(lev);
	struct lwip_posix_socket *state = posix_sock_get_data(file);
	struct uk_alloc *allocator = posix_sock_get_driver(file)->allocator;
	struct lwip_sock *sock;
	int queued;
	int ret;

	/* Disconnect the callback before releasing the lwIP descriptor. A
	 * queued notification holds only a weak reference, so it does not
	 * delay the final close. Take it off the queue and drop its reference.
	 */
	SYS_ARCH_PROTECT(lev);
	sock = lwip_socket_dbg_get_socket(state->fd);
	if (sock && sock->sock_data == file)
		sock->sock_data = NULL;
	queued = !uk_list_empty(&state->pending);
	if (queued)
		uk_list_del_init(&state->pending);
	posix_sock_set_data(file, NULL);
	SYS_ARCH_UNPROTECT(lev);

	ret = LWIP_ERR(lwip_close, state->fd);
	uk_free(allocator, state);
	if (queued)
		uk_file_release_weak(file);
	return ret;
}

static int
lwip_posix_socket_ioctl(posix_sock *file, int request, void *argp)
{
	int lwip_fd;

	lwip_fd = _lwip_getfd(file);
	UK_ASSERT(lwip_fd >= 0);

	return LWIP_ERR(lwip_ioctl, lwip_fd, request, argp);
}

#if LWIP_TCP
static bool
lwip_mailbox_has_data(struct netconn *conn, sys_mbox_t *mbox,
		      unsigned int blocked_flags)
{
	if (!sys_mbox_valid(mbox))
		return false;
#if LWIP_NETCONN_FULLDUPLEX
	blocked_flags |= NETCONN_FLAG_MBOXINVALID;
#endif /* LWIP_NETCONN_FULLDUPLEX */
	if (netconn_is_flag_set(conn, blocked_flags))
		return false;
	return !uk_mbox_is_empty(mbox->mbox);
}
#endif /* LWIP_TCP */

static unsigned int
get_lwip_socket_events(struct lwip_sock *sock)
{
	unsigned int events = 0;
	bool readable, writable;

	UK_ASSERT(sock);
	readable = sock->lastdata.pbuf || sock->rcvevent > 0;
	writable = sock->sendevent != 0;
#if LWIP_TCP
	if (NETCONNTYPE_GROUP(sock->conn->type) == NETCONN_TCP) {
		struct netconn *conn = sock->conn;
		unsigned int state = conn->tcp_poll_state;
		unsigned int invalid = 0;
		sys_mbox_t *mbox = &conn->recvmbox;

		if (state & NETCONN_TCP_POLL_READ_CLOSED)
			events |= EPOLLRDHUP;
		/* Both directions are shut, or the pcb is gone (err_tcp()
		 * leaves only READ_CLOSED): report a hang-up, as Linux does.
		 */
		if ((state & (NETCONN_TCP_POLL_READ_CLOSED |
			      NETCONN_TCP_POLL_WRITE_OPEN |
			      NETCONN_TCP_POLL_LISTEN)) ==
		    NETCONN_TCP_POLL_READ_CLOSED)
			events |= EPOLLHUP;
		if (state & NETCONN_TCP_POLL_LISTEN) {
			invalid = NETCONN_FLAG_MBOXCLOSED;
			mbox = &conn->acceptmbox;
			readable = false;
		} else {
			readable = sock->lastdata.pbuf || (events & EPOLLRDHUP);
		}
		if (!readable)
			readable = lwip_mailbox_has_data(conn, mbox, invalid);
		/* lwIP publishes its TCP send low-water state via sendevent. */
		writable = writable && (state & NETCONN_TCP_POLL_WRITE_OPEN);
	}
#endif /* LWIP_TCP */

	if (readable)
		events |= LWIP_READ_EVENTS;
	if (writable)
		events |= LWIP_WRITE_EVENTS;
	if (sock->errevent != 0)
		events |= EPOLLERR;

	return events;
}

static void lwip_posix_socket_refresh_read(const struct uk_file *file)
{
	struct lwip_posix_socket *state;
	struct lwip_sock *sock;

	SYS_ARCH_DECL_PROTECT(lev);
	SYS_ARCH_PROTECT(lev);
	state = posix_sock_get_data(file);
	sock = lwip_socket_dbg_get_socket(state->fd);
	if (!(get_lwip_socket_events(sock) & EPOLLIN)) {
		state->last_events &= ~LWIP_READ_EVENTS;
		state->pending_edges &= ~LWIP_READ_EVENTS;
	}
	SYS_ARCH_UNPROTECT(lev);
}

static void lwip_refresh_write(posix_sock *file, unsigned int generation)
{
	struct lwip_posix_socket *state = posix_sock_get_data(file);
	struct lwip_sock *sock;

	SYS_ARCH_DECL_PROTECT(lev);

	SYS_ARCH_PROTECT(lev);
	sock = lwip_socket_dbg_get_socket(state->fd);
	/* A SENDPLUS after the send started may have restored readiness. */
	if (NETCONNTYPE_GROUP(sock->conn->type) == NETCONN_TCP &&
	    generation == lwip_write_generation(file)) {
		netconn_set_flags(sock->conn, NETCONN_FLAG_CHECK_WRITESPACE);
		sock->sendevent = 0;
		state->last_events &= ~LWIP_WRITE_EVENTS;
		state->pending_edges &= ~LWIP_WRITE_EVENTS;
	}
	SYS_ARCH_UNPROTECT(lev);
}

static void lwip_posix_poll_worker(void *arg __unused)
{
	for (;;) {
		SYS_ARCH_DECL_PROTECT(lev);
		struct lwip_posix_socket *state;
		unsigned int levels, edges;
		posix_sock *file;

		uk_semaphore_down(&lwip_poll_available);
		SYS_ARCH_PROTECT(lev);
		/* close() may have dequeued the entry of this wakeup */
		if (uk_list_empty(&lwip_poll_pending)) {
			SYS_ARCH_UNPROTECT(lev);
			continue;
		}
		state = uk_list_first_entry(&lwip_poll_pending,
					    struct lwip_posix_socket, pending);
		uk_list_del_init(&state->pending);
		file = state->file;
		levels = state->last_events;
		edges = state->pending_edges;
		state->pending_edges = 0;
		SYS_ARCH_UNPROTECT(lev);

		posix_sock_event_notify(file, levels, edges);
		uk_file_release_weak(file);
	}
}

static int lwip_posix_poll_start(struct uk_init_ctx *ctx __unused)
{
	uk_semaphore_init(&lwip_poll_available, 0);
	if (!sys_thread_new("lwip-poll", lwip_posix_poll_worker, NULL, 0, 0))
		return -ENOMEM;
	return 0;
}

uk_lib_initcall(lwip_posix_poll_start, 0);

void
lwip_posix_socket_event_callback(struct lwip_sock *sock,
				 enum netconn_evt evt, u16_t len __unused)
{
	struct lwip_posix_socket *state;
	posix_sock *file = sock->sock_data;
	unsigned int events, edges;

	if (!file)
		return;
	state = posix_sock_get_data(file);
	if (evt == NETCONN_EVT_SENDPLUS)
		__atomic_add_fetch(&state->write_generation, 1,
				   __ATOMIC_RELAXED);
	events = get_lwip_socket_events(sock);
	edges = events & ~state->last_events;
	/* New TCP activity can be reportable while a level stays high. */
	switch (evt) {
	case NETCONN_EVT_RCVPLUS:
		edges |= events & (LWIP_READ_EVENTS | EPOLLRDHUP);
		break;
	case NETCONN_EVT_SENDPLUS:
		edges |= events & LWIP_WRITE_EVENTS;
		break;
	case NETCONN_EVT_ERROR:
		edges |= events & EPOLLERR;
		break;
	default:
		break;
	}
	state->last_events = events;
	/* Blocking waiters also need to see the current readiness level. */
	if (!edges && (!events || evt == NETCONN_EVT_RCVMINUS ||
		       evt == NETCONN_EVT_SENDMINUS))
		return;
	if (!uk_list_empty(&state->pending)) {
		state->pending_edges |= edges;
		return;
	}
	/* A weak reference keeps the file object valid for the poll worker
	 * without delaying the final close and the finalizers that run with
	 * it, e.g. the removal of the file from epoll sets.
	 */
	uk_file_acquire_weak(file);
	state->pending_edges = edges;
	uk_list_add_tail(&state->pending, &lwip_poll_pending);
	uk_semaphore_up_isr(&lwip_poll_available);
}

static unsigned int lwip_posix_socket_poll(posix_sock *file, unsigned int mask)
{
	SYS_ARCH_DECL_PROTECT(lev);
	struct lwip_posix_socket *state;
	struct lwip_sock *sock;
	unsigned int events = 0;

	SYS_ARCH_PROTECT(lev);
	state = posix_sock_get_data(file);
	if (state) {
		sock = lwip_socket_dbg_get_socket(state->fd);
		events = get_lwip_socket_events(sock);
	}
	SYS_ARCH_UNPROTECT(lev);
	return events & mask;
}

static void lwip_posix_socket_poll_setup(posix_sock *file)
{
	struct lwip_posix_socket *state = posix_sock_get_data(file);
	struct lwip_sock *sock;
	SYS_ARCH_DECL_PROTECT(lev);

	SYS_ARCH_PROTECT(lev);
	sock = lwip_socket_dbg_get_socket(state->fd);
	state->last_events = get_lwip_socket_events(sock);
	state->file = file;
	sock->sock_data = file;
	SYS_ARCH_UNPROTECT(lev);
}

static struct posix_socket_ops lwip_posix_socket_ops = {
	/* POSIX interfaces */
	.create		= lwip_posix_socket_create,
	.accept4	= lwip_posix_socket_accept4,
	.bind		= lwip_posix_socket_bind,
	.shutdown	= lwip_posix_socket_shutdown,
	.getpeername	= lwip_posix_socket_getpeername,
	.getsockname	= lwip_posix_socket_getsockname,
	.getsockopt	= lwip_posix_socket_getsockopt,
	.setsockopt	= lwip_posix_socket_setsockopt,
	.connect	= lwip_posix_socket_connect,
	.listen		= lwip_posix_socket_listen,
	.recvfrom	= lwip_posix_socket_recvfrom,
	.recvmsg	= lwip_posix_socket_recvmsg,
	.sendmsg	= lwip_posix_socket_sendmsg,
	.sendto		= lwip_posix_socket_sendto,
	/* vfscore ops */
	.read		= lwip_posix_socket_read,
	.write		= lwip_posix_socket_write,
	.close		= lwip_posix_socket_close,
	.ioctl		= lwip_posix_socket_ioctl,
	.poll		= lwip_posix_socket_poll,
	.poll_setup	= lwip_posix_socket_poll_setup,
};

#ifdef CONFIG_LWIP_IPV4
POSIX_SOCKET_FAMILY_REGISTER(AF_INET, &lwip_posix_socket_ops);
#endif /* CONFIG_LWIP_IPV4 */

#ifdef CONFIG_LWIP_IPV6
POSIX_SOCKET_FAMILY_REGISTER(AF_INET6, &lwip_posix_socket_ops);
#endif /* CONFIG_LWIP_IPV6 */
