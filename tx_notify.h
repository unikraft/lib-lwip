/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef __LWIP_TX_NOTIFY_H__
#define __LWIP_TX_NOTIFY_H__

extern __thread int uknetdev_defer_notify;
void uknetdev_tx_flush_pending(void);

#endif /* __LWIP_TX_NOTIFY_H__ */
