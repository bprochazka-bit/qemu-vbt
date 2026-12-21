/*
 * vbt_qmedium — vbt-medium hub connection for QEMU device front ends
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The virtio-bluetooth-pci and usb-vbt devices both run the vbt_ll
 * controller core and both talk to a vbt-medium hub. This is the part they
 * share: the Unix socket, the hello message, framing in both directions,
 * reconnecting when the hub goes away, and the periodic core tick. Each
 * device only moves HCI packets between the core and its own transport.
 */

#ifndef VBT_QMEDIUM_H
#define VBT_QMEDIUM_H

#include "vbt.h"
#include "vbt_ll.h"

typedef struct VbtQMedium {
    /* Set by the device before vbt_qmedium_start(). */
    char          *path;
    char          *node_id;
    const char    *log_prefix;     /* "virtio-bt", "usb-vbt" */
    struct vbt_ll *ll;
    /* Called after every core tick, for transports that poll. */
    void         (*after_tick)(void *opaque);
    void          *opaque;

    /* Internal. */
    int            fd;
    bool           connected;
    uint8_t        rxbuf[VBT_RXBUF_SIZE];
    uint32_t       rxbuf_used;
    QEMUTimer     *tick_timer;
    QEMUTimer     *reconnect_timer;
    uint64_t       pdu_tx, pdu_rx;
} VbtQMedium;

/* Resolve the device address: bdaddr text if valid, else derived from
 * node_id (or "vbt-vm"). Writes wire (LSB-first) order. */
void vbt_qmedium_bdaddr(const char *bdaddr_str, const char *node_id,
                        uint8_t out[6]);

/* Start the tick timer and connect (retrying in the background). */
void vbt_qmedium_start(VbtQMedium *m);

/* Stop timers and close the socket. Safe to call twice. */
void vbt_qmedium_stop(VbtQMedium *m);

/* vbt_ll pdu_to_medium callback body: ctx must be the VbtQMedium. */
void vbt_qmedium_send(void *ctx, const struct vbt_frame_hdr *hdr,
                      const uint8_t *pdu, size_t pdu_len);

/*
 * Optional HCI trace in btsnoop format (datalink 1002, H4), readable by
 * `btmon -r` and Wireshark. Every packet crossing the device's host
 * transport is logged with its H4 type byte; from_host says direction.
 */
typedef struct VbtHciLog {
    FILE *f;
} VbtHciLog;

bool vbt_hcilog_open(VbtHciLog *l, const char *path, Error **errp);
void vbt_hcilog_write(VbtHciLog *l, bool from_host, const uint8_t *pkt,
                      size_t len);
void vbt_hcilog_close(VbtHciLog *l);

#endif /* VBT_QMEDIUM_H */
