/*
 * vbt_qmedium — vbt-medium hub connection for QEMU device front ends
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * See vbt_qmedium.h. Moved out of vbt_virtio.c so the USB front end can
 * share it; one change on the way: a failed write now reconnects too,
 * where the old code closed the socket and stayed disconnected.
 */

#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "qemu/log.h"
#include "qapi/error.h"

#include "vbt_qmedium.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>

#define MEDIUM_RECONNECT_MS  2000
#define TICK_MS              5

void vbt_qmedium_bdaddr(const char *bdaddr_str, const char *node_id,
                        uint8_t out[6])
{
    /* bdaddr= is written most-significant byte first; the controller core
     * wants wire (LSB-first) order. */
    if (vbt_addr_parse(bdaddr_str, out)) {
        return;
    }
    vbt_addr_derive((node_id && node_id[0]) ? node_id : "vbt-vm", out);
}

static void qm_drop(VbtQMedium *m)
{
    if (m->fd >= 0) {
        qemu_set_fd_handler(m->fd, NULL, NULL, NULL);
        close(m->fd);
    }
    m->fd = -1;
    m->connected = false;
    m->rxbuf_used = 0;
}

static void qm_schedule_reconnect(VbtQMedium *m)
{
    if (m->reconnect_timer) {
        timer_mod(m->reconnect_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + MEDIUM_RECONNECT_MS);
    }
}

void vbt_qmedium_send(void *ctx, const struct vbt_frame_hdr *hdr,
                      const uint8_t *pdu, size_t pdu_len)
{
    VbtQMedium *m = ctx;
    if (!m->connected || m->fd < 0 || pdu_len > VBT_MAX_PDU_SIZE) return;

    uint8_t wire[4 + VBT_MAX_MSG_SIZE];
    uint32_t msg = (uint32_t)VBT_HDR_SIZE + (uint32_t)pdu_len;
    uint32_t net = htonl(msg);
    memcpy(wire, &net, 4);
    memcpy(wire + 4, hdr, VBT_HDR_SIZE);
    memcpy(wire + 4 + VBT_HDR_SIZE, pdu, pdu_len);

    uint32_t total = 4 + msg, off = 0;
    while (off < total) {
        ssize_t n = write(m->fd, wire + off, total - off);
        if (n > 0) { off += (uint32_t)n; continue; }
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        qemu_log_mask(LOG_GUEST_ERROR, "%s: medium write failed\n",
                      m->log_prefix);
        qm_drop(m);
        qm_schedule_reconnect(m);
        return;
    }
    m->pdu_tx++;
}

static void qm_read(void *opaque)
{
    VbtQMedium *m = opaque;
    if (m->fd < 0) return;

    uint32_t used = m->rxbuf_used;
    if (used >= VBT_RXBUF_SIZE) { m->rxbuf_used = used = 0; }
    ssize_t n = read(m->fd, m->rxbuf + used, VBT_RXBUF_SIZE - used);
    if (n <= 0) {
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) return;
        qm_drop(m);
        qm_schedule_reconnect(m);
        return;
    }
    m->rxbuf_used = used + (uint32_t)n;

    while (m->rxbuf_used >= 4) {
        uint32_t net, msg;
        memcpy(&net, m->rxbuf, 4);
        msg = ntohl(net);
        if (msg > VBT_MAX_MSG_SIZE) { m->rxbuf_used = 0; break; }
        if (m->rxbuf_used < 4 + msg) break;

        if (msg >= VBT_HDR_SIZE) {
            struct vbt_frame_hdr hdr;
            memcpy(&hdr, m->rxbuf + 4, VBT_HDR_SIZE);
            if (hdr.magic == VBT_MAGIC) {
                uint32_t pdu_len = msg - (uint32_t)VBT_HDR_SIZE;
                if (pdu_len == hdr.pdu_len) {
                    vbt_ll_pdu_from_medium(m->ll, &hdr,
                                           m->rxbuf + 4 + VBT_HDR_SIZE,
                                           pdu_len);
                    m->pdu_rx++;
                }
            }
        }
        uint32_t consumed = 4 + msg;
        m->rxbuf_used -= consumed;
        if (m->rxbuf_used)
            memmove(m->rxbuf, m->rxbuf + consumed, m->rxbuf_used);
    }
}

static bool qm_try_connect(VbtQMedium *m)
{
    if (!m->path || m->path[0] == '\0') return false;
    if (m->connected) return true;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", m->path);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
        close(fd);
        return false;
    }
    m->fd = fd;
    m->connected = true;
    m->rxbuf_used = 0;
    qemu_set_fd_handler(fd, qm_read, NULL, m);

    /* Hello: [len][VBT_HELLO_MAGIC][node_id\0] */
    const char *nid = (m->node_id && m->node_id[0]) ? m->node_id : "vbt-vm";
    size_t idlen = strlen(nid) + 1;
    uint8_t hb[4 + 4 + 64];
    if (idlen > 64) idlen = 64;
    uint32_t payload = 4 + (uint32_t)idlen;
    uint32_t net = htonl(payload);
    uint32_t magic = VBT_HELLO_MAGIC;
    memcpy(hb, &net, 4);
    memcpy(hb + 4, &magic, 4);
    memcpy(hb + 8, nid, idlen);
    hb[8 + idlen - 1] = '\0';
    if (write(fd, hb, 4 + payload) < 0) { /* best effort */ }

    timer_del(m->reconnect_timer);
    qemu_log_mask(LOG_GUEST_ERROR, "%s: connected to medium %s (node_id=%s)\n",
                  m->log_prefix, m->path, nid);
    return true;
}

static void qm_reconnect_cb(void *opaque)
{
    VbtQMedium *m = opaque;
    if (m->connected) return;
    if (!qm_try_connect(m)) qm_schedule_reconnect(m);
}

static void qm_tick_cb(void *opaque)
{
    VbtQMedium *m = opaque;
    vbt_ll_tick(m->ll, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL));
    if (m->after_tick) m->after_tick(m->opaque);
    timer_mod(m->tick_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);
}

void vbt_qmedium_start(VbtQMedium *m)
{
    m->fd = -1;
    m->connected = false;
    m->rxbuf_used = 0;
    m->tick_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, qm_tick_cb, m);
    m->reconnect_timer = timer_new_ms(QEMU_CLOCK_REALTIME, qm_reconnect_cb, m);
    timer_mod(m->tick_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + TICK_MS);

    if (!qm_try_connect(m)) {
        qemu_log_mask(LOG_GUEST_ERROR, "%s: medium %s not available, retrying\n",
                      m->log_prefix, m->path ? m->path : "(none)");
        qm_schedule_reconnect(m);
    }
}

void vbt_qmedium_stop(VbtQMedium *m)
{
    if (m->tick_timer) {
        timer_del(m->tick_timer);
        timer_free(m->tick_timer);
        m->tick_timer = NULL;
    }
    if (m->reconnect_timer) {
        timer_del(m->reconnect_timer);
        timer_free(m->reconnect_timer);
        m->reconnect_timer = NULL;
    }
    qm_drop(m);
}

/* -------------------------------------------------------------------
 *  btsnoop HCI trace
 * ------------------------------------------------------------------- */
#define BTSNOOP_EPOCH_DELTA_US  0x00dcddb30f2f8000ULL   /* 0 AD -> 1970 */

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

bool vbt_hcilog_open(VbtHciLog *l, const char *path, Error **errp)
{
    l->f = NULL;
    if (!path || !path[0]) return true;
    l->f = fopen(path, "wb");
    if (!l->f) {
        error_setg_errno(errp, errno, "cannot open HCI log %s", path);
        return false;
    }
    static const uint8_t hdr[16] = { 'b', 't', 's', 'n', 'o', 'o', 'p', 0,
                                     0, 0, 0, 1,          /* version 1 */
                                     0, 0, 0x03, 0xea };  /* 1002: H4 */
    fwrite(hdr, 1, sizeof(hdr), l->f);
    fflush(l->f);
    return true;
}

void vbt_hcilog_write(VbtHciLog *l, bool from_host, const uint8_t *pkt,
                      size_t len)
{
    if (!l->f || len < 1) return;
    /* flags: bit 0 = received by the host, bit 1 = command or event. */
    uint32_t flags = from_host ? 0 : 1;
    if (pkt[0] == 0x01 || pkt[0] == 0x04) flags |= 2;
    uint64_t ts = (uint64_t)g_get_real_time() + BTSNOOP_EPOCH_DELTA_US;
    uint8_t rec[24];
    put_be32(rec, (uint32_t)len);
    put_be32(rec + 4, (uint32_t)len);
    put_be32(rec + 8, flags);
    put_be32(rec + 12, 0);
    put_be32(rec + 16, (uint32_t)(ts >> 32));
    put_be32(rec + 20, (uint32_t)ts);
    fwrite(rec, 1, sizeof(rec), l->f);
    fwrite(pkt, 1, len, l->f);
    fflush(l->f);
}

void vbt_hcilog_close(VbtHciLog *l)
{
    if (l->f) fclose(l->f);
    l->f = NULL;
}
