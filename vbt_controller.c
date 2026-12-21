/*
 * vbt-controller — host BLE controller bridging Linux hci_vhci to the medium
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Attaches the portable BLE controller core (vbt_ll) to Linux's virtual
 * HCI driver (`/dev/vhci`, hci_vhci) on one side and the vbt-medium hub on
 * the other. The result is a new `hciN` that BlueZ drives exactly like a
 * real adapter — advertise, scan, pair, GATT — while its Link-Layer PDUs
 * ride the virtual medium alongside the QEMU vbt-virtio VMs.
 *
 * The same vbt_ll core powers the QEMU device model; only this transport
 * glue differs.
 *
 * With --h4-listen <path> it serves the controller as an H4 byte stream on
 * a unix socket instead (no /dev/vhci, no root): a userspace host stack
 * such as Bumble (`unix:<path>` transport) connects and drives it. One
 * host at a time; when it disconnects the controller is reset and the
 * next connection gets a fresh one.
 *
 * Usage:
 *   sudo modprobe hci_vhci
 *   sudo ./vbt-controller /tmp/vbt.sock --node-id host-a
 *   ./vbt-controller /tmp/vbt.sock --node-id watch --h4-listen /tmp/watch.h4
 */

#define _GNU_SOURCE   /* accept4 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <time.h>
#include <getopt.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <arpa/inet.h>

#include "vbt_ll.h"

/* hci_vhci packet-type indicators. */
#define HCI_VENDOR_PKT   0xff
#define HCI_PRIMARY      0x00   /* dev_type: BR/EDR + LE primary controller */

#define VHCI_PATH        "/dev/vhci"
#define MEDIUM_RECONNECT_MS 2000
#define TICK_MS          5

static volatile sig_atomic_t g_running = 1;
static void on_signal(int s) { (void)s; g_running = 0; }

struct ctx {
    int         vhci_fd;            /* the host: /dev/vhci, or the H4 client */
    int         listen_fd;          /* --h4-listen socket, else -1 */
    bool        h4;                 /* host side is an H4 byte stream */
    uint8_t     h4buf[4 + 5 + 65535];
    uint32_t    h4used;
    int         medium_fd;
    char        medium_path[108];   /* fits sockaddr_un.sun_path */
    char        node_id[64];
    bool        verbose;
    uint8_t     rxbuf[VBT_RXBUF_SIZE];
    uint32_t    rxused;
    struct vbt_ll *ll;
    uint64_t    tx_pdus, rx_pdus, hci_in, hci_out;
};

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool parse_addr(const char *s, uint8_t *out)
{
    return vbt_addr_parse(s, out);     /* as written -> wire order */
}

/* ---- vbt_ll callbacks ---- */
static void cb_hci_to_host(void *c, const uint8_t *pkt, size_t len)
{
    struct ctx *x = c;
    if (x->vhci_fd < 0) return;         /* H4 mode, no host connected */
    if (!x->h4) {
        ssize_t w = write(x->vhci_fd, pkt, len);
        if (w < 0 && x->verbose)
            fprintf(stderr, "vbt-controller: vhci write failed: %s\n",
                    strerror(errno));
        x->hci_out++;
        return;
    }
    /* A stream: write it all (the host reads promptly; it is local). */
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(x->vhci_fd, pkt + off, len - off);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) {
            struct pollfd p = { .fd = x->vhci_fd, .events = POLLOUT };
            if (poll(&p, 1, 1000) > 0) continue;
        }
        fprintf(stderr, "vbt-controller: H4 host write failed, dropping it\n");
        close(x->vhci_fd);
        x->vhci_fd = -1;
        return;
    }
    x->hci_out++;
}

static void cb_pdu_to_medium(void *c, const struct vbt_frame_hdr *hdr,
                             const uint8_t *pdu, size_t pdu_len)
{
    struct ctx *x = c;
    if (x->medium_fd < 0) return;
    uint8_t wire[4 + VBT_MAX_MSG_SIZE];
    uint32_t msg = (uint32_t)VBT_HDR_SIZE + (uint32_t)pdu_len;
    uint32_t net = htonl(msg);
    memcpy(wire, &net, 4);
    memcpy(wire + 4, hdr, VBT_HDR_SIZE);
    memcpy(wire + 4 + VBT_HDR_SIZE, pdu, pdu_len);
    uint32_t total = 4 + msg, off = 0;
    while (off < total) {
        ssize_t n = write(x->medium_fd, wire + off, total - off);
        if (n > 0) { off += (uint32_t)n; continue; }
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (x->verbose)
            fprintf(stderr, "vbt-controller: medium write failed\n");
        close(x->medium_fd);
        x->medium_fd = -1;
        return;
    }
    x->tx_pdus++;
}

/* ---- medium connection ---- */
static bool connect_medium(struct ctx *x)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", x->medium_path);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
        close(fd);
        return false;
    }
    /* Hello: [len][VBT_HELLO_MAGIC][node_id\0] */
    uint8_t hb[4 + 4 + 64];
    size_t idlen = strlen(x->node_id) + 1;
    uint32_t payload = 4 + (uint32_t)idlen;
    uint32_t net = htonl(payload);
    uint32_t magic = VBT_HELLO_MAGIC;
    memcpy(hb, &net, 4);
    memcpy(hb + 4, &magic, 4);
    memcpy(hb + 8, x->node_id, idlen);
    if (write(fd, hb, 4 + payload) < 0) { close(fd); return false; }
    x->medium_fd = fd;
    x->rxused = 0;
    fprintf(stderr, "vbt-controller: connected to medium %s (node_id=%s)\n",
            x->medium_path, x->node_id);
    return true;
}

static void medium_readable(struct ctx *x)
{
    uint32_t used = x->rxused;
    if (used >= sizeof(x->rxbuf)) used = 0;             /* defensive */
    size_t avail = sizeof(x->rxbuf) - used;
    ssize_t n = read(x->medium_fd, x->rxbuf + used, avail);
    if (n <= 0) {
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) return;
        fprintf(stderr, "vbt-controller: medium disconnected\n");
        close(x->medium_fd);
        x->medium_fd = -1;
        return;
    }
    x->rxused = used + (uint32_t)n;

    while (x->rxused >= 4) {
        uint32_t plen;
        memcpy(&plen, x->rxbuf, 4);
        plen = ntohl(plen);
        if (plen > VBT_MAX_MSG_SIZE) { x->rxused = 0; break; }
        if (x->rxused < 4 + plen) break;
        if (plen >= VBT_HDR_SIZE) {
            struct vbt_frame_hdr hdr;
            memcpy(&hdr, x->rxbuf + 4, VBT_HDR_SIZE);
            if (hdr.magic == VBT_MAGIC) {
                uint32_t pdu_len = plen - (uint32_t)VBT_HDR_SIZE;
                if (pdu_len == hdr.pdu_len)
                    vbt_ll_pdu_from_medium(x->ll, &hdr,
                                           x->rxbuf + 4 + VBT_HDR_SIZE, pdu_len);
                x->rx_pdus++;
            }
        }
        uint32_t total = 4 + plen;
        x->rxused -= total;
        if (x->rxused > 0) memmove(x->rxbuf, x->rxbuf + total, x->rxused);
    }
}

static void vhci_readable(struct ctx *x)
{
    uint8_t buf[VBT_MAX_MSG_SIZE];
    ssize_t n = read(x->vhci_fd, buf, sizeof(buf));
    if (n <= 0) {
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) return;
        fprintf(stderr, "vbt-controller: vhci closed\n");
        g_running = 0;
        return;
    }
    x->hci_in++;
    vbt_ll_hci_from_host(x->ll, buf, (size_t)n);
}

/* ---- H4 over a unix socket (--h4-listen) ---- */
static int h4_listen(const char *path)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    if (strlen(path) >= sizeof(a.sun_path)) {
        fprintf(stderr, "vbt-controller: --h4-listen path too long\n");
        return -1;
    }
    snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    unlink(path);                       /* a stale socket from a crash */
    mode_t old = umask(0117);           /* 0660: owner + group */
    int r = bind(fd, (struct sockaddr *)&a, sizeof(a));
    umask(old);
    if (r < 0 || listen(fd, 1) < 0) {
        fprintf(stderr, "vbt-controller: listen %s: %s\n", path,
                strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* The host went away: forget it, and reset the controller so the next
 * host finds it idle (no advertising, scanning or links left over). */
static void h4_drop(struct ctx *x, const char *why)
{
    fprintf(stderr, "vbt-controller: H4 host %s\n", why);
    if (x->vhci_fd >= 0) close(x->vhci_fd);
    x->vhci_fd = -1;
    x->h4used = 0;
    static const uint8_t reset[] = { 0x01, 0x03, 0x0c, 0x00 };
    vbt_ll_hci_from_host(x->ll, reset, sizeof(reset));
}

static void h4_accept(struct ctx *x)
{
    int fd = accept4(x->listen_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0) return;
    if (x->vhci_fd >= 0) {              /* one host at a time */
        close(fd);
        return;
    }
    x->vhci_fd = fd;
    x->h4used = 0;
    fprintf(stderr, "vbt-controller: H4 host connected\n");
}

/* Header length (type byte included) and payload length of the H4 packet
 * at buf, or 0 for "need more bytes"; -1 for a type a host never sends. */
static int h4_lengths(const uint8_t *b, uint32_t n, uint32_t *hdr, uint32_t *pl)
{
    if (n < 1) return 0;
    switch (b[0]) {
    case 0x01: *hdr = 4; if (n < 4) return 0; *pl = b[3]; return 1;      /* cmd */
    case 0x02: *hdr = 5; if (n < 5) return 0;                            /* ACL */
               *pl = (uint32_t)b[3] | (uint32_t)b[4] << 8; return 1;
    case 0x03: *hdr = 4; if (n < 4) return 0; *pl = b[3]; return 1;      /* SCO */
    case 0x05: *hdr = 5; if (n < 5) return 0;                            /* ISO */
               *pl = ((uint32_t)b[3] | (uint32_t)b[4] << 8) & 0x3fff; return 1;
    default:   return -1;
    }
}

static void h4_readable(struct ctx *x)
{
    ssize_t n = read(x->vhci_fd, x->h4buf + x->h4used,
                     sizeof(x->h4buf) - x->h4used);
    if (n == 0) { h4_drop(x, "disconnected"); return; }
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN) return;
        h4_drop(x, "read failed");
        return;
    }
    x->h4used += (uint32_t)n;
    for (;;) {
        uint32_t hdr = 0, pl = 0;
        int k = h4_lengths(x->h4buf, x->h4used, &hdr, &pl);
        if (k < 0) { h4_drop(x, "sent a bad packet type (stream out of sync)"); return; }
        if (k == 0 || x->h4used < hdr + pl) return;
        uint32_t total = hdr + pl;
        x->hci_in++;
        if (x->verbose)
            fprintf(stderr, "vbt-controller: H4 in type %u len %u\n",
                    x->h4buf[0], total);
        vbt_ll_hci_from_host(x->ll, x->h4buf, total);
        if (x->vhci_fd < 0) return;     /* dropped while handling it */
        x->h4used -= total;
        if (x->h4used) memmove(x->h4buf, x->h4buf + total, x->h4used);
    }
}

static void usage(const char *p)
{
    fprintf(stderr,
        "vbt-controller — host BLE controller (hci_vhci <-> vbt-medium)\n\n"
        "Usage: sudo %s <medium-socket> [options]\n\n"
        "  --node-id <id>    Node identity for the medium (default: vbt-host)\n"
        "  --bdaddr <addr>   Public device address (default: derived from id)\n"
        "  --vhci <path>     vhci device path (default: %s)\n"
        "  --h4-listen <path>  Serve H4 on a unix socket instead of vhci\n"
        "                    (for a userspace host such as Bumble; no root)\n"
        "  --bredr           Dual-mode (BR/EDR + LE) feature set\n"
        "  -v                Verbose logging\n"
        "  -h                Help\n\n"
        "For vhci, load hci_vhci first:  sudo modprobe hci_vhci\n",
        p, VHCI_PATH);
}

int main(int argc, char **argv)
{
    struct ctx x;
    memset(&x, 0, sizeof(x));
    x.vhci_fd = x.medium_fd = x.listen_fd = -1;
    const char *h4_path = NULL;
    bool bredr = false;
    snprintf(x.node_id, sizeof(x.node_id), "vbt-host");
    const char *vhci_path = VHCI_PATH;
    uint8_t bdaddr[6];
    bool bdaddr_set = false;

    static struct option lo[] = {
        { "node-id", required_argument, 0, 'n' },
        { "bdaddr",  required_argument, 0, 'b' },
        { "vhci",    required_argument, 0, 'V' },
        { "h4-listen", required_argument, 0, 'H' },
        { "bredr",   no_argument,       0, 'B' },
        { 0, 0, 0, 0 },
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "vh", lo, NULL)) != -1) {
        switch (opt) {
        case 'n': snprintf(x.node_id, sizeof(x.node_id), "%s", optarg); break;
        case 'b':
            if (!parse_addr(optarg, bdaddr)) {
                fprintf(stderr, "bad --bdaddr\n"); return 2;
            }
            bdaddr_set = true;
            break;
        case 'V': vhci_path = optarg; break;
        case 'H': h4_path = optarg; break;
        case 'B': bredr = true; break;
        case 'v': x.verbose = true; break;
        case 'h': default: usage(argv[0]); return opt == 'h' ? 0 : 2;
        }
    }
    if (optind >= argc) { usage(argv[0]); return 2; }
    snprintf(x.medium_path, sizeof(x.medium_path), "%s", argv[optind]);

    if (!bdaddr_set) {
        /* Derive a stable locally-administered address from the node id. */
        vbt_addr_derive(x.node_id, bdaddr);
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    struct vbt_ll_ops ops = { cb_hci_to_host, cb_pdu_to_medium, &x };
    x.ll = vbt_ll_new(&ops, bdaddr);
    if (!x.ll) { fprintf(stderr, "out of memory\n"); return 1; }
    if (bredr) vbt_ll_set_bredr(x.ll, true);
    char astr[24];
    vbt_addr_format(astr, sizeof(astr), bdaddr);

    if (h4_path) {
        x.h4 = true;
        x.listen_fd = h4_listen(h4_path);
        if (x.listen_fd < 0) return 1;
        fprintf(stderr, "vbt-controller: controller %s serving H4 on %s\n",
                astr, h4_path);
        goto run;
    }

    /* Open vhci and create the controller device. */
    x.vhci_fd = open(vhci_path, O_RDWR);
    if (x.vhci_fd < 0) {
        fprintf(stderr, "vbt-controller: open %s: %s\n"
                "  (is hci_vhci loaded? try: sudo modprobe hci_vhci)\n",
                vhci_path, strerror(errno));
        return 1;
    }
    uint8_t create[2] = { HCI_VENDOR_PKT, HCI_PRIMARY };
    if (write(x.vhci_fd, create, sizeof(create)) < 0) {
        fprintf(stderr, "vbt-controller: vhci create failed: %s\n",
                strerror(errno));
        return 1;
    }
    fprintf(stderr, "vbt-controller: created vhci controller %s\n", astr);

run:

    if (!connect_medium(&x))
        fprintf(stderr, "vbt-controller: medium %s not up yet, retrying...\n",
                x.medium_path);

    uint64_t last_tick = now_ms(), last_reconnect = 0;
    while (g_running) {
        struct pollfd pfds[2];
        int nf = 0;
        /* Row 0: the host, or (H4 mode, nobody connected) the listener. */
        bool listening = x.h4 && x.vhci_fd < 0;
        pfds[nf].fd = listening ? x.listen_fd : x.vhci_fd;
        pfds[nf].events = POLLIN; nf++;
        int medium_row = -1;
        if (x.medium_fd >= 0) {
            pfds[nf].fd = x.medium_fd; pfds[nf].events = POLLIN;
            medium_row = nf; nf++;
        }
        int r = poll(pfds, nf, TICK_MS);
        uint64_t t = now_ms();

        if (r > 0) {
            if (listening) {
                if (pfds[0].revents & POLLIN) h4_accept(&x);
            } else if (x.h4) {
                if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))
                    h4_readable(&x);
            } else {
                if (pfds[0].revents & (POLLERR | POLLHUP)) { g_running = 0; break; }
                if (pfds[0].revents & POLLIN) vhci_readable(&x);
            }
            if (medium_row >= 0 && (pfds[medium_row].revents & POLLIN))
                medium_readable(&x);
        }

        if (t - last_tick >= TICK_MS) {
            vbt_ll_tick(x.ll, t);
            last_tick = t;
        }
        if (x.medium_fd < 0 && t - last_reconnect >= MEDIUM_RECONNECT_MS) {
            last_reconnect = t;
            connect_medium(&x);
        }
    }

    if (x.ll && x.medium_fd >= 0)
        vbt_ll_power_off(x.ll);      /* peers hear our Classic links end */
    fprintf(stderr, "vbt-controller: shutting down "
            "(hci in=%llu out=%llu, medium tx=%llu rx=%llu)\n",
            (unsigned long long)x.hci_in, (unsigned long long)x.hci_out,
            (unsigned long long)x.tx_pdus, (unsigned long long)x.rx_pdus);
    if (x.vhci_fd >= 0) close(x.vhci_fd);
    if (x.listen_fd >= 0) { close(x.listen_fd); unlink(h4_path); }
    if (x.medium_fd >= 0) close(x.medium_fd);
    vbt_ll_free(x.ll);
    return 0;
}
