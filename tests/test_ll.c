/*
 * test_ll — unit/integration test for the BLE controller core (vbt_ll).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Wires two vbt_ll controller cores together through an in-process 2-node
 * "medium" (cross-delivery) and drives them via HCI exactly as a host
 * stack would, checking the emitted HCI events. This exercises the whole
 * controller path — advertising, scanning, connection setup, ACL data,
 * link-layer encryption, and disconnect — with no kernel, QEMU, or BlueZ.
 *
 * Build:  gcc -Wall -Wextra -O2 -o test-ll tests/test_ll.c vbt_ll.c
 * Run:    ./test-ll
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#include "../vbt_ll.h"

/* ---- captured HCI event stream per core ---- */
#define EVTQ 65536
struct core {
    struct vbt_ll *ll;
    struct core   *peer;
    uint8_t        evt[EVTQ];
    size_t         evt_len;
    const char    *name;
};

static int g_pass, g_fail;
static void check(int cond, const char *what)
{
    if (cond) { g_pass++; printf("  PASS: %s\n", what); }
    else      { g_fail++; printf("  FAIL: %s\n", what); }
}

static void on_hci(void *ctx, const uint8_t *pkt, size_t len)
{
    struct core *c = ctx;
    if (c->evt_len + len <= EVTQ) {
        memcpy(c->evt + c->evt_len, pkt, len);
        c->evt_len += len;
    }
}

static int g_medium_down;      /* drop every frame (a vanished peer) */
static int g_drop_le_empty;    /* drop LE empty PDUs (a peer predating them) */

static void on_pdu(void *ctx, const struct vbt_frame_hdr *hdr,
                   const uint8_t *pdu, size_t pdu_len)
{
    struct core *c = ctx;
    if (g_medium_down) return;
    if (g_drop_le_empty && hdr->ll_type == VBT_LL_DATA && pdu_len >= 2 &&
        (pdu[0] & 0x03) == 0x01 && pdu[1] == 0)
        return;
    /* 2-node medium: deliver straight to the peer. */
    vbt_ll_pdu_from_medium(c->peer->ll, hdr, pdu, pdu_len);
}

/* Walk the captured H4 event stream; return a pointer to the params of the
 * first event matching evt_code (and, for LE meta 0x3E, subevent), or NULL.
 * Sets *plen to the parameter length. */
static const uint8_t *find_evt(struct core *c, uint8_t evt_code,
                               int subevent, uint8_t *plen)
{
    size_t i = 0;
    while (i + 3 <= c->evt_len) {
        if (c->evt[i] == 0x02 && i + 5 <= c->evt_len) {   /* skip ACL */
            i += 5 + (c->evt[i + 3] | c->evt[i + 4] << 8);
            continue;
        }
        if (c->evt[i] != 0x04) break;           /* not an event packet */
        uint8_t code = c->evt[i + 1];
        uint8_t len = c->evt[i + 2];
        const uint8_t *params = c->evt + i + 3;
        if (i + 3 + len > c->evt_len) break;
        if (code == evt_code &&
            (subevent < 0 || (len >= 1 && params[0] == subevent))) {
            if (plen) *plen = len;
            return params;
        }
        i += 3 + len;
    }
    return NULL;
}

static void clear_evts(struct core *c) { c->evt_len = 0; }

/* ---- HCI command builders ---- */
static void cmd(struct core *c, uint16_t opcode, const uint8_t *p, uint8_t plen)
{
    uint8_t buf[260];
    buf[0] = 0x01;
    buf[1] = (uint8_t)(opcode & 0xff);
    buf[2] = (uint8_t)(opcode >> 8);
    buf[3] = plen;
    if (plen) memcpy(buf + 4, p, plen);
    vbt_ll_hci_from_host(c->ll, buf, 4 + plen);
}

static void acl(struct core *c, uint16_t handle, const uint8_t *l2, uint16_t n)
{
    uint8_t buf[512];
    uint16_t hf = (uint16_t)(handle | (0x0u << 12));   /* PB=00: first (host->ctrl) */
    buf[0] = 0x02;
    buf[1] = (uint8_t)(hf & 0xff);
    buf[2] = (uint8_t)(hf >> 8);
    buf[3] = (uint8_t)(n & 0xff);
    buf[4] = (uint8_t)(n >> 8);
    memcpy(buf + 5, l2, n);
    vbt_ll_hci_from_host(c->ll, buf, 5 + n);
}

/* Addresses are written MSB-first but carried LSB-first (HCI, air). */
static void test_addr_text(void)
{
    uint8_t a[6], d[6];
    char t[24];
    static const uint8_t wire[6] = { 0x74, 0xb3, 0xc6, 0x00, 0x54, 0x52 };
    check(vbt_addr_parse("52:54:00:c6:b3:74", a) && memcmp(a, wire, 6) == 0,
          "address text parses into wire (LSB-first) order");
    vbt_addr_format(t, sizeof(t), a);
    check(strcmp(t, "52:54:00:c6:b3:74") == 0,
          "wire-order address formats back as written");
    check(!vbt_addr_parse("52:54:00:c6:b3", a) &&
          !vbt_addr_parse("52:54:00:c6:b3:174", a) &&
          !vbt_addr_parse("52:54:00:c6:b3:74x", a),
          "malformed address text is rejected");
    vbt_addr_derive("vbt-vm", d);
    vbt_addr_format(t, sizeof(t), d);
    check(strncmp(t, "02:be:", 6) == 0,
          "derived address reads 02:be:..");
}

/* Return params of the Command Complete for opcode (num, op lo, op hi,
 * status, ...), or NULL. */
static const uint8_t *find_cc(struct core *c, uint16_t opcode, uint8_t *plen)
{
    size_t i = 0;
    while (i + 3 <= c->evt_len) {
        if (c->evt[i] == 0x02 && i + 5 <= c->evt_len) {   /* skip ACL */
            i += 5 + (c->evt[i + 3] | c->evt[i + 4] << 8);
            continue;
        }
        if (c->evt[i] != 0x04) break;
        uint8_t len = c->evt[i + 2];
        const uint8_t *q = c->evt + i + 3;
        if (c->evt[i + 1] == 0x0E && len >= 3 &&
            (q[1] | q[2] << 8) == opcode) {
            if (plen) *plen = len;
            return q;
        }
        i += 3 + len;
    }
    return NULL;
}

static void test_bredr(void)
{
    printf("[0] dual-mode (BR/EDR) personality\n");
    struct core D = { .name = "dual" };
    struct vbt_ll_ops ops = { on_hci, on_pdu, &D };
    uint8_t a[6] = { 1, 2, 3, 4, 5, 6 };
    uint8_t pl;
    const uint8_t *r;
    D.ll = vbt_ll_new(&ops, a);
    D.peer = &D;

    cmd(&D, 0x1003, NULL, 0);
    r = find_cc(&D, 0x1003, &pl);
    check(r && r[3] == 0 && r[8] == 0x60,
          "default is LE-only (features byte 4 = LE, no BR/EDR)");

    vbt_ll_set_bredr(D.ll, true);
    clear_evts(&D);
    cmd(&D, 0x0C03, NULL, 0);
    cmd(&D, 0x1003, NULL, 0);
    r = find_cc(&D, 0x1003, &pl);
    check(r && (r[8] & 0x60) == 0x40 && (r[4] & 0xa4) == 0xa4 && (r[11] & 0x80),
          "dual-mode features: BR/EDR + LE, encryption, role switch, sniff, ext features");
    cmd(&D, 0x1002, NULL, 0);
    r = find_cc(&D, 0x1002, &pl);
    check(r && pl == 3 + 65 && (r[4 + 7] == 0xff) && (r[4 + 14] & 0xe8) == 0xe8
          && (r[4 + 24] & 0x60) == 0x60,
          "supported commands list the Classic setup commands");
    cmd(&D, 0x1005, NULL, 0);
    r = find_cc(&D, 0x1005, &pl);
    check(r && (r[4] | r[5] << 8) == 1021 && r[6] == 64,
          "Read Buffer Size reports a Classic ACL/SCO buffer");

    uint8_t cod[3] = { 0x0c, 0x01, 0x1c }, name[248] = "nxtest-win";
    cmd(&D, 0x0C24, cod, 3);
    cmd(&D, 0x0C13, name, 248);
    uint8_t one = 1;
    cmd(&D, 0x0C56, &one, 1);
    clear_evts(&D);
    cmd(&D, 0x0C23, NULL, 0);
    cmd(&D, 0x0C14, NULL, 0);
    cmd(&D, 0x1004, &one, 1);
    r = find_cc(&D, 0x0C23, &pl);
    check(r && r[3] == 0 && !memcmp(r + 4, cod, 3), "class of device round-trips");
    r = find_cc(&D, 0x0C14, &pl);
    check(r && pl == 3 + 249 && !strcmp((const char *)r + 4, "nxtest-win"),
          "local name round-trips");
    r = find_cc(&D, 0x1004, &pl);
    check(r && r[4] == 1 && r[5] == 1 && (r[6] & 0x01),
          "extended features page 1 reflects the host's SSP setting");
    cmd(&D, 0x0C0D, (const uint8_t[]){ 0,0,0,0,0,0, 1 }, 7);
    r = find_cc(&D, 0x0C0D, &pl);
    check(r && pl == 3 + 5 && r[3] == 0, "Read Stored Link Key gives a full reply");

    clear_evts(&D);
    cmd(&D, 0x0C35, (const uint8_t[]){ 1, 0x40, 0, 1, 0 }, 5);
    check(D.evt_len == 0, "Host Number Of Completed Packets gets no reply");

    vbt_ll_tick(D.ll, 1000);
    clear_evts(&D);
    cmd(&D, 0x0401, (const uint8_t[]){ 0x33, 0x8b, 0x9e, 0x08, 0 }, 5);
    check(find_evt(&D, 0x0F, -1, &pl) != NULL, "Inquiry -> Command Status");
    vbt_ll_tick(D.ll, 1000 + 5000);
    check(!find_evt(&D, 0x01, -1, &pl), "inquiry still running at 5 s");
    vbt_ll_tick(D.ll, 1000 + 5200);
    r = find_evt(&D, 0x01, -1, &pl);
    check(r && r[0] == 0, "inquiry completes (no devices) within ~5 s");

    clear_evts(&D);
    uint8_t cc[13] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x18, 0xcc };
    cmd(&D, 0x0405, cc, 13);
    vbt_ll_tick(D.ll, 6200 + 4800);   /* paged at 6200; 5.12 s timeout */
    check(!find_evt(&D, 0x03, -1, &pl), "page still pending before the timeout");
    vbt_ll_tick(D.ll, 6200 + 5200);
    r = find_evt(&D, 0x03, -1, &pl);
    check(r && pl == 11 && r[0] == 0x04 && !memcmp(r + 3, cc, 6),
          "Create Connection ends in Page Timeout for the paged address");
    clear_evts(&D);
    cmd(&D, 0x2015, (const uint8_t[]){ 0x40, 0x00 }, 2);
    r = find_cc(&D, 0x2015, &pl);
    check(r && pl == 3 + 8 && r[3] == 0x02,
          "LE Read Channel Map answers (unknown handle -> 0x02, full length)");
    vbt_ll_free(D.ll);
}

/* The n-th ACL packet a core handed its host (H4, type byte included). */
static const uint8_t *find_acl(struct core *c, int nth, uint16_t *len)
{
    size_t i = 0;
    while (i + 3 <= c->evt_len) {
        if (c->evt[i] == 0x02) {
            uint16_t l = (uint16_t)(c->evt[i + 3] | c->evt[i + 4] << 8);
            if (nth-- == 0) { *len = l; return c->evt + i; }
            i += 5 + l;
        } else {
            i += 3 + c->evt[i + 2];
        }
    }
    return NULL;
}

static int count_evt(struct core *c, uint8_t code)
{
    size_t i = 0;
    int k = 0;
    while (i + 3 <= c->evt_len) {
        if (c->evt[i] == 0x02) { i += 5 + (c->evt[i + 3] | c->evt[i + 4] << 8); continue; }
        if (c->evt[i + 1] == code) k++;
        i += 3 + c->evt[i + 2];
    }
    return k;
}

static uint32_t get32le(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

/* Address-only reply commands: bdaddr + extra parameter bytes. */
static void cmd_addr(struct core *c, uint16_t op, const uint8_t *addr,
                     const uint8_t *extra, uint8_t n)
{
    uint8_t b[64];
    memcpy(b, addr, 6);
    if (n) memcpy(b + 6, extra, n);
    cmd(c, op, b, (uint8_t)(6 + n));
}

static void classic_setup(struct core *c, uint8_t ssp, const char *name,
                          const uint8_t cod[3])
{
    uint8_t nm[248] = { 0 };
    strncpy((char *)nm, name, 247);
    vbt_ll_set_bredr(c->ll, true);
    cmd(c, 0x0C03, NULL, 0);
    cmd(c, 0x0C13, nm, 248);
    cmd(c, 0x0C24, cod, 3);
    cmd(c, 0x0C56, &ssp, 1);
    uint8_t scan = 0x03;                      /* inquiry + page scan */
    cmd(c, 0x0C1A, &scan, 1);
    clear_evts(c);
}

/* Page B from A and let B's host accept; returns A's and B's handles. */
static bool classic_connect(struct core *A, struct core *B, const uint8_t *b_addr,
                            uint16_t *ha, uint16_t *hb)
{
    uint8_t pl, cc[13] = { 0 };
    memcpy(cc, b_addr, 6);
    cc[12] = 1;                               /* allow role switch */
    clear_evts(A); clear_evts(B);
    cmd(A, 0x0405, cc, 13);
    const uint8_t *r = find_evt(B, 0x04, -1, &pl);
    if (!r) return false;
    uint8_t acc[7];
    memcpy(acc, r, 6);
    acc[6] = 0x01;                            /* stay peripheral */
    cmd(B, 0x0409, acc, 7);
    const uint8_t *ea = find_evt(A, 0x03, -1, &pl);
    const uint8_t *eb = find_evt(B, 0x03, -1, &pl);
    if (!ea || !eb || ea[0] || eb[0]) return false;
    *ha = (uint16_t)(ea[1] | ea[2] << 8);
    *hb = (uint16_t)(eb[1] | eb[2] << 8);
    return true;
}

/* SSP from A's Authentication Requested to the end; io = IO capability.
 * passkey_ok: what A's host types (for passkey entry), 1 = the right one. */
static void classic_ssp(struct core *A, struct core *B, uint16_t ha,
                        const uint8_t *a_addr, const uint8_t *b_addr,
                        uint8_t io_a, uint8_t io_b, int passkey_ok)
{
    uint8_t pl, h2[2] = { (uint8_t)ha, (uint8_t)(ha >> 8) };
    clear_evts(A); clear_evts(B);
    cmd(A, 0x0411, h2, 2);
    cmd_addr(A, 0x040C, b_addr, NULL, 0);            /* no key: pair */
    uint8_t ioa[3] = { io_a, 0, 0x03 }, iob[3] = { io_b, 0, 0x02 };
    cmd_addr(A, 0x042B, b_addr, ioa, 3);
    cmd_addr(B, 0x042B, a_addr, iob, 3);
    const uint8_t *ua = find_evt(A, 0x33, -1, &pl), *ub = find_evt(B, 0x33, -1, &pl);
    if (ua && ub) {
        cmd_addr(A, 0x042C, b_addr, NULL, 0);
        cmd_addr(B, 0x042C, a_addr, NULL, 0);
        return;
    }
    const uint8_t *nb = find_evt(B, 0x3B, -1, &pl);   /* B displays */
    if (find_evt(A, 0x34, -1, &pl) && nb) {
        uint32_t v = get32le(nb + 6) + (passkey_ok ? 0 : 1);
        uint8_t pk[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
        cmd_addr(A, 0x042E, b_addr, pk, 4);
    }
}

static void test_classic(void)
{
    printf("[7] Classic between two dual-mode controllers\n");
    uint8_t a_addr[6] = { 0x0a, 0, 0, 0, 0xbe, 0x02 };
    uint8_t b_addr[6] = { 0x0b, 0, 0, 0, 0xbe, 0x02 };
    struct core A = { .name = "pc" }, B = { .name = "speaker" };
    struct vbt_ll_ops oa = { on_hci, on_pdu, &A }, ob = { on_hci, on_pdu, &B };
    A.ll = vbt_ll_new(&oa, a_addr);
    B.ll = vbt_ll_new(&ob, b_addr);
    A.peer = &B; B.peer = &A;
    uint8_t pl, one = 1, two = 2;
    const uint8_t *r;
    const uint8_t cod_pc[3] = { 0x0c, 0x01, 0x1c }, cod_spk[3] = { 0x14, 0x04, 0x24 };
    classic_setup(&A, 1, "nxtest-pc", cod_pc);
    classic_setup(&B, 1, "BT Speaker", cod_spk);
    uint8_t eir[241] = { 0, 11, 0x09, 'B','T',' ','S','p','e','a','k','e','r' };
    cmd(&B, 0x0C52, eir, 241);

    /* Inquiry: extended results carry B's class and EIR. */
    cmd(&A, 0x0C45, &two, 1);
    clear_evts(&A);
    vbt_ll_tick(A.ll, 1000); vbt_ll_tick(B.ll, 1000);
    cmd(&A, 0x0401, (const uint8_t[]){ 0x33, 0x8b, 0x9e, 0x08, 0 }, 5);
    r = find_evt(&A, 0x2F, -1, &pl);
    check(r && pl == 255 && !memcmp(r + 1, b_addr, 6) && !memcmp(r + 9, cod_spk, 3)
          && r[15 + 1] == 0x09 && !memcmp(r + 15 + 2, "BT Speaker", 10),
          "inquiry finds the speaker: Extended Inquiry Result with class and EIR name");
    vbt_ll_tick(A.ll, 1000 + 1300);
    check(count_evt(&A, 0x2F) == 1, "a device answers once per inquiry");
    vbt_ll_tick(A.ll, 1000 + 5200);
    check(find_evt(&A, 0x01, -1, &pl) != NULL, "inquiry completes");
    cmd(&A, 0x0C45, &one, 1);
    clear_evts(&A);
    cmd(&A, 0x0401, (const uint8_t[]){ 0x33, 0x8b, 0x9e, 0x08, 1 }, 5);
    r = find_evt(&A, 0x22, -1, &pl);
    check(r && (int8_t)r[14] == VBT_DEFAULT_RSSI && find_evt(&A, 0x01, -1, &pl),
          "inquiry mode 1: Inquiry Result with RSSI; Num_Responses 1 ends it");
    uint8_t iscan = 0x02;
    cmd(&B, 0x0C1A, &iscan, 1);
    clear_evts(&A);
    cmd(&A, 0x0401, (const uint8_t[]){ 0x33, 0x8b, 0x9e, 0x01, 0 }, 5);
    check(!find_evt(&A, 0x22, -1, &pl), "a device not inquiry-scanning stays hidden");
    vbt_ll_tick(A.ll, 10000);
    cmd(&B, 0x0C1A, (const uint8_t[]){ 3 }, 1);

    /* Remote name. */
    clear_evts(&A);
    cmd(&A, 0x0419, (const uint8_t[]){ 0x0b, 0, 0, 0, 0xbe, 0x02, 1, 0, 0, 0 }, 10);
    r = find_evt(&A, 0x07, -1, &pl);
    check(r && r[0] == 0 && !memcmp(r + 1, b_addr, 6) && !strcmp((const char *)r + 7, "BT Speaker"),
          "Remote Name Request returns the speaker's name");
    r = find_evt(&A, 0x3D, -1, &pl);
    check(r && (r[6] & 0x01), "... after Remote Host Supported Features (SSP)");

    /* Page, accept. */
    uint16_t ha = 0, hb = 0;
    check(classic_connect(&A, &B, b_addr, &ha, &hb), "page + accept: Connection Complete on both sides");
    r = find_evt(&B, 0x04, -1, &pl);
    check(r && !memcmp(r, a_addr, 6) && !memcmp(r + 6, cod_pc, 3) && r[9] == 1,
          "the speaker's host saw Connection Request with the PC's class");
    clear_evts(&A);
    uint8_t h2[3] = { (uint8_t)ha, (uint8_t)(ha >> 8), 1 };
    cmd(&A, 0x041C, h2, 3);
    r = find_evt(&A, 0x23, -1, &pl);
    check(r && r[0] == 0 && r[3] == 1 && (r[5] & 0x01), "remote extended features page 1 shows the peer's SSP");
    cmd(&A, 0x0809, h2, 2);
    r = find_cc(&A, 0x0809, &pl);
    check(r && r[3] == 0 && r[6] == 0, "the pager is central");

    /* ACL: 800 bytes arrive as start + continuation. */
    uint8_t big[800];
    for (int i = 0; i < 800; i++) big[i] = (uint8_t)i;
    uint8_t pkt[5 + 800] = { 0x02, (uint8_t)ha, (uint8_t)((ha >> 8) | 0x20), 0x20, 0x03 };
    memcpy(pkt + 5, big, 800);
    clear_evts(&A); clear_evts(&B);
    vbt_ll_hci_from_host(A.ll, pkt, sizeof(pkt));
    uint16_t l0 = 0, l1 = 0;
    const uint8_t *p0 = find_acl(&B, 0, &l0), *p1 = find_acl(&B, 1, &l1);
    check(p0 && p1 && l0 + l1 == 800 && (p0[2] >> 4) == 0x2 && (p1[2] >> 4) == 0x1 &&
          ((p0[1] | p0[2] << 8) & 0x0fff) == hb && !memcmp(p0 + 5, big, l0) &&
          !memcmp(p1 + 5, big + l0, l1),
          "800-byte ACL packet arrives whole, as start + continuation fragments");
    check(find_evt(&A, 0x13, -1, &pl) != NULL, "sender gets Number Of Completed Packets");

    /* SSP, Just Works (DisplayYesNo vs NoInputNoOutput). */
    classic_ssp(&A, &B, ha, a_addr, b_addr, 1, 3, 1);
    const uint8_t *ka = find_evt(&A, 0x18, -1, &pl), *kb = find_evt(&B, 0x18, -1, &pl);
    r = find_evt(&B, 0x32, -1, &pl);
    check(r && r[6] == 1, "the speaker's host learns the PC's IO capability");
    check(find_evt(&A, 0x36, -1, &pl) && find_evt(&A, 0x36, -1, &pl)[0] == 0 &&
          find_evt(&B, 0x36, -1, &pl)[0] == 0, "Simple Pairing Complete (success) on both");
    check(ka && kb && !memcmp(ka + 6, kb + 6, 16) && ka[22] == 4,
          "both hosts get the same link key, type unauthenticated P-192");
    r = find_evt(&A, 0x06, -1, &pl);
    check(r && r[0] == 0 && !find_evt(&B, 0x06, -1, &pl),
          "Authentication Complete only for the host that asked");
    uint8_t key[16];
    memcpy(key, ka + 6, 16);

    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0413, h2, 3);
    r = find_evt(&A, 0x08, -1, &pl);
    const uint8_t *rb = find_evt(&B, 0x08, -1, &pl);
    check(r && rb && r[0] == 0 && r[3] == 1 && rb[0] == 0 && rb[3] == 1,
          "Set Connection Encryption: Encryption Change (on) on both sides");

    /* Role switch. */
    clear_evts(&A); clear_evts(&B);
    uint8_t sw[7];
    memcpy(sw, a_addr, 6); sw[6] = 0x00;          /* B asks to be central */
    cmd(&B, 0x080B, sw, 7);
    r = find_evt(&A, 0x12, -1, &pl);
    rb = find_evt(&B, 0x12, -1, &pl);
    check(r && rb && r[7] == 1 && rb[7] == 0, "Switch Role: Role Change on both sides");

    /* Detach; reconnect and authenticate with the stored key. */
    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0406, (const uint8_t[]){ (uint8_t)ha, (uint8_t)(ha >> 8), 0x13 }, 3);
    r = find_evt(&B, 0x05, -1, &pl);
    check(r && r[3] == 0x13 && find_evt(&A, 0x05, -1, &pl), "Disconnect: both sides see it, with the reason");
    check(classic_connect(&A, &B, b_addr, &ha, &hb), "reconnect");
    h2[0] = (uint8_t)ha; h2[1] = (uint8_t)(ha >> 8);
    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0411, h2, 2);
    cmd_addr(&A, 0x040B, b_addr, key, 16);
    check(find_evt(&B, 0x17, -1, &pl) != NULL, "the challenged side asks its host for the key");
    cmd_addr(&B, 0x040B, a_addr, key, 16);
    r = find_evt(&A, 0x06, -1, &pl);
    check(r && r[0] == 0 && !find_evt(&A, 0x31, -1, &pl), "same key: authenticated without pairing");
    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0411, h2, 2);
    cmd_addr(&A, 0x040B, b_addr, key, 16);
    uint8_t bad[16];
    memcpy(bad, key, 16); bad[0] ^= 1;
    cmd_addr(&B, 0x040B, a_addr, bad, 16);
    r = find_evt(&A, 0x06, -1, &pl);
    check(r && r[0] == 0x05, "different keys: Authentication Failure");
    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0411, h2, 2);
    cmd_addr(&A, 0x040B, b_addr, key, 16);
    cmd_addr(&B, 0x040C, a_addr, NULL, 0);
    r = find_evt(&A, 0x06, -1, &pl);
    check(r && r[0] == 0x06, "peer has no key: PIN or Key Missing");

    /* Passkey entry: PC types what the speaker displays. */
    classic_ssp(&A, &B, ha, a_addr, b_addr, 2, 0, 1);
    ka = find_evt(&A, 0x18, -1, &pl);
    r = find_evt(&A, 0x06, -1, &pl);
    check(find_evt(&B, 0x3B, -1, &pl) && ka && ka[22] == 5 && r && r[0] == 0,
          "passkey entry: right passkey pairs, authenticated key");
    classic_ssp(&A, &B, ha, a_addr, b_addr, 2, 0, 0);
    r = find_evt(&A, 0x06, -1, &pl);
    check(r && r[0] == 0x05 && !find_evt(&A, 0x18, -1, &pl) && find_evt(&B, 0x36, -1, &pl)[0] == 0x05,
          "wrong passkey: pairing fails on both sides, no key");

    /* Numeric comparison, rejected on the speaker side. */
    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0411, h2, 2);
    cmd_addr(&A, 0x040C, b_addr, NULL, 0);
    cmd_addr(&A, 0x042B, b_addr, (const uint8_t[]){ 1, 0, 3 }, 3);
    cmd_addr(&B, 0x042B, a_addr, (const uint8_t[]){ 1, 0, 3 }, 3);
    const uint8_t *ua = find_evt(&A, 0x33, -1, &pl), *ub = find_evt(&B, 0x33, -1, &pl);
    check(ua && ub && get32le(ua + 6) == get32le(ub + 6) && get32le(ua + 6) < 1000000,
          "numeric comparison: both hosts show the same 6-digit value");
    cmd_addr(&A, 0x042C, b_addr, NULL, 0);
    cmd_addr(&B, 0x042D, a_addr, NULL, 0);
    r = find_evt(&A, 0x06, -1, &pl);
    check(r && r[0] == 0x05, "one side says no: Authentication Failure");

    /* Legacy PIN pairing (SSP off on the speaker). */
    cmd(&A, 0x0406, (const uint8_t[]){ (uint8_t)ha, (uint8_t)(ha >> 8), 0x13 }, 3);
    uint8_t zero = 0;
    cmd(&B, 0x0C56, &zero, 1);
    check(classic_connect(&A, &B, b_addr, &ha, &hb), "connect to a legacy (no SSP) device");
    h2[0] = (uint8_t)ha; h2[1] = (uint8_t)(ha >> 8);
    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0411, h2, 2);
    cmd_addr(&A, 0x040C, b_addr, NULL, 0);
    check(find_evt(&A, 0x16, -1, &pl) && !find_evt(&A, 0x31, -1, &pl),
          "legacy device: PIN Code Request instead of IO capabilities");
    uint8_t pin[17] = { 4, '0', '0', '0', '0' };
    cmd_addr(&A, 0x040D, b_addr, pin, 17);
    check(find_evt(&B, 0x16, -1, &pl) != NULL, "the other host is asked for the PIN too");
    cmd_addr(&B, 0x040D, a_addr, pin, 17);
    ka = find_evt(&A, 0x18, -1, &pl); kb = find_evt(&B, 0x18, -1, &pl);
    r = find_evt(&A, 0x06, -1, &pl);
    check(ka && kb && !memcmp(ka + 6, kb + 6, 16) && ka[22] == 0 && r && r[0] == 0,
          "same PIN: combination key on both, authenticated");

    /* Reject; page scan off; accept timeout. */
    cmd(&A, 0x0406, (const uint8_t[]){ (uint8_t)ha, (uint8_t)(ha >> 8), 0x13 }, 3);
    clear_evts(&A); clear_evts(&B);
    uint8_t cc[13] = { 0 };
    memcpy(cc, b_addr, 6);
    cmd(&A, 0x0405, cc, 13);
    uint8_t rej[7];
    memcpy(rej, a_addr, 6); rej[6] = 0x0f;
    cmd(&B, 0x040A, rej, 7);
    r = find_evt(&A, 0x03, -1, &pl);
    check(r && r[0] == 0x0f && find_evt(&B, 0x03, -1, &pl)[0] == 0x0f,
          "Reject Connection Request: both get Connection Complete with the reason");
    clear_evts(&A); clear_evts(&B);
    vbt_ll_tick(A.ll, 20000); vbt_ll_tick(B.ll, 20000);
    cmd(&A, 0x0405, cc, 13);
    vbt_ll_tick(B.ll, 26000); vbt_ll_tick(A.ll, 26000);
    r = find_evt(&A, 0x03, -1, &pl);
    check(r && r[0] == 0x10 && find_evt(&B, 0x03, -1, &pl)[0] == 0x10,
          "host never answers: Connection Accept Timeout on both");
    cmd(&B, 0x0C1A, &zero, 1);
    clear_evts(&A); clear_evts(&B);
    cmd(&A, 0x0405, cc, 13);
    check(!find_evt(&B, 0x04, -1, &pl), "page scan off: no Connection Request");
    vbt_ll_tick(A.ll, 32000);
    r = find_evt(&A, 0x03, -1, &pl);
    check(r && r[0] == 0x04, "... and the pager gets Page Timeout");

    /* Supervision: keepalives hold an idle link; silence ends it. */
    cmd(&B, 0x0C1A, (const uint8_t[]){ 3 }, 1);
    check(classic_connect(&A, &B, b_addr, &ha, &hb), "connect for the supervision test");
    clear_evts(&A); clear_evts(&B);
    uint64_t t = 40000;
    for (; t <= 70000; t += 250) { vbt_ll_tick(A.ll, t); vbt_ll_tick(B.ll, t); }
    check(!find_evt(&A, 0x05, -1, &pl) && !find_evt(&B, 0x05, -1, &pl),
          "an idle link stays up for 30 s (keepalives)");
    g_medium_down = 1;
    for (; t <= 70000 + 19000; t += 250) { vbt_ll_tick(A.ll, t); vbt_ll_tick(B.ll, t); }
    check(!find_evt(&A, 0x05, -1, &pl), "... and survives 19 s of silence");
    for (; t <= 70000 + 21000; t += 250) { vbt_ll_tick(A.ll, t); vbt_ll_tick(B.ll, t); }
    r = find_evt(&A, 0x05, -1, &pl);
    rb = find_evt(&B, 0x05, -1, &pl);
    check(r && rb && r[3] == 0x08 && rb[3] == 0x08,
          "no frames for the 20 s supervision timeout: Connection Timeout on both");
    g_medium_down = 0;
    check(classic_connect(&A, &B, b_addr, &ha, &hb), "connect again");
    clear_evts(&B);
    vbt_ll_power_off(A.ll);
    r = find_evt(&B, 0x05, -1, &pl);
    check(r && r[3] == 0x15, "the PC's radio goes off: the speaker hears Power Off");

    /* An LE-only controller ignores Classic traffic. */
    vbt_ll_set_bredr(B.ll, false);
    cmd(&B, 0x0C1A, (const uint8_t[]){ 3 }, 1);
    clear_evts(&B);
    cmd(&A, 0x0405, cc, 13);
    check(B.evt_len == 0 || !find_evt(&B, 0x04, -1, &pl), "LE-only controller ignores pages");
    vbt_ll_free(A.ll);
    vbt_ll_free(B.ll);
}

/* Advertise on P, connect from C asking for supervision timeout sto
 * (10 ms units); time t. Returns false unless both sides connected. */
static bool le_connect(struct core *P, struct core *C, const uint8_t *addr_p,
                       uint16_t sto, uint64_t t, uint16_t *hc, uint16_t *hp)
{
    uint8_t pl, en1 = 1;
    uint8_t advp[15] = { 0xa0,0x00, 0xa0,0x00, 0x00, 0x00, 0x00, 0,0,0,0,0,0, 0x07, 0x00 };
    cmd(P, 0x2006, advp, sizeof(advp));
    cmd(P, 0x200A, &en1, 1);
    uint8_t cc[25] = { 0x10, 0, 0x10, 0, 0, 0 };
    memcpy(cc + 6, addr_p, 6);
    cc[13] = 0x18; cc[15] = 0x28;
    cc[19] = (uint8_t)sto; cc[20] = (uint8_t)(sto >> 8);
    clear_evts(P); clear_evts(C);
    vbt_ll_tick(C->ll, t);
    cmd(C, 0x200D, cc, sizeof(cc));
    vbt_ll_tick(P->ll, t);                       /* beacon; C connects */
    const uint8_t *a = find_evt(C, 0x3E, 0x01, &pl), *b = find_evt(P, 0x3E, 0x01, &pl);
    if (!a || !b || a[1] || b[1]) return false;
    *hc = (uint16_t)(a[2] | a[3] << 8);
    *hp = (uint16_t)(b[2] | b[3] << 8);
    return true;
}

static uint64_t run_both(struct core *A, struct core *B, uint64_t from, uint64_t to)
{
    for (; from <= to; from += 50) { vbt_ll_tick(A->ll, from); vbt_ll_tick(B->ll, from); }
    return from;
}

static void test_le_supervision(void)
{
    printf("[8] LE link supervision\n");
    uint8_t addr_p[6] = { 0x0c, 0, 0, 0, 0xbe, 0x02 }, addr_c[6] = { 0x0d, 0, 0, 0, 0xbe, 0x02 };
    struct core P = { .name = "sensor" }, C = { .name = "phone" };
    struct vbt_ll_ops op = { on_hci, on_pdu, &P }, oc = { on_hci, on_pdu, &C };
    P.ll = vbt_ll_new(&op, addr_p);
    C.ll = vbt_ll_new(&oc, addr_c);
    P.peer = &C; C.peer = &P;
    uint8_t pl;
    const uint8_t *r, *rb;
    uint16_t hc = 0, hp = 0;

    check(le_connect(&P, &C, addr_p, 0x01F4, 1000, &hc, &hp), "connect, asking for a 5 s supervision timeout");
    r = find_evt(&C, 0x3E, 0x01, &pl); rb = find_evt(&P, 0x3E, 0x01, &pl);
    check(r && rb && (r[16] | r[17] << 8) == 0x01F4 && (rb[16] | rb[17] << 8) == 0x01F4,
          "both sides report the 5 s timeout (the peripheral's from CONNECT_IND)");
    clear_evts(&C); clear_evts(&P);
    uint64_t t = run_both(&P, &C, 1000, 31000);
    check(!find_evt(&C, 0x05, -1, &pl) && !find_evt(&P, 0x05, -1, &pl),
          "an idle link stays up for 30 s (empty PDUs)");
    uint16_t al = 0;
    check(!find_acl(&P, 0, &al) && !find_acl(&C, 0, &al), "keepalives never reach the hosts as data");
    g_medium_down = 1;
    uint64_t t0 = t;
    t = run_both(&P, &C, t, t0 + 4800);
    check(!find_evt(&C, 0x05, -1, &pl), "... and survives 4.8 s of silence");
    t = run_both(&P, &C, t, t0 + 5300);
    r = find_evt(&C, 0x05, -1, &pl); rb = find_evt(&P, 0x05, -1, &pl);
    check(r && rb && r[3] == 0x08 && rb[3] == 0x08,
          "5 s without frames: Connection Timeout on both sides");
    g_medium_down = 0;

    /* BlueZ asks for 420 ms; the floor keeps a stalled tick from ending it. */
    check(le_connect(&P, &C, addr_p, 0x002a, t, &hc, &hp), "connect, asking for 420 ms");
    t = run_both(&P, &C, t, t + 1000);
    clear_evts(&C);
    g_medium_down = 1; t0 = t;
    t = run_both(&P, &C, t, t0 + 1500);
    check(!find_evt(&C, 0x05, -1, &pl), "420 ms asked, but 1.5 s of silence is survived (2 s floor)");
    t = run_both(&P, &C, t, t0 + 2300);
    r = find_evt(&C, 0x05, -1, &pl);
    check(r && r[3] == 0x08, "... and 2 s ends it");
    g_medium_down = 0;

    /* Connection Update reaches the peer, timeout and all. */
    check(le_connect(&P, &C, addr_p, 0x01F4, t, &hc, &hp), "connect again");
    clear_evts(&C); clear_evts(&P);
    uint8_t up[14] = { (uint8_t)hc, (uint8_t)(hc >> 8), 0x18, 0, 0x28, 0, 0, 0, 0xE8, 0x03 };
    cmd(&C, 0x2013, up, sizeof(up));                         /* 10 s */
    r = find_evt(&C, 0x3E, 0x03, &pl); rb = find_evt(&P, 0x3E, 0x03, &pl);
    check(r && rb && (r[8] | r[9] << 8) == 0x03E8 && (rb[8] | rb[9] << 8) == 0x03E8,
          "LE Connection Update: both hosts see the new 10 s timeout");
    t = run_both(&P, &C, t, t + 1000);
    clear_evts(&C); clear_evts(&P);
    g_medium_down = 1; t0 = t;
    t = run_both(&P, &C, t, t0 + 9000);
    check(!find_evt(&C, 0x05, -1, &pl) && !find_evt(&P, 0x05, -1, &pl), "9 s of silence: still up under 10 s");
    t = run_both(&P, &C, t, t0 + 10300);
    check(find_evt(&C, 0x05, -1, &pl) && find_evt(&P, 0x05, -1, &pl), "10 s: timed out");
    g_medium_down = 0;

    /* A peer that predates keepalives is never timed out. */
    g_drop_le_empty = 1;
    check(le_connect(&P, &C, addr_p, 0x01F4, t, &hc, &hp), "connect with keepalives lost (old peer)");
    clear_evts(&C); clear_evts(&P);
    t = run_both(&P, &C, t, t + 30000);
    check(!find_evt(&C, 0x05, -1, &pl) && !find_evt(&P, 0x05, -1, &pl),
          "no keepalive ever heard: the link is left up, as before");
    g_drop_le_empty = 0;
    cmd(&C, 0x0406, (const uint8_t[]){ (uint8_t)hc, (uint8_t)(hc >> 8), 0x13 }, 3);

    /* Power off ends the link at once. */
    check(le_connect(&P, &C, addr_p, 0x01F4, t, &hc, &hp), "connect for power off");
    t = run_both(&P, &C, t, t + 500);
    clear_evts(&P);
    vbt_ll_power_off(C.ll);
    r = find_evt(&P, 0x05, -1, &pl);
    check(r && r[3] == 0x15, "the phone's radio goes off: the sensor hears Power Off");
    vbt_ll_free(P.ll);
    vbt_ll_free(C.ll);
}

int main(void)
{
    test_addr_text();
    test_bredr();
    test_classic();
    test_le_supervision();

    uint8_t addr_p[6] = { 0xAA, 0, 0, 0, 0, 0x01 };
    uint8_t addr_c[6] = { 0xAA, 0, 0, 0, 0, 0x02 };

    struct core P = { .name = "peripheral" };
    struct core C = { .name = "central" };
    struct vbt_ll_ops ops_p = { on_hci, on_pdu, &P };
    struct vbt_ll_ops ops_c = { on_hci, on_pdu, &C };
    P.ll = vbt_ll_new(&ops_p, addr_p);
    C.ll = vbt_ll_new(&ops_c, addr_c);
    P.peer = &C; C.peer = &P;

    printf("[1] HCI reset / init\n");
    cmd(&P, 0x0C03, NULL, 0);   /* Reset */
    cmd(&C, 0x0C03, NULL, 0);
    check(find_evt(&P, 0x0E, -1, NULL) != NULL, "peripheral Reset -> Command Complete");
    clear_evts(&C);
    cmd(&C, 0x1009, NULL, 0);   /* Read BD_ADDR */
    uint8_t pl = 0;
    /* Command Complete params: num_cmd(1) opcode(2) status(1) bdaddr(6). */
    const uint8_t *r = find_evt(&C, 0x0E, -1, &pl);
    check(r && pl >= 10 && r[3] == 0x00 && memcmp(r + 4, addr_c, 6) == 0,
          "Read BD_ADDR returns our address");

    printf("[2] advertising + discovery\n");
    /* Peripheral: set adv params/data, enable advertising. */
    uint8_t advp[15] = { 0xa0,0x00, 0xa0,0x00, 0x00, 0x00, 0x00,
                         0,0,0,0,0,0, 0x07, 0x00 };
    cmd(&P, 0x2006, advp, sizeof(advp));      /* Set Adv Params (ADV_IND) */
    uint8_t advd[8] = { 7, 0x02,0x01,0x06, 0x03,0x03,0x0f,0x18 };
    cmd(&P, 0x2008, advd, sizeof(advd));      /* Set Adv Data */
    uint8_t en1[1] = { 1 };
    cmd(&P, 0x200A, en1, 1);                  /* Adv Enable */

    /* Central: enable scanning. */
    uint8_t scp[7] = { 0x01, 0x10,0x00, 0x10,0x00, 0x00, 0x00 };
    cmd(&C, 0x200B, scp, sizeof(scp));        /* Set Scan Params (active) */
    clear_evts(&C);
    cmd(&C, 0x200C, en1, 1);                  /* Scan Enable */

    vbt_ll_tick(P.ll, 1000);                  /* peripheral beacons once */
    const uint8_t *rep = find_evt(&C, 0x3E, 0x02, &pl);
    check(rep != NULL, "central sees an LE Advertising Report");
    if (rep)
        check(memcmp(rep + 4, addr_p, 6) == 0,
              "advertising report carries the peripheral's address");

    printf("[3] connection setup\n");
    uint8_t cc[25] = {0};
    cc[0]=0x10; cc[1]=0x00; cc[2]=0x10; cc[3]=0x00;   /* scan int/window */
    cc[4]=0x00;                                       /* filter policy */
    cc[5]=0x00;                                       /* peer addr type */
    memcpy(cc + 6, addr_p, 6);                        /* peer addr */
    cc[12]=0x00;                                      /* own addr type */
    cc[13]=0x18; cc[14]=0x00; cc[15]=0x28; cc[16]=0x00; /* conn interval */
    clear_evts(&C); clear_evts(&P);
    cmd(&C, 0x200D, cc, sizeof(cc));                  /* LE Create Connection */
    vbt_ll_tick(P.ll, 2000);                          /* peripheral beacons; central connects */

    const uint8_t *ccc = find_evt(&C, 0x3E, 0x01, &pl);
    const uint8_t *ccp = find_evt(&P, 0x3E, 0x01, &pl);
    check(ccc && ccc[1] == 0x00, "central gets LE Connection Complete (success)");
    check(ccp && ccp[1] == 0x00, "peripheral gets LE Connection Complete (success)");
    uint16_t hc = 0, hp = 0;
    if (ccc) hc = (uint16_t)(ccc[2] | (ccc[3] << 8));
    if (ccp) hp = (uint16_t)(ccp[2] | (ccp[3] << 8));
    check(ccc && ccc[4] == 0x00, "central role = central");
    check(ccp && ccp[4] == 0x01, "peripheral role = peripheral");
    clear_evts(&C);
    uint8_t hcb[2] = { (uint8_t)hc, (uint8_t)(hc >> 8) };
    cmd(&C, 0x2015, hcb, 2);
    r = find_cc(&C, 0x2015, &pl);
    check(r && r[3] == 0x00 && r[4] == hcb[0] && r[6] == 0xff && r[10] == 0x1f,
          "LE Read Channel Map on a live link: all 37 data channels");

    printf("[4] ACL data both directions\n");
    clear_evts(&P); clear_evts(&C);
    uint8_t l2[8] = { 0x04,0x00, 0x04,0x00, 0x0a,0x01,0x02,0x03 }; /* ATT-ish */
    acl(&C, hc, l2, sizeof(l2));
    const uint8_t *ncp = find_evt(&C, 0x13, -1, NULL);
    check(ncp != NULL, "central gets Number Of Completed Packets");
    /* peripheral should have received the ACL as an event? No — ACL arrives
     * as an ACL packet (0x02), not an event. Scan the raw stream for it. */
    bool got_acl = false;
    for (size_t i = 0; i + 5 <= P.evt_len; ) {
        if (P.evt[i] == 0x02) {
            uint16_t dl = (uint16_t)(P.evt[i+3] | (P.evt[i+4] << 8));
            if (dl == sizeof(l2) && memcmp(P.evt + i + 5, l2, sizeof(l2)) == 0)
                got_acl = true;
            i += 5 + dl;
        } else if (P.evt[i] == 0x04) {
            i += 3 + P.evt[i+2];
        } else break;
    }
    check(got_acl, "peripheral receives the central's ACL payload intact");

    clear_evts(&P); clear_evts(&C);
    uint8_t l2b[6] = { 0x02,0x00, 0x04,0x00, 0x0b,0x55 };
    acl(&P, hp, l2b, sizeof(l2b));
    bool got_acl_c = false;
    for (size_t i = 0; i + 5 <= C.evt_len; ) {
        if (C.evt[i] == 0x02) {
            uint16_t dl = (uint16_t)(C.evt[i+3] | (C.evt[i+4] << 8));
            if (dl == sizeof(l2b) && memcmp(C.evt + i + 5, l2b, sizeof(l2b)) == 0)
                got_acl_c = true;
            i += 5 + dl;
        } else if (C.evt[i] == 0x04) { i += 3 + C.evt[i+2]; }
        else break;
    }
    check(got_acl_c, "central receives the peripheral's ACL payload intact");

    printf("[5] link-layer encryption (pass-through)\n");
    clear_evts(&P); clear_evts(&C);
    uint8_t se[28] = {0};
    se[0] = (uint8_t)(hc & 0xff); se[1] = (uint8_t)(hc >> 8);
    cmd(&C, 0x2019, se, sizeof(se));          /* LE Start Encryption */
    /* Peripheral host must answer the LTK request. */
    const uint8_t *ltk = find_evt(&P, 0x3E, 0x05, &pl);
    check(ltk != NULL, "peripheral host gets LE LTK Request");
    uint8_t rr[18] = {0};
    rr[0] = (uint8_t)(hp & 0xff); rr[1] = (uint8_t)(hp >> 8);
    cmd(&P, 0x201A, rr, sizeof(rr));          /* LTK Request Reply */
    check(find_evt(&C, 0x08, -1, NULL) != NULL, "central gets Encryption Change");
    check(find_evt(&P, 0x08, -1, NULL) != NULL, "peripheral gets Encryption Change");

    printf("[6] disconnect\n");
    clear_evts(&P); clear_evts(&C);
    uint8_t dis[3] = { (uint8_t)(hc & 0xff), (uint8_t)(hc >> 8), 0x13 };
    cmd(&C, 0x0406, dis, sizeof(dis));        /* Disconnect */
    check(find_evt(&C, 0x05, -1, NULL) != NULL, "central gets Disconnection Complete");
    check(find_evt(&P, 0x05, -1, NULL) != NULL, "peripheral gets Disconnection Complete");

    vbt_ll_free(P.ll);
    vbt_ll_free(C.ll);

    printf("\nRESULTS: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
