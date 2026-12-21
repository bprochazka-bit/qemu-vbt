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

static void on_pdu(void *ctx, const struct vbt_frame_hdr *hdr,
                   const uint8_t *pdu, size_t pdu_len)
{
    struct core *c = ctx;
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
    while (i + 3 <= c->evt_len && c->evt[i] == 0x04) {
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

int main(void)
{
    test_addr_text();
    test_bredr();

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
