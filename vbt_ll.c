/*
 * vbt_ll — Portable BLE controller core (HCI + Link Layer)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * See vbt_ll.h for the design. This file implements the HCI LE command
 * engine and the advertising / scanning / initiating / connected Link
 * Layer, exchanging BLE PDUs with the virtual medium.
 *
 * Scope (BLE-first):
 *   - controller/init + informational HCI commands
 *   - undirected connectable advertising (ADV_IND) with scan response
 *   - passive and active scanning -> LE Advertising Report
 *   - initiating (LE Create Connection -> CONNECT_IND)
 *   - one or more simultaneous connections, ACL data both directions with
 *     Number Of Completed Packets flow control
 *   - link-layer disconnect (LL_TERMINATE_IND)
 *   - link-layer encryption modelled as a trusted-medium pass-through so
 *     SMP bonding completes end-to-end (no bytes are actually enciphered;
 *     the medium is already private)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vbt_ll.h"

/* ================================================================
 *  HCI opcodes (OGF<<10 | OCF)
 * ================================================================ */
#define OP_DISCONNECT                 0x0406
#define OP_READ_REMOTE_VERSION        0x041D
#define OP_SET_EVENT_MASK             0x0C01
#define OP_RESET                      0x0C03
#define OP_SET_EVENT_MASK_PAGE2       0x0C63
#define OP_READ_LOCAL_VERSION         0x1001
#define OP_READ_LOCAL_COMMANDS        0x1002
#define OP_READ_LOCAL_FEATURES        0x1003
#define OP_READ_BUFFER_SIZE           0x1005
#define OP_READ_BD_ADDR               0x1009
#define OP_LE_SET_EVENT_MASK          0x2001
#define OP_LE_READ_BUFFER_SIZE        0x2002
#define OP_LE_READ_LOCAL_FEATURES     0x2003
#define OP_LE_SET_RANDOM_ADDRESS      0x2005
#define OP_LE_SET_ADV_PARAMETERS      0x2006
#define OP_LE_READ_ADV_TX_POWER       0x2007
#define OP_LE_SET_ADV_DATA            0x2008
#define OP_LE_SET_SCAN_RSP_DATA       0x2009
#define OP_LE_SET_ADV_ENABLE          0x200A
#define OP_LE_SET_SCAN_PARAMETERS     0x200B
#define OP_LE_SET_SCAN_ENABLE         0x200C
#define OP_LE_CREATE_CONN             0x200D
#define OP_LE_CREATE_CONN_CANCEL      0x200E
#define OP_LE_READ_WHITE_LIST_SIZE    0x200F
#define OP_LE_CLEAR_WHITE_LIST        0x2010
#define OP_LE_ADD_WHITE_LIST          0x2011
#define OP_LE_REMOVE_WHITE_LIST       0x2012
#define OP_LE_CONN_UPDATE             0x2013
#define OP_LE_SET_HOST_CHAN_CLASS     0x2014
#define OP_LE_READ_CHANNEL_MAP        0x2015
#define OP_LE_READ_REMOTE_FEATURES    0x2016
#define OP_READ_TX_POWER_LEVEL        0x0C2D
#define OP_READ_RSSI                  0x1405
#define OP_LE_ENCRYPT                 0x2017
#define OP_LE_RAND                    0x2018
#define OP_LE_START_ENCRYPTION        0x2019
#define OP_LE_LTK_REQ_REPLY           0x201A
#define OP_LE_LTK_REQ_NEG_REPLY       0x201B
#define OP_LE_READ_SUPPORTED_STATES   0x201C

/* ================================================================
 *  HCI event codes
 * ================================================================ */
#define EVT_DISCONN_COMPLETE          0x05
#define EVT_ENCRYPT_CHANGE            0x08
#define EVT_READ_REMOTE_VERSION_CMPL  0x0C
#define EVT_CMD_COMPLETE              0x0E
#define EVT_CMD_STATUS                0x0F
#define EVT_NUM_COMPLETED_PACKETS     0x13
#define EVT_LE_META                   0x3E

/* LE meta subevents */
#define SUB_LE_CONN_COMPLETE          0x01
#define SUB_LE_ADV_REPORT             0x02
#define SUB_LE_CONN_UPDATE_COMPLETE   0x03
#define SUB_LE_READ_REMOTE_FEAT_CMPL  0x04
#define SUB_LE_LTK_REQUEST            0x05

/* HCI status codes */
#define HCI_SUCCESS                   0x00
#define HCI_UNKNOWN_COMMAND           0x01
#define HCI_UNKNOWN_CONN_ID           0x02
#define HCI_CONN_TIMEOUT              0x08
#define HCI_REMOTE_USER_TERM          0x13
#define HCI_CONN_TERM_LOCAL_HOST      0x16

/* ================================================================
 *  Link-Layer control PDU opcodes (LLID = 0b11)
 * ================================================================ */
#define LL_CONNECTION_UPDATE_IND      0x00
#define LL_CHANNEL_MAP_IND            0x01
#define LL_TERMINATE_IND              0x02
#define LL_ENC_REQ                    0x03
#define LL_ENC_RSP                    0x04
#define LL_START_ENC_REQ             0x05
#define LL_START_ENC_RSP             0x06
#define LL_FEATURE_REQ                0x08
#define LL_FEATURE_RSP                0x09
#define LL_VERSION_IND                0x0C
#define LL_SLAVE_FEATURE_REQ          0x0E

/* LLID (lower 2 bits of the data PDU header byte 0). */
#define LLID_CONT                     0x01  /* continuation / empty */
#define LLID_START                    0x02  /* start of an L2CAP message */
#define LLID_CONTROL                  0x03  /* LL control PDU */

/* ================================================================
 *  Configuration
 * ================================================================ */
#define VBT_LL_MAX_CONN               8
#define ADV_INTERVAL_MS_DEFAULT       100
#define BASE_CONN_HANDLE              0x0040
#define LE_ACL_MTU                    251
#define LE_ACL_PKTS                   8

/* Classic (BR/EDR) controller settings the host writes and reads back.
 * There is no Classic radio behind them yet: inquiries find nobody and
 * pages time out, as in a room with no Classic devices. */
#define BR_JOBS 4
struct bredr_state {
    uint8_t  local_name[248];
    uint8_t  class_of_device[3];
    uint8_t  scan_enable, auth_enable, pin_type, inquiry_mode;
    uint8_t  inq_scan_type, page_scan_type, ssp_mode, afh_mode;
    uint8_t  err_data_reporting, le_host, simul_host, num_iac;
    uint8_t  iac_lap[3];
    uint8_t  eir_fec, eir[240];
    uint16_t page_timeout, conn_accept_timeout, voice_setting, link_policy;
    uint16_t page_scan_interval, page_scan_window;
    uint16_t inq_scan_interval, inq_scan_window;
    bool     inquiry_active;
    uint64_t inquiry_end_ms;
    struct {
        bool     active;
        uint8_t  kind;            /* BR_JOB_CONN / BR_JOB_NAME */
        uint8_t  addr[6];
        uint64_t due_ms;
    } jobs[BR_JOBS];
};

enum ll_state {
    LL_IDLE = 0,
    LL_ADVERTISING,
    LL_SCANNING,
    LL_INITIATING,
};

struct ll_conn {
    bool        active;
    uint16_t    handle;
    uint32_t    access_addr;
    uint8_t     role;            /* 0 = central, 1 = peripheral */
    uint8_t     peer_addr[6];
    uint8_t     peer_addr_type;
    bool        encrypting;
    bool        encrypted;
};

struct vbt_ll {
    struct vbt_ll_ops ops;
    uint8_t     public_addr[6];
    uint8_t     random_addr[6];
    bool        random_addr_set;

    enum ll_state state;
    uint8_t      num_hci_cmd;    /* command flow-control credits */

    /* Advertising */
    bool        adv_enabled;
    uint8_t     adv_type;
    uint8_t     adv_own_addr_type;
    uint8_t     adv_direct_addr_type;
    uint8_t     adv_direct_addr[6];
    uint16_t    adv_interval_ms;
    uint8_t     adv_data[31];
    uint8_t     adv_data_len;
    uint8_t     scan_rsp_data[31];
    uint8_t     scan_rsp_data_len;
    uint64_t    last_adv_ms;

    /* Scanning / initiating */
    bool        scan_enabled;
    uint8_t     scan_type;       /* 0 = passive, 1 = active */
    uint8_t     scan_own_addr_type;
    uint8_t     init_peer_addr[6];
    uint8_t     init_peer_addr_type;
    uint8_t     init_own_addr_type;
    uint16_t    init_interval;   /* connection interval (units of 1.25ms) */

    /* Connections */
    struct ll_conn conns[VBT_LL_MAX_CONN];
    uint32_t    next_aa;

    /* Last tick time, for timed completions. */
    uint64_t    now_ms;

    /* BR/EDR (dual-mode) personality; see the BR/EDR section below. */
    bool        bredr;
    struct bredr_state br;
};

/* ================================================================
 *  Small helpers
 * ================================================================ */
static const uint8_t *own_source_addr(const struct vbt_ll *ll, uint8_t own_type)
{
    /* own_type: 0/2 = public, 1/3 = random */
    if ((own_type & 0x01) && ll->random_addr_set)
        return ll->random_addr;
    return ll->public_addr;
}

static uint8_t own_source_addr_type(const struct vbt_ll *ll, uint8_t own_type)
{
    (void)ll;
    return (own_type & 0x01) ? 1 : 0;
}

static struct ll_conn *conn_by_handle(struct vbt_ll *ll, uint16_t h)
{
    for (int i = 0; i < VBT_LL_MAX_CONN; i++)
        if (ll->conns[i].active && ll->conns[i].handle == h)
            return &ll->conns[i];
    return NULL;
}

static struct ll_conn *conn_by_aa(struct vbt_ll *ll, uint32_t aa)
{
    for (int i = 0; i < VBT_LL_MAX_CONN; i++)
        if (ll->conns[i].active && ll->conns[i].access_addr == aa)
            return &ll->conns[i];
    return NULL;
}

static struct ll_conn *conn_alloc(struct vbt_ll *ll)
{
    for (int i = 0; i < VBT_LL_MAX_CONN; i++)
        if (!ll->conns[i].active) {
            memset(&ll->conns[i], 0, sizeof(ll->conns[i]));
            ll->conns[i].active = true;
            ll->conns[i].handle = BASE_CONN_HANDLE + i;
            return &ll->conns[i];
        }
    return NULL;
}

/* Simple deterministic-ish pseudo-random for Access Addresses / LE Rand.
 * Seeded from the device address so two nodes don't collide in practice. */
static uint32_t ll_rand32(struct vbt_ll *ll)
{
    ll->next_aa = ll->next_aa * 1664525u + 1013904223u;
    return ll->next_aa;
}

/* ================================================================
 *  HCI event emission
 * ================================================================ */
static void send_hci(struct vbt_ll *ll, const uint8_t *pkt, size_t len)
{
    if (ll->ops.hci_to_host) ll->ops.hci_to_host(ll->ops.ctx, pkt, len);
}

/* Command Complete with return parameters (status is the first ret byte). */
static void cmd_complete(struct vbt_ll *ll, uint16_t opcode,
                         const uint8_t *ret, uint8_t ret_len)
{
    uint8_t buf[260];
    buf[0] = HCI_EVT_PKT;
    buf[1] = EVT_CMD_COMPLETE;
    buf[2] = (uint8_t)(3 + ret_len);
    buf[3] = ll->num_hci_cmd ? ll->num_hci_cmd : 1;
    buf[4] = (uint8_t)(opcode & 0xff);
    buf[5] = (uint8_t)(opcode >> 8);
    if (ret_len) memcpy(buf + 6, ret, ret_len);
    send_hci(ll, buf, 6 + ret_len);
}

static void cmd_complete_status(struct vbt_ll *ll, uint16_t opcode,
                                uint8_t status)
{
    cmd_complete(ll, opcode, &status, 1);
}

static void cmd_status(struct vbt_ll *ll, uint16_t opcode, uint8_t status)
{
    uint8_t buf[7];
    buf[0] = HCI_EVT_PKT;
    buf[1] = EVT_CMD_STATUS;
    buf[2] = 4;
    buf[3] = status;
    buf[4] = ll->num_hci_cmd ? ll->num_hci_cmd : 1;
    buf[5] = (uint8_t)(opcode & 0xff);
    buf[6] = (uint8_t)(opcode >> 8);
    send_hci(ll, buf, 7);
}

static void evt_le_conn_complete(struct vbt_ll *ll, struct ll_conn *c,
                                 uint8_t status)
{
    uint8_t p[24];
    int n = 0;
    p[n++] = HCI_EVT_PKT;
    p[n++] = EVT_LE_META;
    p[n++] = 0;                       /* param len, patched below */
    p[n++] = SUB_LE_CONN_COMPLETE;
    p[n++] = status;
    p[n++] = (uint8_t)(c->handle & 0xff);
    p[n++] = (uint8_t)(c->handle >> 8);
    p[n++] = c->role;
    p[n++] = c->peer_addr_type;
    memcpy(p + n, c->peer_addr, 6); n += 6;
    p[n++] = 0x18; p[n++] = 0x00;     /* conn interval = 0x0018 (30 ms) */
    p[n++] = 0x00; p[n++] = 0x00;     /* latency */
    p[n++] = 0x2a; p[n++] = 0x00;     /* supervision timeout = 0x002a */
    p[n++] = 0x00;                    /* central clock accuracy */
    p[2] = (uint8_t)(n - 3);
    send_hci(ll, p, n);
}

static void evt_disconn_complete(struct vbt_ll *ll, uint16_t handle,
                                 uint8_t reason)
{
    uint8_t p[7];
    p[0] = HCI_EVT_PKT;
    p[1] = EVT_DISCONN_COMPLETE;
    p[2] = 4;
    p[3] = HCI_SUCCESS;
    p[4] = (uint8_t)(handle & 0xff);
    p[5] = (uint8_t)(handle >> 8);
    p[6] = reason;
    send_hci(ll, p, 7);
}

static void evt_num_completed(struct vbt_ll *ll, uint16_t handle, uint16_t n)
{
    uint8_t p[10];
    p[0] = HCI_EVT_PKT;
    p[1] = EVT_NUM_COMPLETED_PACKETS;
    p[2] = 5;
    p[3] = 1;                          /* number of handles */
    p[4] = (uint8_t)(handle & 0xff);
    p[5] = (uint8_t)(handle >> 8);
    p[6] = (uint8_t)(n & 0xff);
    p[7] = (uint8_t)(n >> 8);
    send_hci(ll, p, 8);
}

static void evt_encrypt_change(struct vbt_ll *ll, uint16_t handle,
                               uint8_t enabled)
{
    uint8_t p[7];
    p[0] = HCI_EVT_PKT;
    p[1] = EVT_ENCRYPT_CHANGE;
    p[2] = 4;
    p[3] = HCI_SUCCESS;
    p[4] = (uint8_t)(handle & 0xff);
    p[5] = (uint8_t)(handle >> 8);
    p[6] = enabled;
    send_hci(ll, p, 7);
}

static void evt_le_ltk_request(struct vbt_ll *ll, struct ll_conn *c,
                               const uint8_t *rand8, const uint8_t *ediv2)
{
    uint8_t p[16];
    int n = 0;
    p[n++] = HCI_EVT_PKT;
    p[n++] = EVT_LE_META;
    p[n++] = 0;
    p[n++] = SUB_LE_LTK_REQUEST;
    p[n++] = (uint8_t)(c->handle & 0xff);
    p[n++] = (uint8_t)(c->handle >> 8);
    memcpy(p + n, rand8, 8); n += 8;
    memcpy(p + n, ediv2, 2); n += 2;
    p[2] = (uint8_t)(n - 3);
    send_hci(ll, p, n);
}

/* ================================================================
 *  Medium PDU emission
 * ================================================================ */
static void fill_hdr(struct vbt_ll *ll, struct vbt_frame_hdr *h,
                     uint8_t ll_type, uint32_t aa, uint8_t channel,
                     const uint8_t *tx_addr, uint8_t tx_addr_type,
                     uint16_t pdu_len)
{
    memset(h, 0, sizeof(*h));
    h->magic = VBT_MAGIC;
    h->version = VBT_VERSION;
    h->pdu_len = pdu_len;
    h->access_addr = aa;
    h->ll_type = ll_type;
    h->channel = channel;
    h->phy = VBT_PHY_1M;
    h->tx_power_dbm = VBT_DEFAULT_TXPOWER;
    h->rssi = VBT_DEFAULT_RSSI;
    memcpy(h->tx_addr, tx_addr, 6);
    h->tx_addr_type = tx_addr_type;
    (void)ll;
}

static void send_adv_pdu(struct vbt_ll *ll, uint8_t channel,
                         const uint8_t *tx_addr, uint8_t tx_addr_type,
                         const uint8_t *pdu, uint16_t pdu_len)
{
    struct vbt_frame_hdr h;
    fill_hdr(ll, &h, VBT_LL_ADV, VBT_ADV_ACCESS_ADDR, channel,
             tx_addr, tx_addr_type, pdu_len);
    if (ll->ops.pdu_to_medium)
        ll->ops.pdu_to_medium(ll->ops.ctx, &h, pdu, pdu_len);
}

static void send_data_pdu(struct vbt_ll *ll, struct ll_conn *c,
                          const uint8_t *pdu, uint16_t pdu_len)
{
    struct vbt_frame_hdr h;
    const uint8_t *src = own_source_addr(ll, c->role == 1 ?
                                         ll->adv_own_addr_type :
                                         ll->init_own_addr_type);
    uint8_t stype = own_source_addr_type(ll, c->role == 1 ?
                                          ll->adv_own_addr_type :
                                          ll->init_own_addr_type);
    fill_hdr(ll, &h, VBT_LL_DATA, c->access_addr, 5, src, stype, pdu_len);
    h.conn_handle = c->handle;
    if (ll->ops.pdu_to_medium)
        ll->ops.pdu_to_medium(ll->ops.ctx, &h, pdu, pdu_len);
}

/* Send an LL control PDU on a connection. */
static void send_ll_control(struct vbt_ll *ll, struct ll_conn *c,
                            uint8_t opcode, const uint8_t *params,
                            uint8_t plen)
{
    uint8_t pdu[64];
    pdu[0] = LLID_CONTROL;
    pdu[1] = (uint8_t)(1 + plen);
    pdu[2] = opcode;
    if (plen) memcpy(pdu + 3, params, plen);
    send_data_pdu(ll, c, pdu, 2 + 1 + plen);
}

/* ================================================================
 *  Advertising
 * ================================================================ */
static void emit_advertisement(struct vbt_ll *ll)
{
    const uint8_t *adva = own_source_addr(ll, ll->adv_own_addr_type);
    uint8_t atype = own_source_addr_type(ll, ll->adv_own_addr_type);

    uint8_t pdu[2 + 6 + 31];
    uint8_t type = VBT_ADV_IND;
    if (ll->adv_type == 0x02) type = VBT_ADV_NONCONN_IND;
    else if (ll->adv_type == 0x03) type = VBT_ADV_NONCONN_IND;   /* NONCONN */
    else if (ll->adv_type == 0x06) type = VBT_ADV_SCAN_IND;

    pdu[0] = (uint8_t)(type | (atype ? (1u << 6) : 0));
    pdu[1] = (uint8_t)(6 + ll->adv_data_len);
    memcpy(pdu + 2, adva, 6);
    if (ll->adv_data_len) memcpy(pdu + 8, ll->adv_data, ll->adv_data_len);
    uint16_t plen = (uint16_t)(2 + 6 + ll->adv_data_len);

    /* Advertise on all three primary channels. The medium broadcasts
     * regardless of channel, but stamping each keeps surveys honest. */
    send_adv_pdu(ll, VBT_CHAN_ADV_37, adva, atype, pdu, plen);
    send_adv_pdu(ll, VBT_CHAN_ADV_38, adva, atype, pdu, plen);
    send_adv_pdu(ll, VBT_CHAN_ADV_39, adva, atype, pdu, plen);
}

static void send_scan_rsp(struct vbt_ll *ll, const uint8_t *scanner)
{
    (void)scanner;
    const uint8_t *adva = own_source_addr(ll, ll->adv_own_addr_type);
    uint8_t atype = own_source_addr_type(ll, ll->adv_own_addr_type);
    uint8_t pdu[2 + 6 + 31];
    pdu[0] = (uint8_t)(VBT_SCAN_RSP | (atype ? (1u << 6) : 0));
    pdu[1] = (uint8_t)(6 + ll->scan_rsp_data_len);
    memcpy(pdu + 2, adva, 6);
    if (ll->scan_rsp_data_len)
        memcpy(pdu + 8, ll->scan_rsp_data, ll->scan_rsp_data_len);
    send_adv_pdu(ll, VBT_CHAN_ADV_37, adva, atype, pdu,
                 (uint16_t)(2 + 6 + ll->scan_rsp_data_len));
}

/* ================================================================
 *  Scanning / initiating: report an advertisement to the host
 * ================================================================ */
static void report_adv(struct vbt_ll *ll, uint8_t event_type,
                       uint8_t addr_type, const uint8_t *addr,
                       const uint8_t *data, uint8_t data_len, int8_t rssi)
{
    uint8_t p[2 + 1 + 1 + 1 + 1 + 6 + 1 + 31 + 1];
    int n = 0;
    p[n++] = HCI_EVT_PKT;
    p[n++] = EVT_LE_META;
    p[n++] = 0;                       /* len patched */
    p[n++] = SUB_LE_ADV_REPORT;
    p[n++] = 1;                       /* num reports */
    p[n++] = event_type;
    p[n++] = addr_type;
    memcpy(p + n, addr, 6); n += 6;
    p[n++] = data_len;
    if (data_len) { memcpy(p + n, data, data_len); n += data_len; }
    p[n++] = (uint8_t)rssi;
    p[2] = (uint8_t)(n - 3);
    send_hci(ll, p, n);
}

static void send_connect_ind(struct vbt_ll *ll, const uint8_t *adva,
                             uint8_t adva_type, struct ll_conn *c)
{
    const uint8_t *inita = own_source_addr(ll, ll->init_own_addr_type);
    uint8_t itype = own_source_addr_type(ll, ll->init_own_addr_type);

    uint8_t pdu[2 + 6 + 6 + 22];
    memset(pdu, 0, sizeof(pdu));
    pdu[0] = (uint8_t)(VBT_CONNECT_IND
                       | (itype ? (1u << 6) : 0)
                       | (adva_type ? (1u << 7) : 0));
    pdu[1] = 34;
    memcpy(pdu + 2, inita, 6);
    memcpy(pdu + 8, adva, 6);
    /* LLData: Access Address (LE) then connection parameters. */
    memcpy(pdu + 14, &c->access_addr, 4);
    /* CRCInit (3), WinSize (1), WinOffset (2), Interval (2), Latency (2),
     * Timeout (2), ChM (5), Hop/SCA (1) — plausible constants. */
    pdu[18] = 0x55; pdu[19] = 0x55; pdu[20] = 0x55;   /* CRCInit */
    pdu[21] = 0x03;                                   /* WinSize */
    pdu[22] = 0x00; pdu[23] = 0x00;                   /* WinOffset */
    pdu[24] = 0x18; pdu[25] = 0x00;                   /* Interval = 30 ms */
    pdu[26] = 0x00; pdu[27] = 0x00;                   /* Latency */
    pdu[28] = 0x2a; pdu[29] = 0x00;                   /* Timeout */
    pdu[30] = 0xff; pdu[31] = 0xff; pdu[32] = 0xff;   /* ChM */
    pdu[33] = 0xff; pdu[34] = 0x1f;
    pdu[35] = 0x00;                                   /* Hop/SCA */
    send_adv_pdu(ll, VBT_CHAN_ADV_37, inita, itype, pdu, 36);
}

/* ================================================================
 *  ACL data: host <-> medium
 * ================================================================ */
static void acl_to_host(struct vbt_ll *ll, uint16_t handle,
                        const uint8_t *l2cap, uint16_t l2len)
{
    uint8_t p[4 + LE_ACL_MTU + 16];
    if (l2len > LE_ACL_MTU + 4) return;
    uint16_t hf = (uint16_t)(handle | (0x2u << 12));   /* PB = 10b: first */
    p[0] = HCI_ACL_PKT;
    p[1] = (uint8_t)(hf & 0xff);
    p[2] = (uint8_t)(hf >> 8);
    p[3] = (uint8_t)(l2len & 0xff);
    p[4] = (uint8_t)(l2len >> 8);
    memcpy(p + 5, l2cap, l2len);
    send_hci(ll, p, 5 + l2len);
}

static void handle_acl_from_host(struct vbt_ll *ll, const uint8_t *pkt,
                                 size_t len)
{
    if (len < 5) return;
    uint16_t hf = (uint16_t)(pkt[1] | (pkt[2] << 8));
    uint16_t handle = hf & 0x0fff;
    uint16_t dlen = (uint16_t)(pkt[3] | (pkt[4] << 8));
    if ((size_t)(5 + dlen) > len) dlen = (uint16_t)(len - 5);

    struct ll_conn *c = conn_by_handle(ll, handle);
    if (!c) return;

    /* Wrap the L2CAP payload in one LL data PDU (LLID = start). The
     * virtual medium is reliable and point-to-point, so no 27-byte
     * fragmentation is needed within VBT_MAX_PDU_SIZE. */
    uint8_t pdu[2 + LE_ACL_MTU + 8];
    if (dlen > LE_ACL_MTU) dlen = LE_ACL_MTU;
    pdu[0] = LLID_START;
    pdu[1] = (uint8_t)dlen;
    memcpy(pdu + 2, pkt + 5, dlen);
    send_data_pdu(ll, c, pdu, (uint16_t)(2 + dlen));

    /* Free the host's buffer immediately. */
    evt_num_completed(ll, handle, 1);
}

/* ================================================================
 *  LL control PDU handling (RX)
 * ================================================================ */
static void handle_ll_control(struct vbt_ll *ll, struct ll_conn *c,
                              const uint8_t *payload, uint8_t plen)
{
    if (plen < 1) return;
    uint8_t op = payload[0];
    switch (op) {
    case LL_TERMINATE_IND: {
        uint8_t reason = (plen >= 2) ? payload[1] : HCI_REMOTE_USER_TERM;
        uint16_t h = c->handle;
        c->active = false;
        evt_disconn_complete(ll, h, reason);
        break;
    }
    case LL_VERSION_IND: {
        /* Reply once with our own version. */
        uint8_t v[5] = { 0x0c, 0x0f, 0x00, 0x0f, 0x00 };  /* ver 5.2-ish */
        send_ll_control(ll, c, LL_VERSION_IND, v, sizeof(v));
        break;
    }
    case LL_FEATURE_REQ:
    case LL_SLAVE_FEATURE_REQ: {
        uint8_t feat[8] = { 0x01, 0, 0, 0, 0, 0, 0, 0 };  /* LE Encryption */
        send_ll_control(ll, c, LL_FEATURE_RSP, feat, sizeof(feat));
        break;
    }
    case LL_ENC_REQ: {
        /* Peripheral side. Ask the host for the LTK, then continue the
         * (pass-through) start-encryption handshake. Rand/EDIV are the
         * middle 8+2 bytes of the request payload. */
        c->encrypting = true;
        uint8_t rand8[8] = {0}, ediv[2] = {0};
        if (plen >= 1 + 8 + 2 + 8 + 4) {  /* Rand(8) EDIV(2) SKDm(8) IVm(4) */
            memcpy(rand8, payload + 1, 8);
            memcpy(ediv, payload + 9, 2);
        }
        uint8_t rsp[12] = {0};            /* SKDs(8) IVs(4) */
        send_ll_control(ll, c, LL_ENC_RSP, rsp, sizeof(rsp));
        evt_le_ltk_request(ll, c, rand8, ediv);
        break;
    }
    case LL_ENC_RSP:
        /* Central side: peer accepted; wait for START_ENC_REQ. */
        break;
    case LL_START_ENC_REQ:
        /* Central receives this from the peripheral: reply RSP and mark
         * the link encrypted. */
        send_ll_control(ll, c, LL_START_ENC_RSP, NULL, 0);
        if (!c->encrypted) {
            c->encrypted = true;
            evt_encrypt_change(ll, c->handle, 1);
        }
        break;
    case LL_START_ENC_RSP:
        /* Peripheral receives the central's confirmation. */
        if (!c->encrypted) {
            c->encrypted = true;
            evt_encrypt_change(ll, c->handle, 1);
        }
        break;
    case LL_CONNECTION_UPDATE_IND:
    case LL_CHANNEL_MAP_IND:
    default:
        break;
    }
}

/* ================================================================
 *  HCI command dispatch
 * ================================================================ */
static void handle_le_create_conn(struct vbt_ll *ll, const uint8_t *params,
                                  uint8_t plen)
{
    /* LE Create Connection params: ScanInterval(2) ScanWindow(2)
     * FilterPolicy(1) PeerAddrType(1) PeerAddr(6) OwnAddrType(1) ... */
    if (plen < 13) { cmd_status(ll, OP_LE_CREATE_CONN, HCI_UNKNOWN_COMMAND); return; }
    ll->init_peer_addr_type = params[5];
    memcpy(ll->init_peer_addr, params + 6, 6);
    ll->init_own_addr_type = params[12];
    ll->state = LL_INITIATING;
    cmd_status(ll, OP_LE_CREATE_CONN, HCI_SUCCESS);
}


/* ================================================================
 *  BR/EDR (dual-mode) personality
 *
 *  Real USB dongles are dual-mode, and Windows' stack stops initialising
 *  a radio whose features say "LE only" (seen with bthusb.sys: it reads
 *  the features and sends nothing more). With bredr on, the controller
 *  reports Classic support and keeps every Classic setting the host
 *  writes, so host init completes on Windows and BlueZ. There is no
 *  Classic radio on the medium yet: inquiries end with no results, and
 *  pages and name requests fail with Page Timeout after the host's page
 *  timeout, as when no Classic device is in range. LE is unaffected.
 * ================================================================ */
#define BR_ACL_MTU                    1021

/* LMP features page 0: what a typical modern dual-mode USB radio reports
 * (3/5-slot, encryption, role switch, sniff, SCO/eSCO, EDR, AFH, EIR,
 * SSP, LE, simultaneous LE+BR/EDR, extended features; no hold or park).
 * Windows refuses a radio without the usual Classic set ("A required
 * feature (LMP) is not supported by the adapter"). With no Classic peers
 * on the medium none of these is ever exercised. */
static const uint8_t BREDR_FEATURES_P0[8] = {
    0xbf, 0xfe, 0x0f, 0xfe, 0xdb, 0xff, 0x7b, 0x87
};

#define EVT_INQUIRY_COMPLETE          0x01
#define EVT_CONN_COMPLETE             0x03
#define EVT_REMOTE_NAME_REQ_COMPLETE  0x07
#define HCI_PAGE_TIMEOUT              0x04
#define HCI_CMD_DISALLOWED            0x0C

enum { BR_JOB_CONN = 1, BR_JOB_NAME = 2 };

static void bredr_defaults(struct vbt_ll *ll)
{
    struct bredr_state *b = &ll->br;
    memset(b, 0, sizeof(*b));
    b->page_timeout = 0x2000;            /* 5.12 s */
    b->conn_accept_timeout = 0x1f40;     /* 5 s */
    b->voice_setting = 0x0060;
    b->page_scan_interval = 0x0800;
    b->page_scan_window = 0x0012;
    b->inq_scan_interval = 0x1000;
    b->inq_scan_window = 0x0012;
    b->num_iac = 1;
    b->iac_lap[0] = 0x33; b->iac_lap[1] = 0x8b; b->iac_lap[2] = 0x9e; /* GIAC */
}

/* Supported Commands bits (octet, bit) for everything bredr_command()
 * answers, from the Core spec table. */
static void bredr_supported_commands(uint8_t *c)
{
    c[0]  |= (1u<<0)|(1u<<1)|(1u<<4)|(1u<<7); /* Inquiry, Inquiry Cancel,
                                    Create Connection, Create Conn Cancel */
    c[1]  |= (1u<<0)|(1u<<1);       /* Accept / Reject Connection Request */
    c[2]  |= (1u<<3)|(1u<<4);       /* Remote Name Request (+ Cancel) */
    c[5]  |= (1u<<3)|(1u<<4);       /* Read/Write Default Link Policy */
    c[6]  |= (1u<<0)|(1u<<2)|(1u<<3)|(1u<<5)|(1u<<6)|(1u<<7);
             /* Set Event Filter, Read/Write PIN Type, Read/Write/Delete
              * Stored Link Key */
    c[7]  |= 0xff;   /* Write/Read Local Name, Read/Write Conn Accept
                      * Timeout, Read/Write Page Timeout, Read/Write Scan
                      * Enable */
    c[8]  |= 0x3f;   /* Read/Write Page Scan Activity, Inquiry Scan
                      * Activity, Authentication Enable */
    c[9]  |= 0x0f;   /* Read/Write Class of Device, Voice Setting */
    c[10] |= (1u<<5)|(1u<<6)|(1u<<7);  /* Set Controller To Host Flow
                      * Control, Host Buffer Size, Host Num Completed Pkts */
    c[11] |= (1u<<2)|(1u<<3)|(1u<<4);  /* Read Num Supported IAC, Read /
                                          Write Current IAC LAP */
    c[12] |= (1u<<4)|(1u<<5)|(1u<<6)|(1u<<7); /* Inquiry Scan Type,
                                                 Inquiry Mode */
    c[13] |= 0x0f;   /* Page Scan Type, AFH Channel Assessment Mode */
    c[14] |= 1u << 6;                  /* Read Local Extended Features */
    c[17] |= (1u<<0)|(1u<<1)|(1u<<4)|(1u<<5)|(1u<<7);
             /* Read/Write EIR, Read/Write Simple Pairing Mode, Read
              * Inquiry Response TX Power */
    c[18] |= (1u<<0)|(1u<<1)|(1u<<2); /* Write Inquiry TX Power, Read /
                                         Write Default Erroneous Data Rep */
    c[20] |= 1u << 4;                  /* Read Encryption Key Size */
    c[24] |= (1u<<5)|(1u<<6);          /* Read/Write LE Host Supported */
}

static void bredr_event(struct vbt_ll *ll, uint8_t code, const uint8_t *p,
                        uint8_t n)
{
    uint8_t buf[3 + 255];
    buf[0] = HCI_EVT_PKT;
    buf[1] = code;
    buf[2] = n;
    memcpy(buf + 3, p, n);
    send_hci(ll, buf, 3 + n);
}

static bool bredr_add_job(struct vbt_ll *ll, uint8_t kind, const uint8_t *addr)
{
    struct bredr_state *b = &ll->br;
    for (int i = 0; i < BR_JOBS; i++) {
        if (b->jobs[i].active) continue;
        b->jobs[i].active = true;
        b->jobs[i].kind = kind;
        memcpy(b->jobs[i].addr, addr, 6);
        /* Page timeout is in 0.625 ms slots. */
        b->jobs[i].due_ms = ll->now_ms + (b->page_timeout * 5u) / 8u;
        return true;
    }
    return false;
}

static void bredr_finish_job(struct vbt_ll *ll, int i, uint8_t status)
{
    struct bredr_state *b = &ll->br;
    if (b->jobs[i].kind == BR_JOB_CONN) {
        uint8_t e[11] = { status, 0, 0 };
        memcpy(e + 3, b->jobs[i].addr, 6);
        e[9] = 0x01;                  /* ACL */
        e[10] = 0x00;
        bredr_event(ll, EVT_CONN_COMPLETE, e, sizeof(e));
    } else {
        uint8_t e[1 + 6 + 248];
        memset(e, 0, sizeof(e));
        e[0] = status;
        memcpy(e + 1, b->jobs[i].addr, 6);
        bredr_event(ll, EVT_REMOTE_NAME_REQ_COMPLETE, e, sizeof(e));
    }
    b->jobs[i].active = false;
}

static int bredr_find_job(struct vbt_ll *ll, uint8_t kind, const uint8_t *a)
{
    for (int i = 0; i < BR_JOBS; i++)
        if (ll->br.jobs[i].active && ll->br.jobs[i].kind == kind &&
            !memcmp(ll->br.jobs[i].addr, a, 6))
            return i;
    return -1;
}

static void bredr_tick(struct vbt_ll *ll)
{
    struct bredr_state *b = &ll->br;
    if (b->inquiry_active && ll->now_ms >= b->inquiry_end_ms) {
        uint8_t st = HCI_SUCCESS;
        b->inquiry_active = false;
        bredr_event(ll, EVT_INQUIRY_COMPLETE, &st, 1);
    }
    for (int i = 0; i < BR_JOBS; i++)
        if (b->jobs[i].active && ll->now_ms >= b->jobs[i].due_ms)
            bredr_finish_job(ll, i, HCI_PAGE_TIMEOUT);
}

/* Return a 1- or 2-byte setting: [status, value...]. */
static void ret8(struct vbt_ll *ll, uint16_t op, uint8_t v)
{
    uint8_t r[2] = { HCI_SUCCESS, v };
    cmd_complete(ll, op, r, 2);
}

static void ret16(struct vbt_ll *ll, uint16_t op, uint16_t v)
{
    uint8_t r[3] = { HCI_SUCCESS, (uint8_t)v, (uint8_t)(v >> 8) };
    cmd_complete(ll, op, r, 3);
}

static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }

static void ret_ok_addr(struct vbt_ll *ll, uint16_t op, uint8_t st,
                        const uint8_t *a)
{
    uint8_t r[7] = { st };
    memcpy(r + 1, a, 6);
    cmd_complete(ll, op, r, 7);
}

/* Handle one Classic command; false if it isn't one we know. */
static bool bredr_command(struct vbt_ll *ll, uint16_t op, const uint8_t *p,
                          uint8_t n)
{
    struct bredr_state *b = &ll->br;
    static const uint8_t zero6[6];
    const uint8_t *addr = n >= 6 ? p : zero6;

    switch (op) {
    /* ---- Link control ---- */
    case 0x0401:                               /* Inquiry */
        if (b->inquiry_active) { cmd_status(ll, op, HCI_CMD_DISALLOWED); break; }
        cmd_status(ll, op, HCI_SUCCESS);
        b->inquiry_active = true;
        /* Inquiry_Length is in 1.28 s units; finish sooner when long, as
         * there is nothing to find. */
        b->inquiry_end_ms = ll->now_ms +
            (n >= 4 ? (p[3] > 4 ? 4 : p[3]) : 1) * 1280u;
        break;
    case 0x0402:                               /* Inquiry Cancel */
        b->inquiry_active = false;
        cmd_complete_status(ll, op, HCI_SUCCESS);
        break;
    case 0x0405:                               /* Create Connection */
        cmd_status(ll, op, bredr_add_job(ll, BR_JOB_CONN, addr)
                   ? HCI_SUCCESS : HCI_CMD_DISALLOWED);
        break;
    case 0x0408: {                             /* Create Connection Cancel */
        int i = bredr_find_job(ll, BR_JOB_CONN, addr);
        ret_ok_addr(ll, op, i < 0 ? HCI_UNKNOWN_CONN_ID : HCI_SUCCESS, addr);
        if (i >= 0) bredr_finish_job(ll, i, HCI_UNKNOWN_CONN_ID);
        break;
    }
    case 0x0409:                               /* Accept Connection Request */
    case 0x040A:                               /* Reject Connection Request */
        cmd_status(ll, op, HCI_UNKNOWN_CONN_ID);
        break;
    case 0x0419:                               /* Remote Name Request */
        cmd_status(ll, op, bredr_add_job(ll, BR_JOB_NAME, addr)
                   ? HCI_SUCCESS : HCI_CMD_DISALLOWED);
        break;
    case 0x041A: {                             /* Remote Name Request Cancel */
        int i = bredr_find_job(ll, BR_JOB_NAME, addr);
        ret_ok_addr(ll, op, i < 0 ? HCI_UNKNOWN_CONN_ID : HCI_SUCCESS, addr);
        if (i >= 0) bredr_finish_job(ll, i, 0x02);
        break;
    }
    /* ---- Link policy ---- */
    case 0x080E: ret16(ll, op, b->link_policy); break;
    case 0x080F:
        if (n >= 2) b->link_policy = le16(p);
        cmd_complete_status(ll, op, HCI_SUCCESS);
        break;
    /* ---- Controller & baseband ---- */
    case 0x0C05:                               /* Set Event Filter */
    case 0x0C31:                               /* Set Ctrl To Host Flow Ctl */
    case 0x0C33:                               /* Host Buffer Size */
        cmd_complete_status(ll, op, HCI_SUCCESS);
        break;
    case 0x0C35:                               /* Host Num Completed Pkts */
        break;                                 /* never answered */
    case 0x0C09: ret8(ll, op, b->pin_type); break;
    case 0x0C0A: if (n >= 1) b->pin_type = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C0D: {                             /* Read Stored Link Key */
        uint8_t r[5] = { HCI_SUCCESS, 0, 0, 0, 0 };
        cmd_complete(ll, op, r, 5);            /* max 0 stored, 0 read */
        break;
    }
    case 0x0C11: ret8(ll, op, 0); break;       /* Write Stored Link Key */
    case 0x0C12: ret16(ll, op, 0); break;      /* Delete Stored Link Key */
    case 0x0C13:                               /* Write Local Name */
        memset(b->local_name, 0, sizeof(b->local_name));
        memcpy(b->local_name, p, n < 248 ? n : 248);
        cmd_complete_status(ll, op, HCI_SUCCESS);
        break;
    case 0x0C14: {                             /* Read Local Name */
        uint8_t r[249];
        r[0] = HCI_SUCCESS;
        memcpy(r + 1, b->local_name, 248);
        cmd_complete(ll, op, r, sizeof(r));
        break;
    }
    case 0x0C15: ret16(ll, op, b->conn_accept_timeout); break;
    case 0x0C16: if (n >= 2) b->conn_accept_timeout = le16(p);
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C17: ret16(ll, op, b->page_timeout); break;
    case 0x0C18: if (n >= 2 && le16(p)) b->page_timeout = le16(p);
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C19: ret8(ll, op, b->scan_enable); break;
    case 0x0C1A: if (n >= 1) b->scan_enable = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C1B: case 0x0C1D: {                /* Read Page/Inquiry Scan Act */
        uint16_t iv = op == 0x0C1B ? b->page_scan_interval : b->inq_scan_interval;
        uint16_t wn = op == 0x0C1B ? b->page_scan_window : b->inq_scan_window;
        uint8_t r[5] = { HCI_SUCCESS, (uint8_t)iv, (uint8_t)(iv >> 8),
                         (uint8_t)wn, (uint8_t)(wn >> 8) };
        cmd_complete(ll, op, r, 5);
        break;
    }
    case 0x0C1C: if (n >= 4) { b->page_scan_interval = le16(p);
                               b->page_scan_window = le16(p + 2); }
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C1E: if (n >= 4) { b->inq_scan_interval = le16(p);
                               b->inq_scan_window = le16(p + 2); }
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C1F: ret8(ll, op, b->auth_enable); break;
    case 0x0C20: if (n >= 1) b->auth_enable = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C23: {                             /* Read Class of Device */
        uint8_t r[4] = { HCI_SUCCESS };
        memcpy(r + 1, b->class_of_device, 3);
        cmd_complete(ll, op, r, 4);
        break;
    }
    case 0x0C24: if (n >= 3) memcpy(b->class_of_device, p, 3);
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C25: ret16(ll, op, b->voice_setting); break;
    case 0x0C26: if (n >= 2) b->voice_setting = le16(p);
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C38: ret8(ll, op, 1); break;       /* Read Num Supported IAC */
    case 0x0C39: {                             /* Read Current IAC LAP */
        uint8_t r[5] = { HCI_SUCCESS, 1 };
        memcpy(r + 2, b->iac_lap, 3);
        cmd_complete(ll, op, r, 5);
        break;
    }
    case 0x0C3A: if (n >= 4 && p[0] >= 1) memcpy(b->iac_lap, p + 1, 3);
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C42: ret8(ll, op, b->inq_scan_type); break;
    case 0x0C43: if (n >= 1) b->inq_scan_type = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C44: ret8(ll, op, b->inquiry_mode); break;
    case 0x0C45: if (n >= 1) b->inquiry_mode = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C46: ret8(ll, op, b->page_scan_type); break;
    case 0x0C47: if (n >= 1) b->page_scan_type = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C48: ret8(ll, op, b->afh_mode); break;
    case 0x0C49: if (n >= 1) b->afh_mode = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C51: {                             /* Read EIR */
        uint8_t r[242];
        r[0] = HCI_SUCCESS;
        r[1] = b->eir_fec;
        memcpy(r + 2, b->eir, 240);
        cmd_complete(ll, op, r, sizeof(r));
        break;
    }
    case 0x0C52:                               /* Write EIR */
        if (n >= 1) {
            b->eir_fec = p[0];
            memset(b->eir, 0, sizeof(b->eir));
            memcpy(b->eir, p + 1, n - 1 < 240 ? n - 1 : 240);
        }
        cmd_complete_status(ll, op, HCI_SUCCESS);
        break;
    case 0x0C55: ret8(ll, op, b->ssp_mode); break;
    case 0x0C56: if (n >= 1) b->ssp_mode = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C58: ret8(ll, op, 0); break;       /* Inquiry Response TX Pwr */
    case 0x0C59: cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C5A: ret8(ll, op, b->err_data_reporting); break;
    case 0x0C5B: if (n >= 1) b->err_data_reporting = p[0];
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    case 0x0C6C: {                             /* Read LE Host Supported */
        uint8_t r[3] = { HCI_SUCCESS, b->le_host, b->simul_host };
        cmd_complete(ll, op, r, 3);
        break;
    }
    case 0x0C6D: if (n >= 2) { b->le_host = p[0]; b->simul_host = p[1]; }
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
    /* ---- Status ---- */
    case 0x1408: {                             /* Read Encryption Key Size */
        uint16_t h = n >= 2 ? le16(p) & 0x0fff : 0;
        struct ll_conn *c = conn_by_handle(ll, h);
        uint8_t r[4] = { c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID,
                         (uint8_t)h, (uint8_t)(h >> 8), 16 };
        cmd_complete(ll, op, r, 4);
        break;
    }
    /* ---- Informational ---- */
    case 0x1004: {                             /* Read Local Extended Feat */
        uint8_t page = n >= 1 ? p[0] : 0;
        uint8_t r[11] = { HCI_SUCCESS, page, 1 };  /* max page 1 */
        if (page == 0) {
            memcpy(r + 3, BREDR_FEATURES_P0, 8);
        } else if (page == 1) {                /* host features */
            r[3] = (b->ssp_mode ? 0x01 : 0) | (b->le_host ? 0x02 : 0) |
                   (b->simul_host ? 0x04 : 0);
        } else {
            r[0] = 0x12;                       /* Invalid HCI parameters */
        }
        cmd_complete(ll, op, r, sizeof(r));
        break;
    }
    default:
        return false;
    }
    return true;
}

static void dispatch_command(struct vbt_ll *ll, const uint8_t *pkt, size_t len)
{
    if (len < 4) return;
    uint16_t opcode = (uint16_t)(pkt[1] | (pkt[2] << 8));
    uint8_t plen = pkt[3];
    const uint8_t *params = pkt + 4;
    if ((size_t)(4 + plen) > len) plen = (uint8_t)(len - 4);

    switch (opcode) {
    case OP_RESET:
        memset(ll->conns, 0, sizeof(ll->conns));
        ll->state = LL_IDLE;
        ll->adv_enabled = ll->scan_enabled = false;
        bredr_defaults(ll);
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_SET_EVENT_MASK:
    case OP_SET_EVENT_MASK_PAGE2:
    case OP_LE_SET_EVENT_MASK:
    case OP_LE_SET_HOST_CHAN_CLASS:
    case OP_LE_CLEAR_WHITE_LIST:
    case OP_LE_ADD_WHITE_LIST:
    case OP_LE_REMOVE_WHITE_LIST:
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_READ_LOCAL_VERSION: {
        uint8_t r[9] = { HCI_SUCCESS,
                         0x0c,               /* HCI version 5.3 */
                         0x00, 0x00,         /* HCI revision */
                         0x0c,               /* LMP version 5.3 */
                         0x3f, 0x00,         /* manufacturer (test) */
                         0x00, 0x00 };       /* LMP subversion */
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_READ_LOCAL_COMMANDS: {
        /*
         * Advertise ONLY the commands this core actually answers. Claiming
         * everything (all 0xFF) makes the kernel probe commands we don't
         * implement during init — notably the BR/EDR Read Stored Link Key
         * (0x0c0d), whose short "unknown command" reply the kernel rejects
         * ("unexpected cc 0x0c0d length: 1 < 5"), aborting controller
         * setup so the adapter never reaches bluetoothd.
         *
         * Bit positions are (octet, bit) from the Core spec "Supported
         * Commands" table; c[octet] |= 1<<bit. The foundational reads
         * (Read Local Version/Features/Buffer Size/BD_ADDR) are sent by
         * the kernel unconditionally and answered above, so they need no
         * bit here. Everything left 0 is a command the kernel then never
         * sends — the safe direction.
         */
        uint8_t r[65];
        memset(r, 0, sizeof(r));
        r[0] = HCI_SUCCESS;
        uint8_t *c = r + 1;                       /* c[octet], octets 0..63 */
        c[0]  |= 1u << 5;                          /* Disconnect */
        c[2]  |= 1u << 7;                          /* Read Remote Version Info */
        c[5]  |= (1u << 6) | (1u << 7);            /* Set Event Mask; Reset */
        c[22] |= 1u << 2;                          /* Set Event Mask Page 2 */
        /* LE (4.0) commands — all handled by this core: */
        c[25] |= (1u<<0)|(1u<<1)|(1u<<2)|(1u<<4)|(1u<<5)|(1u<<6)|(1u<<7);
                 /* LE Set Event Mask; Read Buffer Size; Read Local Supported
                  * Features; Set Random Address; Set Adv Params; Read Adv
                  * Channel TX Power; Set Adv Data */
        c[26] |= 0xff;
                 /* LE Set Scan Rsp Data; Set Adv Enable; Set Scan Params;
                  * Set Scan Enable; Create Connection; Create Connection
                  * Cancel; Read White List Size; Clear White List */
        c[27] |= (1u<<0)|(1u<<1)|(1u<<2)|(1u<<3)|(1u<<5)|(1u<<6)|(1u<<7);
                 /* LE Add/Remove Device To White List; Connection Update;
                  * Set Host Channel Classification; Read Remote Features;
                  * Encrypt; Rand (Read Channel Map is set below) */
        c[28] |= (1u<<0)|(1u<<1)|(1u<<2)|(1u<<3);
                 /* LE Start Encryption; LTK Request Reply; LTK Request
                  * Negative Reply; Read Supported States */
        c[27] |= 1u << 4;                  /* LE Read Channel Map */
        c[10] |= 1u << 2;                  /* Read Transmit Power Level */
        c[15] |= 1u << 5;                  /* Read RSSI */
        /* The foundational reads, answered in either mode. Hosts send them
         * regardless, but Windows also checks they are advertised. */
        c[14] |= (1u<<3)|(1u<<5)|(1u<<7); /* Read Local Version/Features;
                                             Read Buffer Size */
        c[15] |= 1u << 1;                  /* Read BD_ADDR */
        if (ll->bredr) bredr_supported_commands(c);
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_READ_LOCAL_FEATURES:
    case OP_LE_READ_LOCAL_FEATURES: {
        uint8_t r[9] = { HCI_SUCCESS, 0, 0, 0, 0, 0, 0, 0, 0 };
        if (opcode == OP_LE_READ_LOCAL_FEATURES)
            r[1] = 0x01;                    /* LE Encryption */
        else if (ll->bredr)
            memcpy(r + 1, BREDR_FEATURES_P0, 8);
        else
            r[5] = 0x60;                    /* LE supported, no BR/EDR */
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_READ_BUFFER_SIZE: {
        uint8_t r[8] = { HCI_SUCCESS,
                         LE_ACL_MTU & 0xff, LE_ACL_MTU >> 8,
                         0,                 /* SCO len */
                         LE_ACL_PKTS, 0,    /* ACL pkts */
                         0, 0 };            /* SCO pkts */
        if (ll->bredr) {
            /* Typical dual-mode dongle: 1021-byte ACL, 64-byte SCO. */
            r[1] = BR_ACL_MTU & 0xff; r[2] = BR_ACL_MTU >> 8;
            r[3] = 64; r[6] = 8;
        }
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_LE_READ_BUFFER_SIZE: {
        uint8_t r[4] = { HCI_SUCCESS,
                         LE_ACL_MTU & 0xff, LE_ACL_MTU >> 8, LE_ACL_PKTS };
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_READ_BD_ADDR: {
        uint8_t r[7];
        r[0] = HCI_SUCCESS;
        memcpy(r + 1, ll->public_addr, 6);
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_LE_READ_ADV_TX_POWER: {
        uint8_t r[2] = { HCI_SUCCESS, 0x00 };
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_LE_READ_WHITE_LIST_SIZE: {
        uint8_t r[2] = { HCI_SUCCESS, 8 };
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_LE_READ_SUPPORTED_STATES: {
        uint8_t r[9] = { HCI_SUCCESS, 0xff, 0xff, 0xff, 0xff,
                         0xff, 0xff, 0xff, 0x03 };
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_LE_SET_RANDOM_ADDRESS:
        if (plen >= 6) { memcpy(ll->random_addr, params, 6); ll->random_addr_set = true; }
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_LE_SET_ADV_PARAMETERS:
        if (plen >= 15) {
            ll->adv_interval_ms = 100;   /* nominal; timing is virtual */
            ll->adv_type = params[4];
            ll->adv_own_addr_type = params[5];
            ll->adv_direct_addr_type = params[6];
            memcpy(ll->adv_direct_addr, params + 7, 6);
        }
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_LE_SET_ADV_DATA:
        if (plen >= 1) {
            ll->adv_data_len = params[0] > 31 ? 31 : params[0];
            memcpy(ll->adv_data, params + 1, ll->adv_data_len);
        }
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_LE_SET_SCAN_RSP_DATA:
        if (plen >= 1) {
            ll->scan_rsp_data_len = params[0] > 31 ? 31 : params[0];
            memcpy(ll->scan_rsp_data, params + 1, ll->scan_rsp_data_len);
        }
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_LE_SET_ADV_ENABLE:
        ll->adv_enabled = (plen >= 1 && params[0]);
        if (ll->adv_enabled) { ll->state = LL_ADVERTISING; ll->last_adv_ms = 0; }
        else if (ll->state == LL_ADVERTISING) ll->state = LL_IDLE;
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_LE_SET_SCAN_PARAMETERS:
        if (plen >= 1) {
            ll->scan_type = params[0];
            if (plen >= 6) ll->scan_own_addr_type = params[5];
        }
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_LE_SET_SCAN_ENABLE:
        ll->scan_enabled = (plen >= 1 && params[0]);
        if (ll->scan_enabled) ll->state = LL_SCANNING;
        else if (ll->state == LL_SCANNING) ll->state = LL_IDLE;
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        break;

    case OP_LE_CREATE_CONN:
        handle_le_create_conn(ll, params, plen);
        break;

    case OP_LE_CREATE_CONN_CANCEL:
        if (ll->state == LL_INITIATING) ll->state = LL_IDLE;
        cmd_complete_status(ll, opcode, HCI_SUCCESS);
        /* Spec: also send LE Connection Complete with Unknown Conn ID. */
        break;

    case OP_LE_CONN_UPDATE: {
        cmd_status(ll, opcode, HCI_SUCCESS);
        if (plen >= 2) {
            uint16_t h = (uint16_t)(params[0] | (params[1] << 8));
            struct ll_conn *c = conn_by_handle(ll, h);
            if (c) {
                uint8_t p[16];
                p[0] = HCI_EVT_PKT; p[1] = EVT_LE_META; p[2] = 0;
                int n = 3;
                p[n++] = SUB_LE_CONN_UPDATE_COMPLETE;
                p[n++] = HCI_SUCCESS;
                p[n++] = (uint8_t)(h & 0xff); p[n++] = (uint8_t)(h >> 8);
                p[n++] = 0x18; p[n++] = 0x00;   /* interval */
                p[n++] = 0x00; p[n++] = 0x00;   /* latency */
                p[n++] = 0x2a; p[n++] = 0x00;   /* timeout */
                p[2] = (uint8_t)(n - 3);
                send_hci(ll, p, n);
            }
        }
        break;
    }

    /* Per-connection reads hosts make once a link is up. Windows sends
     * LE Read Channel Map right after LE Connection Complete and drops the
     * connection if it fails. The medium has no channels or path loss, so
     * report all data channels used, a fixed RSSI and 0 dBm. */
    case OP_LE_READ_CHANNEL_MAP:
    case OP_READ_RSSI:
    case OP_READ_TX_POWER_LEVEL: {
        uint16_t h = plen >= 2 ? (uint16_t)((params[0] | params[1] << 8) & 0x0fff) : 0;
        uint8_t r[8] = { conn_by_handle(ll, h) ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID,
                         (uint8_t)h, (uint8_t)(h >> 8) };
        if (opcode == OP_LE_READ_CHANNEL_MAP) {
            r[3] = r[4] = r[5] = r[6] = 0xff; r[7] = 0x1f;   /* ch 0..36 */
            cmd_complete(ll, opcode, r, 8);
        } else {
            r[3] = opcode == OP_READ_RSSI ? (uint8_t)(int8_t)-50 : 0;
            cmd_complete(ll, opcode, r, 4);
        }
        break;
    }
    case OP_LE_READ_REMOTE_FEATURES: {
        cmd_status(ll, opcode, HCI_SUCCESS);
        if (plen >= 2) {
            uint16_t h = (uint16_t)(params[0] | (params[1] << 8));
            uint8_t p[16];
            int n = 0;
            p[n++] = HCI_EVT_PKT; p[n++] = EVT_LE_META; p[n++] = 0;
            p[n++] = SUB_LE_READ_REMOTE_FEAT_CMPL;
            p[n++] = HCI_SUCCESS;
            p[n++] = (uint8_t)(h & 0xff); p[n++] = (uint8_t)(h >> 8);
            p[n++] = 0x01; for (int i = 0; i < 7; i++) p[n++] = 0x00;
            p[2] = (uint8_t)(n - 3);
            send_hci(ll, p, n);
        }
        break;
    }

    case OP_LE_RAND: {
        uint8_t r[9];
        r[0] = HCI_SUCCESS;
        uint32_t a = ll_rand32(ll), b = ll_rand32(ll);
        memcpy(r + 1, &a, 4);
        memcpy(r + 5, &b, 4);
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }
    case OP_LE_ENCRYPT: {
        /* No real crypto on a trusted medium — echo the plaintext block so
         * the host's key-generation flow proceeds deterministically. */
        uint8_t r[17];
        r[0] = HCI_SUCCESS;
        if (plen >= 32) memcpy(r + 1, params + 16, 16);
        else memset(r + 1, 0, 16);
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }

    case OP_LE_START_ENCRYPTION: {
        /* Central starts encryption: kick off the LL handshake. */
        cmd_status(ll, opcode, HCI_SUCCESS);
        if (plen >= 2) {
            uint16_t h = (uint16_t)(params[0] | (params[1] << 8));
            struct ll_conn *c = conn_by_handle(ll, h);
            if (c) {
                c->encrypting = true;
                uint8_t req[22] = {0};   /* Rand(8) EDIV(2) SKDm(8) IVm(4) */
                if (plen >= 28) memcpy(req, params + 2, 10);
                send_ll_control(ll, c, LL_ENC_REQ, req, sizeof(req));
            }
        }
        break;
    }

    case OP_LE_LTK_REQ_REPLY: {
        /* Peripheral host supplied the LTK: continue the handshake by
         * sending START_ENC_REQ to the central. */
        uint16_t h = 0;
        if (plen >= 2) h = (uint16_t)(params[0] | (params[1] << 8));
        struct ll_conn *c = conn_by_handle(ll, h);
        uint8_t r[3];
        r[0] = HCI_SUCCESS;
        r[1] = (uint8_t)(h & 0xff); r[2] = (uint8_t)(h >> 8);
        cmd_complete(ll, opcode, r, sizeof(r));
        if (c) send_ll_control(ll, c, LL_START_ENC_REQ, NULL, 0);
        break;
    }
    case OP_LE_LTK_REQ_NEG_REPLY: {
        uint16_t h = 0;
        if (plen >= 2) h = (uint16_t)(params[0] | (params[1] << 8));
        uint8_t r[3] = { HCI_SUCCESS, (uint8_t)(h & 0xff), (uint8_t)(h >> 8) };
        cmd_complete(ll, opcode, r, sizeof(r));
        break;
    }

    case OP_DISCONNECT: {
        cmd_status(ll, opcode, HCI_SUCCESS);
        if (plen >= 3) {
            uint16_t h = (uint16_t)(params[0] | (params[1] << 8));
            uint8_t reason = params[2];
            struct ll_conn *c = conn_by_handle(ll, h);
            if (c) {
                uint8_t rb[1] = { reason };
                send_ll_control(ll, c, LL_TERMINATE_IND, rb, 1);
                c->active = false;
                evt_disconn_complete(ll, h, HCI_CONN_TERM_LOCAL_HOST);
            }
        }
        break;
    }

    case OP_READ_REMOTE_VERSION: {
        cmd_status(ll, opcode, HCI_SUCCESS);
        if (plen >= 2) {
            uint16_t h = (uint16_t)(params[0] | (params[1] << 8));
            uint8_t p[11];
            p[0] = HCI_EVT_PKT; p[1] = EVT_READ_REMOTE_VERSION_CMPL; p[2] = 8;
            p[3] = HCI_SUCCESS;
            p[4] = (uint8_t)(h & 0xff); p[5] = (uint8_t)(h >> 8);
            p[6] = 0x0c; p[7] = 0x3f; p[8] = 0x00; p[9] = 0x00; p[10] = 0x00;
            send_hci(ll, p, 11);
        }
        break;
    }

    default:
        if (ll->bredr && bredr_command(ll, opcode, params, plen))
            break;
        /* Unknown / unimplemented command. */
        if ((opcode >> 10) == 0x08 || (opcode >> 10) == 0x03 ||
            (opcode >> 10) == 0x04)
            cmd_complete_status(ll, opcode, HCI_UNKNOWN_COMMAND);
        else
            cmd_complete_status(ll, opcode, HCI_UNKNOWN_COMMAND);
        break;
    }
}

/* ================================================================
 *  Public entry points
 * ================================================================ */
struct vbt_ll *vbt_ll_new(const struct vbt_ll_ops *ops, const uint8_t bdaddr[6])
{
    struct vbt_ll *ll = calloc(1, sizeof(*ll));
    if (!ll) return NULL;
    ll->ops = *ops;
    memcpy(ll->public_addr, bdaddr, 6);
    ll->num_hci_cmd = 1;
    ll->adv_interval_ms = ADV_INTERVAL_MS_DEFAULT;
    bredr_defaults(ll);
    /* Seed the PRNG from the address so Access Addresses differ per node. */
    ll->next_aa = 0x811c9dc5u;
    for (int i = 0; i < 6; i++) ll->next_aa = ll->next_aa * 33u + bdaddr[i];
    return ll;
}

void vbt_ll_free(struct vbt_ll *ll) { free(ll); }

const uint8_t *vbt_ll_bdaddr(const struct vbt_ll *ll) { return ll->public_addr; }

void vbt_ll_hci_from_host(struct vbt_ll *ll, const uint8_t *pkt, size_t len)
{
    if (len < 1) return;
    switch (pkt[0]) {
    case HCI_CMD_PKT: dispatch_command(ll, pkt, len); break;
    case HCI_ACL_PKT: handle_acl_from_host(ll, pkt, len); break;
    default: break;   /* SCO not supported */
    }
}

void vbt_ll_pdu_from_medium(struct vbt_ll *ll, const struct vbt_frame_hdr *hdr,
                            const uint8_t *pdu, size_t pdu_len)
{
    if (pdu_len < 2) return;

    if (hdr->ll_type == VBT_LL_ADV) {
        uint8_t type = pdu[0] & VBT_ADV_PDU_TYPE_MASK;
        uint8_t txadd = (pdu[0] & (1u << 6)) ? 1 : 0;
        uint8_t body_len = pdu[1];
        const uint8_t *body = pdu + 2;
        if ((size_t)(2 + body_len) > pdu_len) body_len = (uint8_t)(pdu_len - 2);

        switch (type) {
        case VBT_ADV_IND:
        case VBT_ADV_DIRECT_IND:
        case VBT_ADV_NONCONN_IND:
        case VBT_ADV_SCAN_IND: {
            if (body_len < 6) return;
            const uint8_t *adva = body;
            const uint8_t *ad = body + 6;
            uint8_t ad_len = (uint8_t)(body_len - 6);

            /* Initiating: is this our target advertiser? */
            if (ll->state == LL_INITIATING &&
                (type == VBT_ADV_IND || type == VBT_ADV_DIRECT_IND) &&
                memcmp(adva, ll->init_peer_addr, 6) == 0) {
                struct ll_conn *c = conn_alloc(ll);
                if (c) {
                    c->access_addr = (ll_rand32(ll) & 0x7fffffff) | 0x00400000;
                    if (c->access_addr == VBT_ADV_ACCESS_ADDR) c->access_addr ^= 0x1;
                    c->role = 0;                     /* central */
                    c->peer_addr_type = txadd;
                    memcpy(c->peer_addr, adva, 6);
                    send_connect_ind(ll, adva, txadd, c);
                    ll->state = LL_IDLE;
                    ll->scan_enabled = false;
                    evt_le_conn_complete(ll, c, HCI_SUCCESS);
                }
                return;
            }

            /* Scanning: report to host. */
            if (ll->scan_enabled) {
                uint8_t evt = (type == VBT_ADV_IND) ? 0x00 :
                              (type == VBT_ADV_DIRECT_IND) ? 0x01 :
                              (type == VBT_ADV_SCAN_IND) ? 0x02 : 0x03;
                report_adv(ll, evt, txadd, adva, ad, ad_len, hdr->rssi);
                /* Active scanning: solicit a scan response. */
                if (ll->scan_type == 1 &&
                    (type == VBT_ADV_IND || type == VBT_ADV_SCAN_IND)) {
                    const uint8_t *sa =
                        own_source_addr(ll, ll->scan_own_addr_type);
                    uint8_t st = own_source_addr_type(ll, ll->scan_own_addr_type);
                    uint8_t req[2 + 12];
                    req[0] = (uint8_t)(VBT_SCAN_REQ | (st ? (1u << 6) : 0)
                                       | (txadd ? (1u << 7) : 0));
                    req[1] = 12;
                    memcpy(req + 2, sa, 6);
                    memcpy(req + 8, adva, 6);
                    send_adv_pdu(ll, VBT_CHAN_ADV_37, sa, st, req, 14);
                }
            }
            return;
        }
        case VBT_SCAN_REQ: {
            /* We are advertising: reply if the request targets us. */
            if (ll->adv_enabled && body_len >= 12) {
                const uint8_t *adva = body + 6;
                const uint8_t *self = own_source_addr(ll, ll->adv_own_addr_type);
                if (memcmp(adva, self, 6) == 0)
                    send_scan_rsp(ll, body);
            }
            return;
        }
        case VBT_SCAN_RSP: {
            if (ll->scan_enabled && body_len >= 6) {
                const uint8_t *adva = body;
                const uint8_t *ad = body + 6;
                report_adv(ll, 0x04, txadd, adva, ad,
                           (uint8_t)(body_len - 6), hdr->rssi);
            }
            return;
        }
        case VBT_CONNECT_IND: {
            /* We are advertising: did someone connect to us? */
            if (!ll->adv_enabled || body_len < 34) return;
            const uint8_t *inita = body;
            const uint8_t *adva = body + 6;
            const uint8_t *self = own_source_addr(ll, ll->adv_own_addr_type);
            if (memcmp(adva, self, 6) != 0) return;
            struct ll_conn *c = conn_alloc(ll);
            if (!c) return;
            memcpy(&c->access_addr, body + 12, 4);
            c->role = 1;                             /* peripheral */
            c->peer_addr_type = (pdu[0] & (1u << 6)) ? 1 : 0;
            memcpy(c->peer_addr, inita, 6);
            ll->adv_enabled = false;
            ll->state = LL_IDLE;
            evt_le_conn_complete(ll, c, HCI_SUCCESS);
            return;
        }
        default:
            return;
        }
    }

    if (hdr->ll_type == VBT_LL_DATA) {
        struct ll_conn *c = conn_by_aa(ll, hdr->access_addr);
        if (!c) return;
        uint8_t llid = pdu[0] & 0x03;
        uint8_t body_len = pdu[1];
        if ((size_t)(2 + body_len) > pdu_len) body_len = (uint8_t)(pdu_len - 2);
        if (llid == LLID_CONTROL) {
            handle_ll_control(ll, c, pdu + 2, body_len);
        } else if (llid == LLID_START || llid == LLID_CONT) {
            if (body_len > 0)
                acl_to_host(ll, c->handle, pdu + 2, body_len);
        }
        return;
    }
}

void vbt_ll_set_bredr(struct vbt_ll *ll, bool on) { ll->bredr = on; }

void vbt_ll_tick(struct vbt_ll *ll, uint64_t now_ms)
{
    ll->now_ms = now_ms;
    if (ll->bredr) bredr_tick(ll);
    if (ll->adv_enabled) {
        if (ll->last_adv_ms == 0 ||
            now_ms - ll->last_adv_ms >= ll->adv_interval_ms) {
            emit_advertisement(ll);
            ll->last_adv_ms = now_ms;
        }
    }
}
