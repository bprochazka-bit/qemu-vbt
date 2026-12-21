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
/* LE supervision. An idle link sends an empty data PDU (what real LE sends
 * every connection event) this often; a link that hears nothing for its
 * supervision timeout ends with Connection Timeout. The timeout is the one
 * the central's host asked for, but never under LE_STO_FLOOR_MS: a busy
 * Nyxus can stall a tick for a few hundred ms, and BlueZ asks for 420 ms.
 * It is enforced only once the peer has sent a keepalive, so a controller
 * that predates them (a VM not yet restarted) keeps its links. */
#define LE_ALIVE_MS                   250
#define LE_STO_FLOOR_MS               2000
#define LE_STO_DEFAULT                0x002a   /* 420 ms */

/* Classic (BR/EDR) settings the host writes and reads back, and the
 * inquiry, pages and name requests under way. */
#define BR_JOBS 4
#define BR_INCOMING 4
#define BR_INQ_SEEN 32
struct bredr_state {
    uint8_t  local_name[248];
    uint8_t  class_of_device[3];
    uint8_t  scan_enable, auth_enable, pin_type, inquiry_mode;
    uint8_t  inq_scan_type, page_scan_type, ssp_mode, afh_mode;
    uint8_t  err_data_reporting, le_host, simul_host, num_iac, sc_host;
    uint8_t  iac_lap[2][3];
    uint8_t  eir_fec, eir[240];
    uint16_t page_timeout, conn_accept_timeout, voice_setting, link_policy;
    uint16_t page_scan_interval, page_scan_window;
    uint16_t inq_scan_interval, inq_scan_window;
    bool     inquiry_active;
    uint64_t inquiry_end_ms, inq_next_ms;
    uint8_t  inq_lap[3], inq_max, inq_seen_n;
    uint8_t  inq_seen[BR_INQ_SEEN][6];
    struct {                      /* our pages and name requests */
        bool     active;
        uint8_t  kind;            /* BR_JOB_CONN / BR_JOB_NAME */
        uint8_t  addr[6];
        uint32_t link;
        uint64_t due_ms;
    } jobs[BR_JOBS];
    struct {                      /* pages to us the host hasn't answered */
        bool     active;
        uint8_t  addr[6];
        uint32_t link;
        uint8_t  feats, allow_switch;
        uint64_t due_ms;
    } incoming[BR_INCOMING];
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

    /* Classic links (br): access_addr holds the link id. */
    bool        br;
    uint8_t     peer_feats;      /* peer host features (ext. page 1) */
    uint8_t     mode;            /* 0 active, 2 sniff */
    uint16_t    link_policy, pkt_type, lsto, flush_to;
    uint8_t     key[16];         /* link key in use */
    bool        key_set, authed;
    bool        host_auth;       /* our host awaits Authentication Complete */
    uint8_t     sec;             /* SEC_* transaction state */
    bool        sec_initiator;
    uint8_t     method;          /* PAIR_* association model */
    uint8_t     io[3], peer_io[3];          /* IO cap, OOB, auth req */
    uint8_t     nonce[16], peer_nonce[16];
    uint8_t     au_rand[16];
    bool        local_done, local_ok, peer_done, peer_ok;
    uint32_t    local_val, peer_val;
    uint64_t    last_rx_ms, last_tx_ms;     /* supervision */
    uint16_t    le_sto;          /* LE supervision timeout, 10 ms units */
    bool        peer_alive;      /* LE peer sends keepalives (empty PDUs) */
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
    uint16_t    init_sto;        /* supervision timeout asked for (10 ms) */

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
        if (ll->conns[i].active && !ll->conns[i].br &&
            ll->conns[i].access_addr == aa)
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
    p[n++] = (uint8_t)c->le_sto; p[n++] = (uint8_t)(c->le_sto >> 8);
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
    c->last_tx_ms = ll->now_ms;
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

static void evt_le_conn_update(struct vbt_ll *ll, struct ll_conn *c)
{
    uint8_t p[14] = { HCI_EVT_PKT, EVT_LE_META, 10, SUB_LE_CONN_UPDATE_COMPLETE,
                      HCI_SUCCESS, (uint8_t)c->handle, (uint8_t)(c->handle >> 8),
                      0x18, 0x00,                      /* interval 30 ms */
                      0x00, 0x00,                      /* latency */
                      (uint8_t)c->le_sto, (uint8_t)(c->le_sto >> 8) };
    send_hci(ll, p, 13);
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
    pdu[28] = (uint8_t)c->le_sto;                     /* Timeout */
    pdu[29] = (uint8_t)(c->le_sto >> 8);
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

static void br_acl_tx(struct vbt_ll *ll, struct ll_conn *c, uint8_t pb,
                      const uint8_t *d, uint16_t n);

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
    if (c->br) {
        br_acl_tx(ll, c, (uint8_t)((hf >> 12) & 0x3), pkt + 5, dlen);
        evt_num_completed(ll, handle, 1);
        return;
    }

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
        if (plen >= 1 + 11) {
            uint16_t sto = (uint16_t)(payload[8] | payload[9] << 8);
            if (sto) c->le_sto = sto;
            evt_le_conn_update(ll, c);
        }
        break;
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
    /* ... ConnIntervalMin(2) Max(2) Latency(2) SupervisionTimeout(2) ... */
    ll->init_sto = plen >= 21 ? (uint16_t)(params[19] | params[20] << 8) : 0;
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
 *  writes, so host init completes on Windows and BlueZ.
 *
 *  Dual-mode controllers on one medium also talk Classic to each other
 *  (VBT_LL_BR frames, see vbt.h): inquiry (standard, RSSI and extended
 *  results), page / accept / reject, remote name, ACL links with
 *  fragmentation, role switch, sniff, and security: link-key
 *  authentication, Secure Simple Pairing (Just Works, numeric comparison,
 *  passkey entry), legacy PIN pairing and encryption. As for LE, the
 *  security is modelled, not cryptographic: the medium is trusted. A
 *  device nobody answers for still ends in Page Timeout. No SCO/eSCO.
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
#define EVT_INQUIRY_RESULT            0x02
#define EVT_CONN_COMPLETE             0x03
#define EVT_CONN_REQUEST              0x04
#define EVT_AUTH_COMPLETE             0x06
#define EVT_REMOTE_NAME_REQ_COMPLETE  0x07
#define EVT_READ_REMOTE_FEATURES_CMPL 0x0B
#define EVT_QOS_SETUP_COMPLETE        0x0D
#define EVT_ROLE_CHANGE               0x12
#define EVT_MODE_CHANGE               0x14
#define EVT_PIN_CODE_REQUEST          0x16
#define EVT_LINK_KEY_REQUEST          0x17
#define EVT_LINK_KEY_NOTIFICATION     0x18
#define EVT_READ_CLOCK_OFFSET_CMPL    0x1C
#define EVT_CONN_PKT_TYPE_CHANGED     0x1D
#define EVT_INQUIRY_RESULT_RSSI       0x22
#define EVT_READ_REMOTE_EXT_FEAT_CMPL 0x23
#define EVT_EXT_INQUIRY_RESULT        0x2F
#define EVT_IO_CAP_REQUEST            0x31
#define EVT_IO_CAP_RESPONSE           0x32
#define EVT_USER_CONFIRM_REQUEST      0x33
#define EVT_USER_PASSKEY_REQUEST      0x34
#define EVT_SIMPLE_PAIRING_COMPLETE   0x36
#define EVT_USER_PASSKEY_NOTIFICATION 0x3B
#define EVT_REMOTE_HOST_FEATURES      0x3D
#define HCI_PAGE_TIMEOUT              0x04
#define HCI_AUTH_FAILURE              0x05
#define HCI_KEY_MISSING               0x06
#define HCI_CONN_EXISTS               0x0B
#define HCI_CMD_DISALLOWED            0x0C
#define HCI_LIMITED_RESOURCES         0x0D
#define HCI_ACCEPT_TIMEOUT            0x10
#define HCI_UNSUPPORTED_FEATURE       0x11
#define HCI_INVALID_PARAMS            0x12
#define HCI_POWER_OFF                 0x15
#define HCI_PAIRING_NOT_ALLOWED       0x18
#define HCI_LMP_COLLISION             0x23
#define HCI_SSP_NOT_SUPPORTED         0x37

/* One medium frame holds at most this much of an ACL packet; longer
 * packets go as several frames, delivered as start + continuations. */
#define BR_ACL_CHUNK  (VBT_MAX_PDU_SIZE - VBT_BR_HDR - 1)
#define BR_INQUIRY_REPEAT_MS          1280
#define BR_GIAC                       0x9e8b33u

enum { BR_JOB_CONN = 1, BR_JOB_NAME = 2 };

/* Security transaction on one link (ll_conn.sec). */
enum {
    SEC_IDLE = 0,
    SEC_KEY_REQ,        /* we asked our host for the link key (initiator) */
    SEC_WAIT_SRES,      /* challenge sent, waiting for the answer */
    SEC_RESP_KEY_REQ,   /* peer challenged us; our host has the key req */
    SEC_WAIT_RESULT,    /* answered a challenge, waiting for the verdict */
    SEC_IOCAP_REQ,      /* our host has an IO Capability Request */
    SEC_WAIT_PAIR_RSP,  /* sent our IO capabilities, waiting for theirs */
    SEC_USER,           /* confirm / passkey / PIN from both hosts */
};
enum { PAIR_NC = 0, PAIR_PASSKEY, PAIR_LEGACY };

/* Supervision: an idle link sends a keepalive this often, and a link that
 * hears nothing for its supervision timeout ends (Connection Timeout), so
 * a peer that vanished (VM killed, hub restarted) doesn't leave it open. */
#define BR_ALIVE_MS                   1000

static const uint8_t ZERO6[6];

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
    b->iac_lap[0][0] = 0x33; b->iac_lap[0][1] = 0x8b; b->iac_lap[0][2] = 0x9e;
}

/* Supported Commands bits (octet, bit) for everything bredr_command()
 * answers, from the Core spec table (checked against Bumble's). */
static void bredr_supported_commands(uint8_t *c)
{
    c[0]  |= (1u<<0)|(1u<<1)|(1u<<4)|(1u<<5)|(1u<<7); /* Inquiry, Inquiry
                    Cancel, Create Connection, Disconnect, Create Conn Cancel */
    c[1]  |= 0xff;   /* Accept / Reject Connection Request, Link Key and PIN
                      * (Negative) Replies, Change Packet Type, Auth Req */
    c[2]  |= (1u<<0)|(1u<<3)|(1u<<4)|(1u<<5)|(1u<<6)|(1u<<7);
             /* Set Connection Encryption, Remote Name Request (+ Cancel),
              * Read Remote Supported / Extended Features / Version */
    c[3]  |= 1u << 0;                  /* Read Clock Offset */
    c[4]  |= (1u<<2)|(1u<<3)|(1u<<6)|(1u<<7); /* Sniff, Exit Sniff, QoS
                                                 Setup, Role Discovery */
    c[5]  |= 0x1f;   /* Switch Role, Read/Write Link Policy, Read/Write
                      * Default Link Policy */
    c[6]  |= (1u<<0)|(1u<<2)|(1u<<3)|(1u<<5)|(1u<<6)|(1u<<7);
             /* Set Event Filter, Read/Write PIN Type, Read/Write/Delete
              * Stored Link Key */
    c[7]  |= 0xff;   /* Write/Read Local Name, Read/Write Conn Accept
                      * Timeout, Read/Write Page Timeout, Read/Write Scan
                      * Enable */
    c[8]  |= 0x3f;   /* Read/Write Page Scan Activity, Inquiry Scan
                      * Activity, Authentication Enable */
    c[9]  |= 0x3f;   /* Read/Write Class of Device, Voice Setting,
                      * Automatic Flush Timeout */
    c[10] |= (1u<<5)|(1u<<6)|(1u<<7);  /* Set Controller To Host Flow
                      * Control, Host Buffer Size, Host Num Completed Pkts */
    c[11] |= 0x1f;   /* Read/Write Link Supervision Timeout, Read Num
                      * Supported IAC, Read / Write Current IAC LAP */
    c[12] |= (1u<<4)|(1u<<5)|(1u<<6)|(1u<<7); /* Inquiry Scan Type,
                                                 Inquiry Mode */
    c[13] |= 0x0f;   /* Page Scan Type, AFH Channel Assessment Mode */
    c[14] |= 1u << 6;                  /* Read Local Extended Features */
    c[15] |= 1u << 4;                  /* Read Link Quality */
    c[17] |= (1u<<0)|(1u<<1)|(1u<<4)|(1u<<5)|(1u<<6);
             /* Read/Write EIR, Sniff Subrating, Read/Write Simple
              * Pairing Mode */
    c[18] |= 0x0f | (1u<<7);  /* Read Inquiry Response TX Power, Write
             * Inquiry TX Power, Read/Write Default Erroneous Data
             * Reporting, IO Capability Request Reply */
    c[19] |= 0x0f;   /* User Confirmation / Passkey (Negative) Replies */
    c[20] |= (1u<<3)|(1u<<4);  /* IO Capability Request Negative Reply,
                                  Read Encryption Key Size */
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

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* Events that carry just the peer's address. */
static void evt_addr(struct vbt_ll *ll, uint8_t code, const uint8_t *addr)
{
    bredr_event(ll, code, addr, 6);
}

static void evt_handle(struct vbt_ll *ll, uint8_t code, uint8_t status,
                       uint16_t h)
{
    uint8_t e[3] = { status, (uint8_t)h, (uint8_t)(h >> 8) };
    bredr_event(ll, code, e, 3);
}

static void evt_conn_complete(struct vbt_ll *ll, uint8_t status, uint16_t h,
                              const uint8_t *addr)
{
    uint8_t e[11] = { status, (uint8_t)h, (uint8_t)(h >> 8) };
    memcpy(e + 3, addr, 6);
    e[9] = 0x01;                      /* ACL */
    e[10] = 0x00;                     /* not encrypted */
    bredr_event(ll, EVT_CONN_COMPLETE, e, sizeof(e));
}

static void evt_role_change(struct vbt_ll *ll, const uint8_t *addr,
                            uint8_t role)
{
    uint8_t e[8] = { HCI_SUCCESS };
    memcpy(e + 1, addr, 6);
    e[7] = role;
    bredr_event(ll, EVT_ROLE_CHANGE, e, sizeof(e));
}

static void evt_enc_change(struct vbt_ll *ll, uint8_t status, uint16_t h,
                           uint8_t on)
{
    uint8_t e[4] = { status, (uint8_t)h, (uint8_t)(h >> 8), on };
    bredr_event(ll, EVT_ENCRYPT_CHANGE, e, sizeof(e));
}

static void evt_mode_change(struct vbt_ll *ll, uint16_t h, uint8_t mode,
                            uint16_t interval)
{
    uint8_t e[6] = { HCI_SUCCESS, (uint8_t)h, (uint8_t)(h >> 8), mode,
                     (uint8_t)interval, (uint8_t)(interval >> 8) };
    bredr_event(ll, EVT_MODE_CHANGE, e, sizeof(e));
}

static void evt_spc(struct vbt_ll *ll, uint8_t status, const uint8_t *addr)
{
    uint8_t e[7] = { status };
    memcpy(e + 1, addr, 6);
    bredr_event(ll, EVT_SIMPLE_PAIRING_COMPLETE, e, sizeof(e));
}

/* A stable mix both controllers compute alike, for link keys, challenge
 * answers and comparison values. Not cryptography: the medium is trusted
 * (FNV-1a, then SplitMix64 per 8 output bytes). */
static void br_hash(uint8_t *out, size_t outlen, uint8_t tag,
                    const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
    uint64_t h = 0xcbf29ce484222325ull ^ tag;
    for (size_t i = 0; i < an; i++) { h ^= a[i]; h *= 0x100000001b3ull; }
    for (size_t i = 0; i < bn; i++) { h ^= b[i]; h *= 0x100000001b3ull; }
    for (size_t o = 0; o < outlen; o += 8) {
        uint64_t z = (h += 0x9e3779b97f4a7c15ull);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
        z ^= z >> 31;
        for (size_t k = 0; k < 8 && o + k < outlen; k++)
            out[o + k] = (uint8_t)(z >> (8 * k));
    }
}

static void br_random(struct vbt_ll *ll, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i += 4) {
        uint32_t r = ll_rand32(ll);
        for (size_t k = 0; k < 4 && i + k < n; k++)
            out[i + k] = (uint8_t)(r >> (8 * k));
    }
}

/* Our host's features (extended features page 1) as peers see them. */
static uint8_t br_host_feats(const struct vbt_ll *ll)
{
    return (uint8_t)((ll->br.ssp_mode ? 0x01 : 0) | (ll->br.le_host ? 0x02 : 0) |
                     (ll->br.simul_host ? 0x04 : 0));
}

static void br_send(struct vbt_ll *ll, uint8_t type, const uint8_t *dst,
                    uint32_t link, const uint8_t *body, size_t n)
{
    uint8_t pdu[VBT_MAX_PDU_SIZE];
    struct vbt_frame_hdr h;
    if (VBT_BR_HDR + n > sizeof(pdu)) return;
    pdu[0] = type;
    memcpy(pdu + 1, dst, 6);
    if (n) memcpy(pdu + VBT_BR_HDR, body, n);
    fill_hdr(ll, &h, VBT_LL_BR, link, 0, ll->public_addr, 0,
             (uint16_t)(VBT_BR_HDR + n));
    if (ll->ops.pdu_to_medium)
        ll->ops.pdu_to_medium(ll->ops.ctx, &h, pdu, VBT_BR_HDR + n);
}

static void br_lmp(struct vbt_ll *ll, struct ll_conn *c, uint8_t op,
                   const uint8_t *p, size_t n)
{
    uint8_t b[1 + 32];
    if (n > 32) return;
    b[0] = op;
    if (n) memcpy(b + 1, p, n);
    br_send(ll, VBT_BR_LMP, c->peer_addr, c->access_addr, b, 1 + n);
    c->last_tx_ms = ll->now_ms;
}

/* The Classic link to addr (and with this link id, unless 0). */
static struct ll_conn *br_conn(struct vbt_ll *ll, const uint8_t *addr,
                               uint32_t link)
{
    for (int i = 0; i < VBT_LL_MAX_CONN; i++) {
        struct ll_conn *c = &ll->conns[i];
        if (c->active && c->br && !memcmp(c->peer_addr, addr, 6) &&
            (!link || c->access_addr == link))
            return c;
    }
    return NULL;
}

static struct ll_conn *br_conn_handle(struct vbt_ll *ll, const uint8_t *p,
                                      uint8_t n)
{
    struct ll_conn *c = n >= 2 ? conn_by_handle(ll, (uint16_t)((p[0] | p[1] << 8) & 0x0fff)) : NULL;
    return c && c->br ? c : NULL;
}

static struct ll_conn *br_link_up(struct vbt_ll *ll, const uint8_t *addr,
                                  uint32_t link, uint8_t role, uint8_t feats)
{
    struct ll_conn *c = conn_alloc(ll);
    if (!c) return NULL;
    c->br = true;
    c->access_addr = link;
    c->role = role;
    c->peer_addr_type = 0;
    memcpy(c->peer_addr, addr, 6);
    c->peer_feats = feats;
    c->link_policy = ll->br.link_policy;
    c->pkt_type = 0xcc18;
    c->lsto = 0x7d00;                  /* 20 s */
    c->flush_to = 0;
    c->last_rx_ms = c->last_tx_ms = ll->now_ms;
    return c;
}

static bool bredr_add_job(struct vbt_ll *ll, uint8_t kind, const uint8_t *addr,
                          uint32_t link)
{
    struct bredr_state *b = &ll->br;
    for (int i = 0; i < BR_JOBS; i++) {
        if (b->jobs[i].active) continue;
        b->jobs[i].active = true;
        b->jobs[i].kind = kind;
        b->jobs[i].link = link;
        memcpy(b->jobs[i].addr, addr, 6);
        /* Page timeout is in 0.625 ms slots. */
        b->jobs[i].due_ms = ll->now_ms + (b->page_timeout * 5u) / 8u;
        return true;
    }
    return false;
}

/* End a page or name request: a Connection Complete or Remote Name
 * Request Complete with this status (and name, for a name that came). */
static void bredr_finish_job(struct vbt_ll *ll, int i, uint8_t status,
                             const uint8_t *name)
{
    struct bredr_state *b = &ll->br;
    if (b->jobs[i].kind == BR_JOB_CONN) {
        evt_conn_complete(ll, status, 0, b->jobs[i].addr);
    } else {
        uint8_t e[1 + 6 + 248];
        memset(e, 0, sizeof(e));
        e[0] = status;
        memcpy(e + 1, b->jobs[i].addr, 6);
        if (name) memcpy(e + 7, name, 248);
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

static int br_find_incoming(struct vbt_ll *ll, const uint8_t *a)
{
    for (int i = 0; i < BR_INCOMING; i++)
        if (ll->br.incoming[i].active &&
            !memcmp(ll->br.incoming[i].addr, a, 6))
            return i;
    return -1;
}

/* Answer a page we were asked about: accept (status 0) or refuse. */
static void br_page_answer(struct vbt_ll *ll, int i, uint8_t status,
                           uint8_t want_central)
{
    struct bredr_state *b = &ll->br;
    uint8_t addr[6];
    uint32_t link = b->incoming[i].link;
    memcpy(addr, b->incoming[i].addr, 6);
    uint8_t feats = b->incoming[i].feats;
    uint8_t role = (want_central && b->incoming[i].allow_switch) ? 0 : 1;
    b->incoming[i].active = false;

    struct ll_conn *c = NULL;
    if (status == HCI_SUCCESS) {
        c = br_link_up(ll, addr, link, role, feats);
        if (!c) status = HCI_LIMITED_RESOURCES;
    }
    uint8_t r[3] = { status, role, br_host_feats(ll) };
    br_send(ll, VBT_BR_PAGE_RSP, addr, link, r, 3);
    if (!c) {
        evt_conn_complete(ll, status, 0, addr);
        return;
    }
    if (role == 0) evt_role_change(ll, addr, 0);
    evt_conn_complete(ll, HCI_SUCCESS, c->handle, addr);
}

static void br_sec_reset(struct ll_conn *c)
{
    c->sec = SEC_IDLE;
    c->sec_initiator = false;
    c->local_done = c->peer_done = false;
    c->local_ok = c->peer_ok = false;
    c->local_val = c->peer_val = 0;
}

/* A security transaction ended: tell our host if it was waiting on one
 * (its own Authentication Requested, possibly deferred by a collision). */
static void br_auth_done(struct vbt_ll *ll, struct ll_conn *c, uint8_t status)
{
    br_sec_reset(c);
    if (c->host_auth) {
        c->host_auth = false;
        evt_handle(ll, EVT_AUTH_COMPLETE, status, c->handle);
    }
}

static const uint8_t *br_nonce_i(struct ll_conn *c)
{
    return c->sec_initiator ? c->nonce : c->peer_nonce;
}

static const uint8_t *br_nonce_r(struct ll_conn *c)
{
    return c->sec_initiator ? c->peer_nonce : c->nonce;
}

/* Both hosts have answered (confirm, passkey or PIN): settle pairing. */
static void br_pair_check(struct vbt_ll *ll, struct ll_conn *c)
{
    if (c->sec != SEC_USER || !c->local_done || !c->peer_done) return;
    bool ok = c->local_ok && c->peer_ok;
    if (ok && c->method != PAIR_NC) ok = c->local_val == c->peer_val;
    uint8_t st = ok ? HCI_SUCCESS : HCI_AUTH_FAILURE;
    if (c->method != PAIR_LEGACY) evt_spc(ll, st, c->peer_addr);
    if (ok) {
        uint8_t v[4], e[6 + 16 + 1];
        put32(v, c->local_val);
        uint8_t ni[16 + 4];
        memcpy(ni, br_nonce_i(c), 16);
        memcpy(ni + 16, v, 4);
        br_hash(c->key, 16, 'K', ni, sizeof(ni), br_nonce_r(c), 16);
        c->key_set = c->authed = true;
        memcpy(e, c->peer_addr, 6);
        memcpy(e + 6, c->key, 16);
        e[22] = c->method == PAIR_LEGACY ? 0x00 :            /* combination */
                (c->method == PAIR_PASSKEY ||
                 (c->io[0] == 1 && c->peer_io[0] == 1)) ? 0x05  /* auth P-192 */
                                                        : 0x04; /* unauth */
        bredr_event(ll, EVT_LINK_KEY_NOTIFICATION, e, sizeof(e));
    }
    br_auth_done(ll, c, st);
}

/* IO capabilities are known on both sides: ask our host what the
 * association model needs (Core v5.4 Vol 3 Part C 5.2.2.6). */
static void br_ssp_user(struct vbt_ll *ll, struct ll_conn *c)
{
    uint8_t l = c->io[0], r = c->peer_io[0], h[4], e[10];
    br_hash(h, 4, 'V', br_nonce_i(c), 16, br_nonce_r(c), 16);
    uint32_t v = get32(h) % 1000000u;
    c->sec = SEC_USER;
    memcpy(e, c->peer_addr, 6);
    put32(e + 6, v);
    if (l == 3 || r == 3 || (l != 2 && r != 2)) {
        /* Numeric comparison, or Just Works (the same event; hosts accept
         * it themselves when nobody can compare). */
        c->method = PAIR_NC;
        bredr_event(ll, EVT_USER_CONFIRM_REQUEST, e, 10);
    } else {
        c->method = PAIR_PASSKEY;
        if (l == 2) {
            evt_addr(ll, EVT_USER_PASSKEY_REQUEST, c->peer_addr);
        } else {                     /* we display, they type it */
            uint8_t m[5] = { 1 };
            put32(m + 1, v);
            bredr_event(ll, EVT_USER_PASSKEY_NOTIFICATION, e, 10);
            c->local_val = v;
            c->local_done = c->local_ok = true;
            br_lmp(ll, c, VBT_LMP_CONFIRM, m, 5);
            br_pair_check(ll, c);
        }
    }
}

/* Our host has no key for the peer (or gave none): pair. */
static void br_start_pairing(struct vbt_ll *ll, struct ll_conn *c)
{
    br_random(ll, c->nonce, 16);
    c->sec_initiator = true;
    if (ll->br.ssp_mode && (c->peer_feats & 0x01)) {
        c->sec = SEC_IOCAP_REQ;
        evt_addr(ll, EVT_IO_CAP_REQUEST, c->peer_addr);
    } else {
        c->method = PAIR_LEGACY;
        c->sec = SEC_USER;
        evt_addr(ll, EVT_PIN_CODE_REQUEST, c->peer_addr);
    }
}

/* Is the peer starting a transaction while we are in one of our own?
 * The central's wins (as LMP resolves collisions); a peripheral drops
 * its own and its host hears the outcome of the central's. */
static bool br_collision(struct vbt_ll *ll, struct ll_conn *c, uint8_t op)
{
    if (c->sec == SEC_IDLE || !c->sec_initiator) return false;
    if (c->role == 0) {
        uint8_t r[2] = { op, HCI_LMP_COLLISION };
        br_lmp(ll, c, VBT_LMP_NOT_ACCEPTED, r, 2);
        return true;
    }
    br_sec_reset(c);
    return false;
}

static void br_lmp_rx(struct vbt_ll *ll, struct ll_conn *c,
                      const uint8_t *q, size_t n)
{
    if (n < 1) return;
    uint8_t op = q[0];
    q++; n--;
    switch (op) {
    case VBT_LMP_AU_RAND:
        if (n < 16 || br_collision(ll, c, op)) return;
        br_sec_reset(c);
        memcpy(c->au_rand, q, 16);
        c->sec = SEC_RESP_KEY_REQ;
        evt_addr(ll, EVT_LINK_KEY_REQUEST, c->peer_addr);
        break;
    case VBT_LMP_SRES: {
        if (n < 4 || c->sec != SEC_WAIT_SRES) return;
        uint8_t want[4];
        br_hash(want, 4, 'S', c->key, 16, c->au_rand, 16);
        uint8_t st = memcmp(want, q, 4) ? HCI_AUTH_FAILURE : HCI_SUCCESS;
        if (st == HCI_SUCCESS) c->key_set = c->authed = true;
        else c->key_set = false;
        br_lmp(ll, c, VBT_LMP_AUTH_DONE, &st, 1);
        br_auth_done(ll, c, st);
        break;
    }
    case VBT_LMP_AUTH_DONE:
        if (n < 1 || c->sec != SEC_WAIT_RESULT) return;
        if (q[0] == HCI_SUCCESS) c->authed = true;
        else c->key_set = false;
        br_auth_done(ll, c, q[0]);
        break;
    case VBT_LMP_NOT_ACCEPTED:
        if (n < 2) return;
        if (q[1] == HCI_LMP_COLLISION) {
            /* We are the peripheral and the central's transaction goes
             * first; our host's request is answered by its outcome. */
            br_sec_reset(c);
            return;
        }
        if ((q[0] == VBT_LMP_AU_RAND && c->sec == SEC_WAIT_SRES) ||
            (q[0] == VBT_LMP_PAIR && c->sec == SEC_WAIT_PAIR_RSP)) {
            if (q[0] == VBT_LMP_PAIR) evt_spc(ll, q[1], c->peer_addr);
            br_auth_done(ll, c, q[1]);
        }
        break;
    case VBT_LMP_PAIR:
        if (n < 20 || br_collision(ll, c, op)) return;
        br_sec_reset(c);
        memcpy(c->peer_io, q + 1, 3);
        memcpy(c->peer_nonce, q + 4, 16);
        if (q[0]) {                                   /* SSP */
            if (!ll->br.ssp_mode) {
                uint8_t r[2] = { op, HCI_SSP_NOT_SUPPORTED };
                br_lmp(ll, c, VBT_LMP_NOT_ACCEPTED, r, 2);
                return;
            }
            uint8_t e[9];
            memcpy(e, c->peer_addr, 6);
            memcpy(e + 6, c->peer_io, 3);
            c->sec = SEC_IOCAP_REQ;
            bredr_event(ll, EVT_IO_CAP_RESPONSE, e, 9);
            evt_addr(ll, EVT_IO_CAP_REQUEST, c->peer_addr);
        } else {                                      /* legacy PIN */
            memset(c->nonce, 0, 16);
            c->method = PAIR_LEGACY;
            c->sec = SEC_USER;
            evt_addr(ll, EVT_PIN_CODE_REQUEST, c->peer_addr);
        }
        break;
    case VBT_LMP_PAIR_RSP: {
        if (n < 19 || c->sec != SEC_WAIT_PAIR_RSP) return;
        uint8_t e[9];
        memcpy(c->peer_io, q, 3);
        memcpy(c->peer_nonce, q + 3, 16);
        memcpy(e, c->peer_addr, 6);
        memcpy(e + 6, c->peer_io, 3);
        bredr_event(ll, EVT_IO_CAP_RESPONSE, e, 9);
        br_ssp_user(ll, c);
        break;
    }
    case VBT_LMP_CONFIRM:
        if (n < 5) return;
        c->peer_done = true;
        c->peer_ok = q[0] != 0;
        c->peer_val = get32(q + 1);
        br_pair_check(ll, c);
        break;
    case VBT_LMP_ENC: {
        if (n < 1) return;
        uint8_t on = q[0] ? 1 : 0;
        uint8_t st = (on && !c->key_set) ? HCI_KEY_MISSING : HCI_SUCCESS;
        uint8_t r[2] = { st, on };
        br_lmp(ll, c, VBT_LMP_ENC_RSP, r, 2);
        if (st == HCI_SUCCESS) {
            c->encrypted = on;
            evt_enc_change(ll, HCI_SUCCESS, c->handle, on);
        }
        break;
    }
    case VBT_LMP_ENC_RSP:
        if (n < 2) return;
        if (q[0] == HCI_SUCCESS) c->encrypted = q[1];
        evt_enc_change(ll, q[0], c->handle, q[0] ? 0 : q[1]);
        break;
    case VBT_LMP_ROLE:
        if (n < 1) return;
        c->role = q[0] ? 1 : 0;
        evt_role_change(ll, c->peer_addr, c->role);
        break;
    case VBT_LMP_MODE:
        if (n < 3) return;
        c->mode = q[0];
        evt_mode_change(ll, c->handle, q[0], (uint16_t)(q[1] | q[2] << 8));
        break;
    default:
        break;
    }
}

static bool br_iac_match(const struct bredr_state *b, const uint8_t *lap)
{
    for (int i = 0; i < b->num_iac && i < 2; i++)
        if (!memcmp(b->iac_lap[i], lap, 3)) return true;
    return false;
}

static void br_inquiry_result(struct vbt_ll *ll, const uint8_t *addr,
                              const uint8_t *q, size_t n, int8_t rssi)
{
    struct bredr_state *b = &ll->br;
    if (n < 7 + 240) return;
    for (int i = 0; i < b->inq_seen_n; i++)
        if (!memcmp(b->inq_seen[i], addr, 6)) return;
    if (b->inq_seen_n < BR_INQ_SEEN)
        memcpy(b->inq_seen[b->inq_seen_n++], addr, 6);

    uint8_t e[255];
    e[0] = 1;                          /* one response */
    memcpy(e + 1, addr, 6);
    e[7] = q[5];                       /* page scan repetition mode */
    bool has_eir = false;
    for (int i = 0; i < 240; i++) if (q[7 + i]) { has_eir = true; break; }
    if (b->inquiry_mode == 0) {
        e[8] = e[9] = 0;               /* reserved */
        memcpy(e + 10, q, 3);          /* class of device */
        memcpy(e + 13, q + 3, 2);      /* clock offset */
        bredr_event(ll, EVT_INQUIRY_RESULT, e, 15);
    } else {
        e[8] = 0;
        memcpy(e + 9, q, 3);
        memcpy(e + 12, q + 3, 2);
        e[14] = (uint8_t)rssi;
        if (b->inquiry_mode == 2 && has_eir) {
            memcpy(e + 15, q + 7, 240);
            bredr_event(ll, EVT_EXT_INQUIRY_RESULT, e, 255);
        } else {
            bredr_event(ll, EVT_INQUIRY_RESULT_RSSI, e, 15);
        }
    }
    if (b->inq_max && b->inq_seen_n >= b->inq_max) {
        uint8_t st = HCI_SUCCESS;
        b->inquiry_active = false;
        bredr_event(ll, EVT_INQUIRY_COMPLETE, &st, 1);
    }
}

/* One BR frame from the medium. */
static void br_rx(struct vbt_ll *ll, const struct vbt_frame_hdr *hdr,
                  const uint8_t *pdu, size_t n)
{
    struct bredr_state *b = &ll->br;
    if (n < VBT_BR_HDR) return;
    const uint8_t type = pdu[0], *dst = pdu + 1, *src = hdr->tx_addr;
    const uint8_t *q = pdu + VBT_BR_HDR;
    size_t qn = n - VBT_BR_HDR;
    uint32_t link = hdr->access_addr;
    if (!memcmp(src, ll->public_addr, 6)) return;

    if (type == VBT_BR_INQUIRY) {
        if (memcmp(dst, ZERO6, 6) || qn < 3 || !(b->scan_enable & 0x01) ||
            !br_iac_match(b, q))
            return;
        uint8_t r[7 + 240] = { 0 };
        memcpy(r, b->class_of_device, 3);
        r[5] = 0x01;                   /* R1 */
        r[6] = br_host_feats(ll);
        memcpy(r + 7, b->eir, 240);
        br_send(ll, VBT_BR_INQUIRY_RSP, src, 0, r, sizeof(r));
        return;
    }
    if (memcmp(dst, ll->public_addr, 6)) return;

    switch (type) {
    case VBT_BR_INQUIRY_RSP:
        if (b->inquiry_active) br_inquiry_result(ll, src, q, qn, hdr->rssi);
        break;
    case VBT_BR_PAGE: {
        if (qn < 5 || !(b->scan_enable & 0x02)) return;
        if (br_conn(ll, src, 0)) {
            uint8_t r[3] = { HCI_CONN_EXISTS, 1, br_host_feats(ll) };
            br_send(ll, VBT_BR_PAGE_RSP, src, link, r, 3);
            return;
        }
        int i = br_find_incoming(ll, src);
        for (int k = 0; i < 0 && k < BR_INCOMING; k++)
            if (!b->incoming[k].active) i = k;
        if (i < 0) {
            uint8_t r[3] = { HCI_LIMITED_RESOURCES, 1, br_host_feats(ll) };
            br_send(ll, VBT_BR_PAGE_RSP, src, link, r, 3);
            return;
        }
        b->incoming[i].active = true;
        memcpy(b->incoming[i].addr, src, 6);
        b->incoming[i].link = link;
        b->incoming[i].feats = q[3];
        b->incoming[i].allow_switch = q[4];
        b->incoming[i].due_ms = ll->now_ms + (b->conn_accept_timeout * 5u) / 8u;
        uint8_t e[10];
        memcpy(e, src, 6);
        memcpy(e + 6, q, 3);
        e[9] = 0x01;                   /* ACL */
        bredr_event(ll, EVT_CONN_REQUEST, e, 10);
        break;
    }
    case VBT_BR_PAGE_RSP: {
        if (qn < 3) return;
        int j = bredr_find_job(ll, BR_JOB_CONN, src);
        if (j < 0 || b->jobs[j].link != link) {
            /* A page we gave up on was accepted after all: hang up. */
            if (q[0] == HCI_SUCCESS) {
                uint8_t r = HCI_CONN_TERM_LOCAL_HOST;
                br_send(ll, VBT_BR_DETACH, src, link, &r, 1);
            }
            return;
        }
        b->jobs[j].active = false;
        if (q[0] != HCI_SUCCESS) {
            evt_conn_complete(ll, q[0], 0, src);
            return;
        }
        struct ll_conn *c = br_link_up(ll, src, link, q[1] ? 0 : 1, q[2]);
        if (!c) {
            uint8_t r = HCI_LIMITED_RESOURCES;
            br_send(ll, VBT_BR_DETACH, src, link, &r, 1);
            evt_conn_complete(ll, HCI_LIMITED_RESOURCES, 0, src);
            return;
        }
        if (c->role == 1) evt_role_change(ll, src, 1);
        evt_conn_complete(ll, HCI_SUCCESS, c->handle, src);
        break;
    }
    case VBT_BR_NAME_REQ:
        if ((b->scan_enable & 0x02) || br_conn(ll, src, 0)) {
            uint8_t r[1 + 248];
            r[0] = br_host_feats(ll);
            memcpy(r + 1, b->local_name, 248);
            br_send(ll, VBT_BR_NAME_RSP, src, 0, r, sizeof(r));
        }
        break;
    case VBT_BR_NAME_RSP: {
        int j = bredr_find_job(ll, BR_JOB_NAME, src);
        if (j < 0 || qn < 1 + 248) return;
        uint8_t e[14] = { 0 };
        memcpy(e, src, 6);
        e[6] = q[0];
        bredr_event(ll, EVT_REMOTE_HOST_FEATURES, e, 14);
        bredr_finish_job(ll, j, HCI_SUCCESS, q + 1);
        break;
    }
    case VBT_BR_DETACH: {
        if (qn < 1) return;
        struct ll_conn *c = br_conn(ll, src, link);
        if (c) {
            c->active = false;
            evt_disconn_complete(ll, c->handle, q[0]);
            return;
        }
        int i = br_find_incoming(ll, src);
        if (i >= 0 && b->incoming[i].link == link) {
            b->incoming[i].active = false;     /* the pager gave up */
            evt_conn_complete(ll, HCI_PAGE_TIMEOUT, 0, src);
        }
        break;
    }
    case VBT_BR_ACL: {
        struct ll_conn *c = br_conn(ll, src, link);
        if (!c || qn < 1) return;
        c->last_rx_ms = ll->now_ms;
        uint16_t dl = (uint16_t)(qn - 1);
        uint8_t p[5 + BR_ACL_CHUNK];
        if (dl > BR_ACL_CHUNK) return;
        uint16_t hf = (uint16_t)(c->handle | ((q[0] ? 0x2u : 0x1u) << 12));
        p[0] = HCI_ACL_PKT;
        p[1] = (uint8_t)hf; p[2] = (uint8_t)(hf >> 8);
        p[3] = (uint8_t)dl; p[4] = (uint8_t)(dl >> 8);
        memcpy(p + 5, q + 1, dl);
        send_hci(ll, p, 5 + dl);
        break;
    }
    case VBT_BR_LMP: {
        struct ll_conn *c = br_conn(ll, src, link);
        if (!c) break;
        c->last_rx_ms = ll->now_ms;
        br_lmp_rx(ll, c, q, qn);
        break;
    }
    default:
        break;
    }
}

/* Host ACL data on a Classic link, cut to frame size. */
static void br_acl_tx(struct vbt_ll *ll, struct ll_conn *c, uint8_t pb,
                      const uint8_t *d, uint16_t n)
{
    uint8_t start = pb != 0x01;
    do {
        uint16_t k = n > BR_ACL_CHUNK ? BR_ACL_CHUNK : n;
        uint8_t body[1 + BR_ACL_CHUNK];
        body[0] = start;
        memcpy(body + 1, d, k);
        br_send(ll, VBT_BR_ACL, c->peer_addr, c->access_addr, body, 1u + k);
        start = 0;
        d += k;
        n = (uint16_t)(n - k);
    } while (n);
    c->last_tx_ms = ll->now_ms;
}

/* Hang up every link, as a controller powering off would. */
static void drop_all_links(struct vbt_ll *ll, uint8_t reason)
{
    for (int i = 0; i < VBT_LL_MAX_CONN; i++) {
        struct ll_conn *c = &ll->conns[i];
        if (!c->active) continue;
        if (c->br)
            br_send(ll, VBT_BR_DETACH, c->peer_addr, c->access_addr, &reason, 1);
        else
            send_ll_control(ll, c, LL_TERMINATE_IND, &reason, 1);
    }
}

static void bredr_tick(struct vbt_ll *ll)
{
    struct bredr_state *b = &ll->br;
    if (b->inquiry_active) {
        if (ll->now_ms >= b->inquiry_end_ms) {
            uint8_t st = HCI_SUCCESS;
            b->inquiry_active = false;
            bredr_event(ll, EVT_INQUIRY_COMPLETE, &st, 1);
        } else if (ll->now_ms >= b->inq_next_ms) {
            br_send(ll, VBT_BR_INQUIRY, ZERO6, 0, b->inq_lap, 3);
            b->inq_next_ms = ll->now_ms + BR_INQUIRY_REPEAT_MS;
        }
    }
    for (int i = 0; i < BR_JOBS; i++)
        if (b->jobs[i].active && ll->now_ms >= b->jobs[i].due_ms)
            bredr_finish_job(ll, i, HCI_PAGE_TIMEOUT, NULL);
    for (int i = 0; i < BR_INCOMING; i++)
        if (b->incoming[i].active && ll->now_ms >= b->incoming[i].due_ms)
            br_page_answer(ll, i, HCI_ACCEPT_TIMEOUT, 0);
    for (int i = 0; i < VBT_LL_MAX_CONN; i++) {
        struct ll_conn *c = &ll->conns[i];
        if (!c->active || !c->br) continue;
        uint64_t lsto_ms = (uint64_t)c->lsto * 5u / 8u;   /* 0: never */
        if (lsto_ms && ll->now_ms > c->last_rx_ms + lsto_ms) {
            uint8_t r = HCI_CONN_TIMEOUT;   /* heard only if the peer is there */
            br_send(ll, VBT_BR_DETACH, c->peer_addr, c->access_addr, &r, 1);
            c->active = false;
            evt_disconn_complete(ll, c->handle, HCI_CONN_TIMEOUT);
            continue;
        }
        if (ll->now_ms >= c->last_tx_ms + BR_ALIVE_MS)
            br_lmp(ll, c, VBT_LMP_ALIVE, NULL, 0);
    }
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
        if (n < 5) { cmd_status(ll, op, HCI_INVALID_PARAMS); break; }
        if (b->inquiry_active) { cmd_status(ll, op, HCI_CMD_DISALLOWED); break; }
        cmd_status(ll, op, HCI_SUCCESS);
        b->inquiry_active = true;
        memcpy(b->inq_lap, p, 3);
        b->inq_max = p[4];
        b->inq_seen_n = 0;
        /* Inquiry_Length is in 1.28 s units. Everyone in range answers
         * the first round, so long inquiries end after 5 s. */
        b->inquiry_end_ms = ll->now_ms +
            (p[3] > 4 ? 4u : p[3] ? p[3] : 1u) * 1280u;
        br_send(ll, VBT_BR_INQUIRY, ZERO6, 0, b->inq_lap, 3);
        b->inq_next_ms = ll->now_ms + BR_INQUIRY_REPEAT_MS;
        break;
    case 0x0402:                               /* Inquiry Cancel */
        b->inquiry_active = false;
        cmd_complete_status(ll, op, HCI_SUCCESS);
        break;
    case 0x0405: {                             /* Create Connection */
        uint32_t link = ll_rand32(ll) | 1u;
        if (n < 13) { cmd_status(ll, op, HCI_INVALID_PARAMS); break; }
        if (br_conn(ll, addr, 0) || bredr_find_job(ll, BR_JOB_CONN, addr) >= 0) {
            cmd_status(ll, op, HCI_CONN_EXISTS);
            break;
        }
        if (!bredr_add_job(ll, BR_JOB_CONN, addr, link)) {
            cmd_status(ll, op, HCI_CMD_DISALLOWED);
            break;
        }
        cmd_status(ll, op, HCI_SUCCESS);
        uint8_t r[5];
        memcpy(r, b->class_of_device, 3);
        r[3] = br_host_feats(ll);
        r[4] = p[12];                          /* allow role switch */
        br_send(ll, VBT_BR_PAGE, addr, link, r, 5);
        break;
    }
    case 0x0408: {                             /* Create Connection Cancel */
        int i = bredr_find_job(ll, BR_JOB_CONN, addr);
        ret_ok_addr(ll, op, i < 0 ? HCI_UNKNOWN_CONN_ID : HCI_SUCCESS, addr);
        if (i >= 0) {
            uint8_t r = HCI_UNKNOWN_CONN_ID;
            br_send(ll, VBT_BR_DETACH, addr, b->jobs[i].link, &r, 1);
            bredr_finish_job(ll, i, HCI_UNKNOWN_CONN_ID, NULL);
        }
        break;
    }
    case 0x0409:                               /* Accept Connection Request */
    case 0x040A: {                             /* Reject Connection Request */
        int i = br_find_incoming(ll, addr);
        cmd_status(ll, op, i < 0 ? HCI_UNKNOWN_CONN_ID : HCI_SUCCESS);
        if (i < 0) break;
        if (op == 0x0409)
            br_page_answer(ll, i, HCI_SUCCESS, n >= 7 && p[6] == 0x00);
        else
            br_page_answer(ll, i, n >= 7 && p[6] ? p[6] : 0x0F, 0);
        break;
    }
    case 0x0419:                               /* Remote Name Request */
        if (!bredr_add_job(ll, BR_JOB_NAME, addr, 0)) {
            cmd_status(ll, op, HCI_CMD_DISALLOWED);
            break;
        }
        cmd_status(ll, op, HCI_SUCCESS);
        br_send(ll, VBT_BR_NAME_REQ, addr, 0, NULL, 0);
        break;
    case 0x041A: {                             /* Remote Name Request Cancel */
        int i = bredr_find_job(ll, BR_JOB_NAME, addr);
        ret_ok_addr(ll, op, i < 0 ? HCI_UNKNOWN_CONN_ID : HCI_SUCCESS, addr);
        if (i >= 0) bredr_finish_job(ll, i, 0x02, NULL);
        break;
    }
    case 0x040F: {                             /* Change Connection Packet Type */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        cmd_status(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID);
        if (!c) break;
        if (n >= 4) c->pkt_type = le16(p + 2);
        uint8_t e[5] = { HCI_SUCCESS, (uint8_t)c->handle, (uint8_t)(c->handle >> 8),
                         (uint8_t)c->pkt_type, (uint8_t)(c->pkt_type >> 8) };
        bredr_event(ll, EVT_CONN_PKT_TYPE_CHANGED, e, 5);
        break;
    }
    case 0x041B:                               /* Read Remote Supported Feat */
    case 0x041C: {                             /* Read Remote Extended Feat */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        cmd_status(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID);
        if (!c) break;
        uint8_t page = (op == 0x041C && n >= 3) ? p[2] : 0;
        uint8_t e[13] = { page > 1 ? HCI_INVALID_PARAMS : HCI_SUCCESS,
                          (uint8_t)c->handle, (uint8_t)(c->handle >> 8),
                          page, 1 };
        if (page == 0) memcpy(e + 5, BREDR_FEATURES_P0, 8);
        else if (page == 1) e[5] = c->peer_feats;
        if (op == 0x041B) {
            memmove(e + 3, e + 5, 8);
            bredr_event(ll, EVT_READ_REMOTE_FEATURES_CMPL, e, 11);
        } else {
            bredr_event(ll, EVT_READ_REMOTE_EXT_FEAT_CMPL, e, 13);
        }
        break;
    }
    case 0x041F: {                             /* Read Clock Offset */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        cmd_status(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID);
        if (!c) break;
        uint8_t e[5] = { HCI_SUCCESS, (uint8_t)c->handle, (uint8_t)(c->handle >> 8) };
        bredr_event(ll, EVT_READ_CLOCK_OFFSET_CMPL, e, 5);
        break;
    }
    case 0x0428:                               /* Setup Synchronous Conn */
        cmd_status(ll, op, HCI_UNSUPPORTED_FEATURE);   /* no SCO yet */
        break;
    /* ---- Security ---- */
    case 0x0411: {                             /* Authentication Requested */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        cmd_status(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID);
        if (!c) break;
        c->host_auth = true;
        if (c->sec != SEC_IDLE) break;   /* answered by the one under way */
        c->sec_initiator = true;
        c->sec = SEC_KEY_REQ;
        evt_addr(ll, EVT_LINK_KEY_REQUEST, c->peer_addr);
        break;
    }
    case 0x040B:                               /* Link Key Request Reply */
    case 0x040C: {                             /* ... Negative Reply */
        struct ll_conn *c = br_conn(ll, addr, 0);
        bool key = op == 0x040B && n >= 22;
        ret_ok_addr(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID, addr);
        if (!c) break;
        if (c->sec == SEC_KEY_REQ) {
            if (key) {
                memcpy(c->key, p + 6, 16);
                br_random(ll, c->au_rand, 16);
                c->sec = SEC_WAIT_SRES;
                br_lmp(ll, c, VBT_LMP_AU_RAND, c->au_rand, 16);
            } else {
                br_start_pairing(ll, c);
            }
        } else if (c->sec == SEC_RESP_KEY_REQ) {
            if (key) {
                uint8_t sres[4];
                memcpy(c->key, p + 6, 16);
                c->key_set = true;
                br_hash(sres, 4, 'S', c->key, 16, c->au_rand, 16);
                c->sec = SEC_WAIT_RESULT;
                br_lmp(ll, c, VBT_LMP_SRES, sres, 4);
            } else {
                uint8_t r[2] = { VBT_LMP_AU_RAND, HCI_KEY_MISSING };
                br_lmp(ll, c, VBT_LMP_NOT_ACCEPTED, r, 2);
                br_auth_done(ll, c, HCI_KEY_MISSING);
            }
        }
        break;
    }
    case 0x040D:                               /* PIN Code Request Reply */
    case 0x040E: {                             /* ... Negative Reply */
        struct ll_conn *c = br_conn(ll, addr, 0);
        bool ok = c && c->sec == SEC_USER && c->method == PAIR_LEGACY &&
                  !c->local_done;
        ret_ok_addr(ll, op, !c ? HCI_UNKNOWN_CONN_ID :
                    ok ? HCI_SUCCESS : HCI_CMD_DISALLOWED, addr);
        if (!ok) break;
        if (op == 0x040E || n < 23) {
            if (c->sec_initiator) {    /* the peer never heard of it */
                br_auth_done(ll, c, HCI_KEY_MISSING);
                break;
            }
            c->local_done = true;
            c->local_ok = false;
        } else {
            uint8_t h[4];
            br_hash(h, 4, 'P', p + 7, p[6] > 16 ? 16 : p[6], NULL, 0);
            c->local_val = get32(h);
            c->local_done = c->local_ok = true;
            if (c->sec_initiator) {
                uint8_t m[20] = { 0 };          /* legacy, no IO caps */
                memcpy(m + 4, c->nonce, 16);
                br_lmp(ll, c, VBT_LMP_PAIR, m, 20);
            }
        }
        uint8_t m[5] = { c->local_ok };
        put32(m + 1, c->local_val);
        br_lmp(ll, c, VBT_LMP_CONFIRM, m, 5);
        br_pair_check(ll, c);
        break;
    }
    case 0x042B: {                             /* IO Capability Request Reply */
        struct ll_conn *c = br_conn(ll, addr, 0);
        bool ok = c && c->sec == SEC_IOCAP_REQ && n >= 9;
        ret_ok_addr(ll, op, !c ? HCI_UNKNOWN_CONN_ID :
                    ok ? HCI_SUCCESS : HCI_CMD_DISALLOWED, addr);
        if (!ok) break;
        memcpy(c->io, p + 6, 3);
        if (c->sec_initiator) {
            uint8_t m[20] = { 1 };
            memcpy(m + 1, c->io, 3);
            memcpy(m + 4, c->nonce, 16);
            c->sec = SEC_WAIT_PAIR_RSP;
            br_lmp(ll, c, VBT_LMP_PAIR, m, 20);
        } else {
            uint8_t m[19];
            br_random(ll, c->nonce, 16);
            memcpy(m, c->io, 3);
            memcpy(m + 3, c->nonce, 16);
            br_lmp(ll, c, VBT_LMP_PAIR_RSP, m, 19);
            br_ssp_user(ll, c);
        }
        break;
    }
    case 0x0434: {                             /* IO Capability Req Neg Reply */
        struct ll_conn *c = br_conn(ll, addr, 0);
        bool ok = c && c->sec == SEC_IOCAP_REQ;
        ret_ok_addr(ll, op, !c ? HCI_UNKNOWN_CONN_ID :
                    ok ? HCI_SUCCESS : HCI_CMD_DISALLOWED, addr);
        if (!ok) break;
        uint8_t reason = n >= 7 && p[6] ? p[6] : HCI_PAIRING_NOT_ALLOWED;
        if (!c->sec_initiator) {
            uint8_t r[2] = { VBT_LMP_PAIR, reason };
            br_lmp(ll, c, VBT_LMP_NOT_ACCEPTED, r, 2);
        }
        evt_spc(ll, reason, c->peer_addr);
        br_auth_done(ll, c, reason);
        break;
    }
    case 0x042C:                               /* User Confirmation Reply */
    case 0x042D:                               /* ... Negative Reply */
    case 0x042E:                               /* User Passkey Reply */
    case 0x042F: {                             /* ... Negative Reply */
        struct ll_conn *c = br_conn(ll, addr, 0);
        uint8_t method = op <= 0x042D ? PAIR_NC : PAIR_PASSKEY;
        bool ok = c && c->sec == SEC_USER && c->method == method &&
                  !c->local_done;
        ret_ok_addr(ll, op, !c ? HCI_UNKNOWN_CONN_ID :
                    ok ? HCI_SUCCESS : HCI_CMD_DISALLOWED, addr);
        if (!ok) break;
        c->local_done = true;
        c->local_ok = op == 0x042C || (op == 0x042E && n >= 10);
        if (op == 0x042E && n >= 10) c->local_val = get32(p + 6);
        uint8_t m[5] = { c->local_ok };
        put32(m + 1, c->local_val);
        br_lmp(ll, c, VBT_LMP_CONFIRM, m, 5);
        br_pair_check(ll, c);
        break;
    }
    case 0x0413: {                             /* Set Connection Encryption */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        cmd_status(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID);
        if (!c) break;
        uint8_t on = n >= 3 && p[2];
        if (on && !c->key_set) {
            evt_enc_change(ll, HCI_KEY_MISSING, c->handle, 0);
            break;
        }
        br_lmp(ll, c, VBT_LMP_ENC, &on, 1);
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
    case 0x0C38: ret8(ll, op, 2); break;       /* Read Num Supported IAC */
    case 0x0C39: {                             /* Read Current IAC LAP */
        uint8_t r[8] = { HCI_SUCCESS, b->num_iac };
        memcpy(r + 2, b->iac_lap, 6);
        cmd_complete(ll, op, r, (uint8_t)(2 + 3 * b->num_iac));
        break;
    }
    case 0x0C3A:                               /* Write Current IAC LAP */
        if (n >= 4 && p[0] >= 1 && p[0] <= 2 && n >= 1 + 3 * p[0]) {
            b->num_iac = p[0];
            memcpy(b->iac_lap, p + 1, 3u * p[0]);
        }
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
    /* ---- Per-link policy and settings ---- */
    case 0x0803:                               /* Sniff Mode */
    case 0x0804: {                             /* Exit Sniff Mode */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        uint8_t mode = op == 0x0803 ? 2 : 0;
        if (!c) { cmd_status(ll, op, HCI_UNKNOWN_CONN_ID); break; }
        if (c->mode == mode) { cmd_status(ll, op, HCI_CMD_DISALLOWED); break; }
        cmd_status(ll, op, HCI_SUCCESS);
        uint16_t iv = mode ? (n >= 4 ? le16(p + 2) : 0x0320) : 0;
        uint8_t m[3] = { mode, (uint8_t)iv, (uint8_t)(iv >> 8) };
        c->mode = mode;
        evt_mode_change(ll, c->handle, mode, iv);
        br_lmp(ll, c, VBT_LMP_MODE, m, 3);
        break;
    }
    case 0x0807: {                             /* QoS Setup */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        cmd_status(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID);
        if (!c) break;
        uint8_t e[21] = { HCI_SUCCESS, (uint8_t)c->handle, (uint8_t)(c->handle >> 8) };
        if (n >= 20) memcpy(e + 3, p + 2, 18);
        bredr_event(ll, EVT_QOS_SETUP_COMPLETE, e, 21);
        break;
    }
    case 0x0809:                               /* Role Discovery */
    case 0x080C:                               /* Read Link Policy Settings */
    case 0x0C27:                               /* Read Automatic Flush Tmo */
    case 0x0C36:                               /* Read Link Supervision Tmo */
    case 0x1403: {                             /* Read Link Quality */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        uint16_t h = n >= 2 ? le16(p) & 0x0fff : 0;
        uint16_t v = !c ? 0 : op == 0x0809 ? c->role : op == 0x080C ? c->link_policy :
                     op == 0x0C27 ? c->flush_to : op == 0x0C36 ? c->lsto : 0xff;
        uint8_t r[5] = { c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID,
                         (uint8_t)h, (uint8_t)(h >> 8), (uint8_t)v, (uint8_t)(v >> 8) };
        cmd_complete(ll, op, r, (op == 0x0809 || op == 0x1403) ? 4 : 5);
        break;
    }
    case 0x080D:                               /* Write Link Policy Settings */
    case 0x0811:                               /* Sniff Subrating */
    case 0x0C28:                               /* Write Automatic Flush Tmo */
    case 0x0C37: {                             /* Write Link Supervision Tmo */
        struct ll_conn *c = br_conn_handle(ll, p, n);
        uint16_t h = n >= 2 ? le16(p) & 0x0fff : 0;
        if (c && n >= 4) {
            if (op == 0x080D) c->link_policy = le16(p + 2);
            if (op == 0x0C28) c->flush_to = le16(p + 2);
            if (op == 0x0C37) c->lsto = le16(p + 2);
        }
        uint8_t r[3] = { c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID,
                         (uint8_t)h, (uint8_t)(h >> 8) };
        cmd_complete(ll, op, r, 3);
        break;
    }
    case 0x080B: {                             /* Switch Role */
        struct ll_conn *c = br_conn(ll, addr, 0);
        cmd_status(ll, op, c ? HCI_SUCCESS : HCI_UNKNOWN_CONN_ID);
        if (!c) break;
        uint8_t peer_role = (n >= 7 && p[6]) ? 0 : 1;
        c->role = peer_role ? 0 : 1;
        evt_role_change(ll, c->peer_addr, c->role);
        br_lmp(ll, c, VBT_LMP_ROLE, &peer_role, 1);
        break;
    }
    case 0x0C79: ret8(ll, op, b->sc_host); break;  /* Read SC Host Support */
    case 0x0C7A: if (n >= 1) b->sc_host = p[0];    /* Write SC Host Support */
        cmd_complete_status(ll, op, HCI_SUCCESS); break;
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
        drop_all_links(ll, HCI_POWER_OFF);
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
        /* Handle(2) IntervalMin(2) Max(2) Latency(2) Timeout(2) CE(4) */
        cmd_status(ll, opcode, HCI_SUCCESS);
        if (plen >= 2) {
            uint16_t h = (uint16_t)(params[0] | (params[1] << 8));
            struct ll_conn *c = conn_by_handle(ll, h);
            if (c && !c->br) {
                uint16_t sto = plen >= 10 ? (uint16_t)(params[8] | params[9] << 8) : 0;
                if (sto >= 0x000a && sto <= 0x0c80) c->le_sto = sto;
                /* The peer takes the new parameters too (LL_CONNECTION_
                 * UPDATE_IND: WinSize WinOffset(2) Interval(2) Latency(2)
                 * Timeout(2) Instant(2)). */
                uint8_t u[11] = { 0x03, 0, 0, 0x18, 0, 0, 0,
                                  (uint8_t)c->le_sto, (uint8_t)(c->le_sto >> 8), 0, 0 };
                send_ll_control(ll, c, LL_CONNECTION_UPDATE_IND, u, sizeof(u));
                evt_le_conn_update(ll, c);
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
                if (c->br)
                    br_send(ll, VBT_BR_DETACH, c->peer_addr, c->access_addr, rb, 1);
                else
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
    if (hdr->ll_type == VBT_LL_BR) {
        if (ll->bredr) br_rx(ll, hdr, pdu, pdu_len);
        return;
    }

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
                    c->le_sto = (ll->init_sto >= 0x000a && ll->init_sto <= 0x0c80)
                                ? ll->init_sto : LE_STO_DEFAULT;
                    c->last_rx_ms = c->last_tx_ms = ll->now_ms;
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
            c->le_sto = (uint16_t)(body[26] | body[27] << 8);
            if (!c->le_sto) c->le_sto = LE_STO_DEFAULT;
            c->last_rx_ms = c->last_tx_ms = ll->now_ms;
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
        c->last_rx_ms = ll->now_ms;
        if (llid == LLID_CONT && body_len == 0) c->peer_alive = true;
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

void vbt_ll_power_off(struct vbt_ll *ll)
{
    drop_all_links(ll, HCI_POWER_OFF);
    for (int i = 0; i < VBT_LL_MAX_CONN; i++)
        ll->conns[i].active = false;
}

/* LE keepalives and supervision timeouts. */
static void le_supervise(struct vbt_ll *ll)
{
    for (int i = 0; i < VBT_LL_MAX_CONN; i++) {
        struct ll_conn *c = &ll->conns[i];
        if (!c->active || c->br) continue;
        uint64_t sto = (uint64_t)c->le_sto * 10u;
        if (sto < LE_STO_FLOOR_MS) sto = LE_STO_FLOOR_MS;
        if (c->peer_alive && ll->now_ms > c->last_rx_ms + sto) {
            /* Also tell the peer, in case only its frames were lost; the
             * hub drops the route on seeing it. */
            uint8_t r = HCI_CONN_TIMEOUT;
            send_ll_control(ll, c, LL_TERMINATE_IND, &r, 1);
            c->active = false;
            evt_disconn_complete(ll, c->handle, HCI_CONN_TIMEOUT);
            continue;
        }
        if (ll->now_ms >= c->last_tx_ms + LE_ALIVE_MS) {
            uint8_t empty[2] = { LLID_CONT, 0 };
            send_data_pdu(ll, c, empty, 2);
        }
    }
}

void vbt_ll_tick(struct vbt_ll *ll, uint64_t now_ms)
{
    ll->now_ms = now_ms;
    le_supervise(ll);
    if (ll->bredr) bredr_tick(ll);
    if (ll->adv_enabled) {
        if (ll->last_adv_ms == 0 ||
            now_ms - ll->last_adv_ms >= ll->adv_interval_ms) {
            emit_advertisement(ll);
            ll->last_adv_ms = now_ms;
        }
    }
}
