/*
 * vbt – Virtual Bluetooth Medium Protocol
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Wire protocol for exchanging Bluetooth Low Energy (BLE) Link-Layer
 * PDUs between QEMU instances via a chardev backend (typically a
 * Unix-domain socket connected to a hub process).
 *
 * Architecture:
 *   QEMU-A  <--socket-->  vbt-medium  <--socket-->  QEMU-B
 *
 * The hub (vbt-medium) is a channel- and connection-aware fan-out
 * process. Each QEMU node carries a virtual BLE controller (the Link
 * Layer lives in the -device model); the medium only models the RF
 * broadcast domain:
 *
 *   - Advertising-channel PDUs (ll_type == VBT_LL_ADV) are broadcast to
 *     every other node, subject to the propagation model. Every node's
 *     controller decides for itself whether it is scanning and whether to
 *     surface the advertisement to its host stack.
 *   - Data-channel PDUs (ll_type == VBT_LL_DATA) carry a per-connection
 *     Access Address. The hub snoops CONNECT_IND PDUs to learn which two
 *     nodes own an Access Address and then routes data PDUs only between
 *     those two endpoints — a virtual point-to-point link.
 *
 * Because the controller (Link Layer) lives in each node and the medium
 * only fans out PDUs, the host stack (BlueZ: L2CAP, ATT/GATT, SMP) runs
 * unmodified: pairing and service discovery happen end-to-end between two
 * real host stacks, exactly as on real silicon.
 *
 * Wire protocol (stream socket, length-prefixed):
 *   [uint32_t length (network byte order)]  -- total bytes following
 *   [struct vbt_frame_hdr]                   -- medium header (44 bytes)
 *   [uint8_t pdu[...]]                        -- raw BLE Link-Layer PDU
 *
 * Protocol version history:
 *   v1: BLE advertising + data physical-channel PDUs.
 *   v1 + Classic: ll_type VBT_LL_BR carries BR/EDR messages (inquiry,
 *       page, name, LMP-level link control and ACL data) between
 *       dual-mode controllers; see "BR/EDR messages" below. Hubs that
 *       predate it drop these frames, which only disables Classic.
 */

#ifndef VBT_H
#define VBT_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
/* The kernel's <linux/types.h> provides the unsigned fixed-width aliases
 * but not the signed ones; vbt_frame_hdr uses int8_t. */
typedef __s8 int8_t;
#else
#include <stdint.h>
#endif

/* ================================================================
 *  Wire protocol constants
 * ================================================================ */

/* Protocol magic / version.
 *
 * Magic spells "VBT1" on the wire (bytes 'V','B','T','1' =
 * 0x56,0x42,0x54,0x31, read as a little-endian uint32 = 0x31544256). */
#define VBT_MAGIC                0x31544256  /* "VBT1" */
#define VBT_VERSION              1

/* A BLE Link-Layer PDU is at most 2 (header) + 255 (payload) = 257 bytes
 * for LE Data Length Extension / extended advertising. Give generous
 * headroom so future BR/EDR baseband payloads also fit. */
#define VBT_MAX_PDU_SIZE         512

/* Total max message size on the wire: header + max PDU. */
#define VBT_MAX_MSG_SIZE         \
    (sizeof(struct vbt_frame_hdr) + VBT_MAX_PDU_SIZE)

/* ================================================================
 *  Link-Layer PDU classes (medium header ll_type field)
 * ================================================================ */
#define VBT_LL_ADV               0x01  /* advertising physical channel PDU */
#define VBT_LL_DATA              0x02  /* data physical channel PDU (conn) */
/* 0x10..0x1F reserved for BR/EDR (Classic); 0x10 is in use. */
#define VBT_LL_BR_RESERVED_BASE  0x10
#define VBT_LL_BR                0x10  /* BR/EDR message (see below) */

/* ================================================================
 *  BR/EDR messages (ll_type VBT_LL_BR)
 *
 *  Classic is modelled at the level of what the controllers tell each
 *  other, not the baseband: no hopping, no slots, no real LMP. The hub
 *  fans every BR frame out to all nodes (with propagation), like
 *  advertising; each controller keeps only frames addressed to it.
 *
 *    pdu[0]     VBT_BR_* message type
 *    pdu[1..6]  destination BD_ADDR, LSB first (all zero: inquiry)
 *    pdu[7..]   body
 *
 *  The header's tx_addr is the sender's public address and access_addr
 *  the link id the pager picked (0 outside a link). As with LE, the
 *  medium is trusted: pairing and encryption are modelled, not
 *  cryptographic, so a medium capture shows link keys' inputs.
 * ================================================================ */
#define VBT_BR_HDR               7
#define VBT_BR_INQUIRY           0x01  /* LAP[3] */
#define VBT_BR_INQUIRY_RSP       0x02  /* CoD[3] clkoff[2] psrm feats eir[240] */
#define VBT_BR_PAGE              0x03  /* CoD[3] feats allow_role_switch */
#define VBT_BR_PAGE_RSP          0x04  /* status acceptor_role feats */
#define VBT_BR_NAME_REQ          0x05  /* (empty) */
#define VBT_BR_NAME_RSP          0x06  /* feats name[248] */
#define VBT_BR_DETACH            0x07  /* reason */
#define VBT_BR_ACL               0x08  /* start(1) L2CAP bytes */
#define VBT_BR_LMP               0x09  /* VBT_LMP_* op, params */
/* "feats" above is the sender's host features (extended features page 1:
 * bit 0 SSP, bit 1 LE, bit 2 simultaneous LE + BR/EDR). */

/* VBT_BR_LMP operations: link control between two controllers. */
#define VBT_LMP_AU_RAND          0x01  /* rand[16]: link-key challenge */
#define VBT_LMP_SRES             0x02  /* sres[4] */
#define VBT_LMP_NOT_ACCEPTED     0x03  /* op reason */
#define VBT_LMP_PAIR             0x04  /* ssp io oob authreq nonce[16] */
#define VBT_LMP_PAIR_RSP         0x05  /* io oob authreq nonce[16] */
#define VBT_LMP_CONFIRM          0x06  /* ok value[4] (passkey / PIN hash) */
#define VBT_LMP_ENC              0x07  /* on */
#define VBT_LMP_ENC_RSP          0x08  /* status on */
#define VBT_LMP_ROLE             0x09  /* receiver's new role */
#define VBT_LMP_MODE             0x0A  /* mode interval[2] */
#define VBT_LMP_AUTH_DONE        0x0B  /* status: verdict on a challenge */
#define VBT_LMP_ALIVE            0x0C  /* (empty) keeps an idle link up */

/* ================================================================
 *  BLE PHY identifiers (medium header phy field)
 * ================================================================ */
#define VBT_PHY_1M               1  /* LE 1M (mandatory) */
#define VBT_PHY_2M               2  /* LE 2M */
#define VBT_PHY_CODED_S8         3  /* LE Coded, S=8 (long range) */
#define VBT_PHY_CODED_S2         4  /* LE Coded, S=2 */

/* ================================================================
 *  BLE channel plan
 *
 *  There are 40 RF channels, 2 MHz apart, 2402..2480 MHz. The Link
 *  Layer channel *index* used here is:
 *     0..36  data channels
 *     37,38,39  primary advertising channels (2402, 2426, 2480 MHz)
 *  The medium filters connection traffic by Access Address rather than
 *  by channel (endpoints hop channels within a connection), and fans
 *  advertising PDUs out on all channels, so `channel` is primarily
 *  informational / used by the survey and propagation model.
 * ================================================================ */
#define VBT_CHAN_ADV_37          37   /* 2402 MHz */
#define VBT_CHAN_ADV_38          38   /* 2426 MHz */
#define VBT_CHAN_ADV_39          39   /* 2480 MHz */
#define VBT_NUM_CHANNELS         40

/* The fixed Access Address used by all advertising-channel PDUs. */
#define VBT_ADV_ACCESS_ADDR      0x8E89BED6u

/* ================================================================
 *  BLE advertising-channel PDU header decoding (for the hub's
 *  CONNECT_IND snoop). The first PDU octet's low nibble is the type.
 * ================================================================ */
#define VBT_ADV_PDU_TYPE_MASK    0x0F
#define VBT_ADV_IND              0x00
#define VBT_ADV_DIRECT_IND       0x01
#define VBT_ADV_NONCONN_IND      0x02
#define VBT_SCAN_REQ             0x03
#define VBT_SCAN_RSP             0x04
#define VBT_CONNECT_IND          0x05
#define VBT_ADV_SCAN_IND         0x06
#define VBT_ADV_EXT_IND          0x07

/* Byte offsets within a CONNECT_IND PDU (2-octet header first):
 *   [0..1]  header (type/flags, length)
 *   [2..7]  InitA (initiator address)
 *   [8..13] AdvA  (advertiser address)
 *   [14..17] LLData: Access Address (little-endian)
 *   ...      CRCInit, WinSize, WinOffset, Interval, Latency, Timeout,
 *            ChM, Hop/SCA
 */
#define VBT_CONNIND_INITA_OFF    2
#define VBT_CONNIND_ADVA_OFF     8
#define VBT_CONNIND_AA_OFF       14

/* ================================================================
 *  Hello / registration message
 *
 *  Sent by every node immediately after connecting, before any frame:
 *     [uint32 length (net)] [uint32 VBT_HELLO_MAGIC] [node_id\0] [flags?]
 *
 *  The flags byte is optional and trails node_id's NUL terminator; a
 *  hello that omits it implies flags = 0. VBT_HELLO_FLAG_PHYSICAL is
 *  reserved for a future physical Bluetooth bridge (a real radio whose
 *  links bypass the simulated propagation model), mirroring vwifi.
 * ================================================================ */
#define VBT_HELLO_MAGIC          0x48544256  /* "VBTH" */
#define VBT_HELLO_FLAG_PHYSICAL  0x01
/* VBT_HELLO_FLAG_MONITOR marks a promiscuous tap (e.g. medium_dump.py): the
 * hub delivers a copy of every PDU it forwards — advertising *and*
 * point-to-point connection data — to the monitor, which is otherwise not
 * a routing participant (it is never a fan-out target and its own-frame
 * filtering does not apply). This is the virtual equivalent of a BLE
 * sniffer that hears the whole air. */
#define VBT_HELLO_FLAG_MONITOR   0x02

/* ================================================================
 *  Frame header — prepended to every BLE PDU on the wire (44 bytes)
 *
 *  Field layout is chosen to be naturally aligned (no compiler padding)
 *  and stable across builds. All multi-byte fields are little-endian
 *  (native x86); only the 4-byte length prefix is network (big-endian).
 *
 *    Offset  Size  Field
 *    0       4     magic
 *    4       2     version
 *    6       2     pdu_len
 *    8       4     access_addr
 *    12      4     tsf_lo
 *    16      4     tsf_hi
 *    20      4     flags            (byte 23 = TTL, used by hub)
 *    24      6     tx_addr
 *    30      1     tx_addr_type     (0 = public, 1 = random)
 *    31      1     ll_type          (VBT_LL_ADV / VBT_LL_DATA)
 *    32      1     channel          (BLE channel index 0..39)
 *    33      1     phy              (VBT_PHY_*)
 *    34      1     tx_power_dbm     (advertiser/initiator TX power, signed)
 *    35      1     rssi             (per-link, filled by medium)
 *    36      2     conn_handle      (informational; 0 = none / advertising)
 *    38      6     _reserved        (must be zero)
 * ================================================================ */
struct vbt_frame_hdr {
    uint32_t    magic;              /* VBT_MAGIC */
    uint16_t    version;            /* VBT_VERSION */
    uint16_t    pdu_len;            /* length of BLE PDU following this header */
    uint32_t    access_addr;        /* LL Access Address (adv = 0x8E89BED6) */
    uint32_t    tsf_lo;             /* transmit timestamp low word */
    uint32_t    tsf_hi;             /* transmit timestamp high word */
    uint32_t    flags;              /* byte 23 = TTL (hub use); rest reserved */
    uint8_t     tx_addr[6];         /* transmitting device address */
    uint8_t     tx_addr_type;       /* 0 = public, 1 = random */
    uint8_t     ll_type;            /* VBT_LL_ADV / VBT_LL_DATA */
    uint8_t     channel;            /* BLE channel index 0..39 */
    uint8_t     phy;                /* VBT_PHY_* */
    int8_t      tx_power_dbm;       /* advertiser/initiator TX power (dBm) */
    int8_t      rssi;               /* simulated RSSI (dBm), filled by medium */
    uint16_t    conn_handle;        /* informational connection id (0 = none) */
    uint8_t     _reserved[6];       /* must be zero */
};

/* Header size on the wire. */
#define VBT_HDR_SIZE             sizeof(struct vbt_frame_hdr)

/* ================================================================
 *  Default medium parameters
 * ================================================================ */

/* Default RSSI reported for PDUs received over the medium when no
 * position-based propagation model applies. -40 dBm = strong signal,
 * appropriate for "same host" VMs. */
#define VBT_DEFAULT_RSSI         (-40)

/* Default advertiser TX power (dBm) when a node has not set one. */
#define VBT_DEFAULT_TXPOWER      0

/* Receive sensitivity floor (dBm). Below this a PDU is not decodable and
 * the propagation model drops it. Real BLE 1M receivers sit near -95 dBm. */
#define VBT_DEFAULT_RX_SENS      (-95)

/* Receive buffer size for reassembling length-prefixed messages from the
 * stream socket: 4 (length prefix) + max message. */
#define VBT_RXBUF_SIZE           (4 + VBT_HDR_SIZE + VBT_MAX_PDU_SIZE)

#ifndef __KERNEL__
/* ================================================================
 *  Device addresses
 *
 *  Every 6-byte address in this project (the wire header's tx_addr, the
 *  PDUs, the controller core's public address) is stored as Bluetooth
 *  sends it over HCI and the air: least-significant byte first. People
 *  write addresses most-significant first ("52:54:00:c6:b3:74"), so text
 *  goes through these two helpers in both directions.
 * ================================================================ */
#include <stdbool.h>
#include <stdio.h>

/* Parse "aa:bb:cc:dd:ee:ff" (as written) into wire order. */
static inline bool vbt_addr_parse(const char *s, uint8_t out[6])
{
    unsigned m[6];
    char tail;
    if (!s || sscanf(s, "%x:%x:%x:%x:%x:%x%c",
                     &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &tail) != 6)
        return false;
    for (int i = 0; i < 6; i++) {
        if (m[i] > 0xff) return false;
        out[5 - i] = (uint8_t)m[i];
    }
    return true;
}

/* Format a wire-order address as written ("aa:bb:cc:dd:ee:ff"). */
static inline void vbt_addr_format(char *out, size_t n, const uint8_t a[6])
{
    snprintf(out, n, "%02x:%02x:%02x:%02x:%02x:%02x",
             a[5], a[4], a[3], a[2], a[1], a[0]);
}

/* A stable locally-administered address derived from a node id, so it
 * reads 02:be:xx:xx:xx:xx (FNV-1a of the id). */
static inline void vbt_addr_derive(const char *node_id, uint8_t out[6])
{
    uint32_t h = 0x811c9dc5u;
    for (const char *p = node_id; *p; p++)
        h = (h ^ (uint8_t)*p) * 0x01000193u;
    out[5] = 0x02; out[4] = 0xbe;
    out[3] = (uint8_t)(h >> 24); out[2] = (uint8_t)(h >> 16);
    out[1] = (uint8_t)(h >> 8);  out[0] = (uint8_t)h;
}
#endif /* !__KERNEL__ */

#endif /* VBT_H */
