/*
 * QEMU Virtual BLE Controller — USB Bluetooth adapter (usb-vbt)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A USB Bluetooth radio that guests drive with the drivers they already
 * ship: it uses the standard USB HCI transport from the Bluetooth Core
 * spec (Vol 4 Part B) and reports class E0/01/01 (Wireless Controller /
 * RF / Bluetooth), which Linux's btusb and Windows' in-box bthusb.sys both
 * match by class. No guest driver install is needed, unlike
 * virtio-bluetooth-pci, whose virtio_bt driver Debian does not build and
 * Windows does not have.
 *
 * Behind the USB transport is the same vbt_ll controller core and
 * vbt-medium hub connection (vbt_qmedium) the virtio device uses.
 *
 * USB HCI transport:
 *   control EP0, class request (bmRequestType 0x20)   host -> HCI command
 *   interrupt IN 0x81                                  HCI events -> host
 *   bulk OUT 0x02 / bulk IN 0x82                       ACL data
 *   interface 1, isochronous 0x03/0x83 (alt 0..5)      SCO (accepted, unused)
 *
 * The IDs default to QEMU's vendor ID (0x46f4) rather than a real chip
 * vendor's: real IDs pull in vendor setup paths in the guest drivers
 * (firmware download, Linux's "fake CSR" checks for 0a12:0001), and the
 * class match is all either OS needs.
 *
 * Usage:
 *   -device usb-vbt,medium=/run/vbt/foo.sock,node_id=vm-a[,bdaddr=..]
 *                  [,hci_log=/path/trace.btsnoop][,bredr=on|off]
 *
 * bredr (default on) makes the controller dual-mode: it reports Classic
 * support and accepts the host's Classic setup, which Windows requires
 * (it stops initialising an LE-only radio). Classic has no peers on the
 * medium yet; see vbt_ll_set_bredr().
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/module.h"
#include "qemu/log.h"
#include "hw/core/qdev-properties.h"
#include "hw/usb/usb.h"
#include "migration/vmstate.h"
#include "qom/object.h"
#include "../usb/desc.h"

#include "vbt_ll.h"
#include "vbt.h"
#include "vbt_qmedium.h"

#define TYPE_USB_VBT "usb-vbt"
OBJECT_DECLARE_SIMPLE_TYPE(USBVbtState, USB_VBT)

#define EP_EVT   1     /* interrupt IN  */
#define EP_ACL   2     /* bulk IN + OUT */
#define EP_SCO   3     /* isochronous IN + OUT */

#define QLEN     256   /* packets buffered per direction toward the host */

/* One FIFO of HCI packets (without the H4 type byte) toward the host. A
 * packet may leave over several USB transfers if the host's buffer is
 * smaller than the packet; `off` is how much of the head has gone. */
typedef struct VbtUsbQueue {
    uint8_t  data[QLEN][VBT_MAX_MSG_SIZE];
    uint16_t len[QLEN];
    uint32_t head, tail;
    uint32_t off;
    uint64_t dropped;
} VbtUsbQueue;

struct USBVbtState {
    USBDevice parent_obj;

    char        *bdaddr_str;
    char        *hci_log_path;
    bool         bredr;
    uint8_t      bdaddr[6];
    struct vbt_ll *ll;
    VbtQMedium   m;
    VbtHciLog    hci_log;

    USBEndpoint *ep_evt;
    USBEndpoint *ep_acl_in;

    VbtUsbQueue  evt;
    VbtUsbQueue  acl;

    /* ACL out reassembly: one ACL packet can span several bulk transfers. */
    uint8_t      acl_out[1 + 4 + 65535];
    uint32_t     acl_out_len;
};

/* -------------------------------------------------------------------
 *  Descriptors
 * ------------------------------------------------------------------- */
enum {
    STR_MANUFACTURER = 1,
    STR_PRODUCT,
    STR_SERIALNUMBER,
};

static const USBDescStrings desc_strings = {
    [STR_MANUFACTURER] = "QEMU",
    [STR_PRODUCT]      = "Bluetooth Radio",
    [STR_SERIALNUMBER] = "1",
};

#define SCO_ALT(n, mps) {                                        \
    .bInterfaceNumber   = 1,                                     \
    .bAlternateSetting  = (n),                                   \
    .bNumEndpoints      = 2,                                     \
    .bInterfaceClass    = 0xe0,                                  \
    .bInterfaceSubClass = 0x01,                                  \
    .bInterfaceProtocol = 0x01,                                  \
    .eps = (USBDescEndpoint[]) {                                 \
        { .bEndpointAddress = USB_DIR_OUT | EP_SCO,              \
          .bmAttributes = USB_ENDPOINT_XFER_ISOC,                \
          .wMaxPacketSize = (mps), .bInterval = 1 },             \
        { .bEndpointAddress = USB_DIR_IN | EP_SCO,               \
          .bmAttributes = USB_ENDPOINT_XFER_ISOC,                \
          .wMaxPacketSize = (mps), .bInterval = 1 },             \
    },                                                           \
}

/* The interface layout every USB Bluetooth dongle uses: interface 0 for
 * HCI events and ACL, interface 1 with the standard SCO alternate settings
 * (0 bytes, 9, 17, 25, 33, 49). Drivers expect interface 1 to exist. */
static const USBDescIface desc_ifaces[] = {
    {
        .bInterfaceNumber   = 0,
        .bNumEndpoints      = 3,
        .bInterfaceClass    = 0xe0,   /* Wireless Controller */
        .bInterfaceSubClass = 0x01,   /* RF Controller */
        .bInterfaceProtocol = 0x01,   /* Bluetooth Programming Interface */
        .eps = (USBDescEndpoint[]) {
            { .bEndpointAddress = USB_DIR_IN | EP_EVT,
              .bmAttributes = USB_ENDPOINT_XFER_INT,
              .wMaxPacketSize = 16, .bInterval = 1 },
            { .bEndpointAddress = USB_DIR_OUT | EP_ACL,
              .bmAttributes = USB_ENDPOINT_XFER_BULK,
              .wMaxPacketSize = 64 },
            { .bEndpointAddress = USB_DIR_IN | EP_ACL,
              .bmAttributes = USB_ENDPOINT_XFER_BULK,
              .wMaxPacketSize = 64 },
        },
    },
    SCO_ALT(0, 0), SCO_ALT(1, 9), SCO_ALT(2, 17),
    SCO_ALT(3, 25), SCO_ALT(4, 33), SCO_ALT(5, 49),
};

static const USBDescDevice desc_device = {
    .bcdUSB             = 0x0200,
    .bDeviceClass       = 0xe0,
    .bDeviceSubClass    = 0x01,
    .bDeviceProtocol    = 0x01,
    .bMaxPacketSize0    = 64,
    .bNumConfigurations = 1,
    .confs = (USBDescConfig[]) {
        {
            .bNumInterfaces      = 2,
            .bConfigurationValue = 1,
            .bmAttributes        = USB_CFG_ATT_ONE | USB_CFG_ATT_WAKEUP,
            .bMaxPower           = 50,
            .nif = ARRAY_SIZE(desc_ifaces),
            .ifs = desc_ifaces,
        },
    },
};

static const USBDesc desc_usb_vbt = {
    .id = {
        .idVendor      = 0x46f4,   /* CRC16() of "QEMU" */
        .idProduct     = 0x0b10,
        .bcdDevice     = 0x0100,
        .iManufacturer = STR_MANUFACTURER,
        .iProduct      = STR_PRODUCT,
        .iSerialNumber = STR_SERIALNUMBER,
    },
    .full = &desc_device,
    .str  = desc_strings,
};

/* -------------------------------------------------------------------
 *  Queues toward the host
 * ------------------------------------------------------------------- */
static void q_reset(VbtUsbQueue *q)
{
    q->head = q->tail = q->off = 0;
}

static void q_push(USBVbtState *s, VbtUsbQueue *q, USBEndpoint *ep,
                   const uint8_t *data, size_t len)
{
    if (len > VBT_MAX_MSG_SIZE) return;
    if (q->tail - q->head >= QLEN) {
        if (!q->dropped++) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "usb-vbt: host is not reading, dropping packets\n");
        }
        return;
    }
    uint32_t i = q->tail % QLEN;
    memcpy(q->data[i], data, len);
    q->len[i] = (uint16_t)len;
    q->tail++;
    if (USB_DEVICE(s)->configuration) {
        usb_wakeup(ep, 0);
    }
}

/* Fill an IN transfer from the head packet. One transfer never carries
 * bytes from two packets: a short transfer is how the host learns where
 * a packet ends. */
static void q_pop(VbtUsbQueue *q, USBPacket *p)
{
    if (q->head == q->tail) {
        p->status = USB_RET_NAK;
        return;
    }
    uint32_t i = q->head % QLEN;
    size_t left = q->len[i] - q->off;
    size_t n = MIN(left, p->iov.size);
    usb_packet_copy(p, q->data[i] + q->off, n);
    q->off += n;
    if (q->off >= q->len[i]) {
        q->head++;
        q->off = 0;
    }
}

/* -------------------------------------------------------------------
 *  vbt_ll callbacks
 * ------------------------------------------------------------------- */
static void cb_hci_to_host(void *ctx, const uint8_t *pkt, size_t len)
{
    USBVbtState *s = ctx;
    if (len < 2) return;
    vbt_hcilog_write(&s->hci_log, false, pkt, len);
    switch (pkt[0]) {
    case HCI_EVT_PKT:
        q_push(s, &s->evt, s->ep_evt, pkt + 1, len - 1);
        break;
    case HCI_ACL_PKT:
        q_push(s, &s->acl, s->ep_acl_in, pkt + 1, len - 1);
        break;
    default:
        break;
    }
}

static void cb_pdu_to_medium(void *ctx, const struct vbt_frame_hdr *hdr,
                             const uint8_t *pdu, size_t pdu_len)
{
    vbt_qmedium_send(&((USBVbtState *)ctx)->m, hdr, pdu, pdu_len);
}

/* -------------------------------------------------------------------
 *  Host -> controller
 * ------------------------------------------------------------------- */
static void usb_vbt_command(USBVbtState *s, const uint8_t *data, int length)
{
    uint8_t pkt[1 + 3 + 255];
    if (length < 3 || length > 3 + 255) return;
    pkt[0] = HCI_CMD_PKT;
    memcpy(pkt + 1, data, length);
    vbt_hcilog_write(&s->hci_log, true, pkt, 1 + length);
    vbt_ll_hci_from_host(s->ll, pkt, 1 + length);
}

static void usb_vbt_acl_out(USBVbtState *s, USBPacket *p)
{
    size_t room = sizeof(s->acl_out) - s->acl_out_len;
    size_t n = MIN(p->iov.size, room);
    if (s->acl_out_len == 0) {
        s->acl_out[0] = HCI_ACL_PKT;
        s->acl_out_len = 1;
        room--;
        n = MIN(p->iov.size, room);
    }
    usb_packet_copy(p, s->acl_out + s->acl_out_len, n);
    s->acl_out_len += n;

    /* Hand over every complete packet: [type][handle:2][len:2][data]. */
    while (s->acl_out_len >= 5) {
        uint32_t want = 5 + (s->acl_out[3] | (s->acl_out[4] << 8));
        if (s->acl_out_len < want) break;
        vbt_hcilog_write(&s->hci_log, true, s->acl_out, want);
        vbt_ll_hci_from_host(s->ll, s->acl_out, want);
        uint32_t rest = s->acl_out_len - want;
        if (rest) {
            memmove(s->acl_out + 1, s->acl_out + want, rest);
        }
        s->acl_out_len = rest ? 1 + rest : 0;
    }
    if (s->acl_out_len == sizeof(s->acl_out)) {
        s->acl_out_len = 0;        /* garbage length; resynchronise */
    }
}

/* -------------------------------------------------------------------
 *  USB device callbacks
 * ------------------------------------------------------------------- */
static void usb_vbt_handle_reset(USBDevice *dev)
{
    USBVbtState *s = USB_VBT(dev);
    /* Like virtio-bt: drop queued traffic, but don't synthesize an HCI
     * Reset; the host sends its own as the first command. */
    q_reset(&s->evt);
    q_reset(&s->acl);
    s->acl_out_len = 0;
}

static void usb_vbt_handle_control(USBDevice *dev, USBPacket *p, int request,
                                   int value, int index, int length,
                                   uint8_t *data)
{
    USBVbtState *s = USB_VBT(dev);

    int ret = usb_desc_handle_control(dev, p, request, value, index, length,
                                      data);
    if (ret >= 0) {
        if (request == (DeviceOutRequest | USB_REQ_SET_CONFIGURATION)) {
            usb_vbt_handle_reset(dev);
        }
        return;
    }

    switch (request) {
    /* HCI command: class request to the device (0x20) per the spec; some
     * hosts address it to interface 0 (0x21) instead. */
    case ((USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_DEVICE) << 8):
    case ((USB_DIR_OUT | USB_TYPE_CLASS | USB_RECIP_INTERFACE) << 8):
        usb_vbt_command(s, data, length);
        break;
    case InterfaceRequest | USB_REQ_GET_STATUS:
    case EndpointRequest | USB_REQ_GET_STATUS:
        data[0] = 0;
        data[1] = 0;
        p->actual_length = 2;
        break;
    case EndpointOutRequest | USB_REQ_CLEAR_FEATURE:
        /* Clearing a halt: nothing is ever halted here. */
        break;
    default:
        p->status = USB_RET_STALL;
        break;
    }
}

static void usb_vbt_handle_data(USBDevice *dev, USBPacket *p)
{
    USBVbtState *s = USB_VBT(dev);

    switch (p->pid) {
    case USB_TOKEN_IN:
        switch (p->ep->nr) {
        case EP_EVT: q_pop(&s->evt, p); return;
        case EP_ACL: q_pop(&s->acl, p); return;
        case EP_SCO: return;          /* no voice: empty isochronous frame */
        }
        break;
    case USB_TOKEN_OUT:
        switch (p->ep->nr) {
        case EP_ACL: usb_vbt_acl_out(s, p); return;
        case EP_SCO: return;          /* discard voice */
        }
        break;
    }
    p->status = USB_RET_STALL;
}

static void usb_vbt_after_tick(void *opaque)
{
    USBVbtState *s = opaque;
    /* Belt and braces: if a wakeup was missed (e.g. the packet was queued
     * before the host configured the device), poke the endpoints again. */
    if (!USB_DEVICE(s)->configuration) return;
    if (s->evt.head != s->evt.tail) usb_wakeup(s->ep_evt, 0);
    if (s->acl.head != s->acl.tail) usb_wakeup(s->ep_acl_in, 0);
}

static void usb_vbt_realize(USBDevice *dev, Error **errp)
{
    USBVbtState *s = USB_VBT(dev);

    if (!vbt_hcilog_open(&s->hci_log, s->hci_log_path, errp)) {
        return;
    }
    usb_desc_create_serial(dev);
    usb_desc_init(dev);
    s->ep_evt = usb_ep_get(dev, USB_TOKEN_IN, EP_EVT);
    s->ep_acl_in = usb_ep_get(dev, USB_TOKEN_IN, EP_ACL);

    vbt_qmedium_bdaddr(s->bdaddr_str, s->m.node_id, s->bdaddr);
    struct vbt_ll_ops o = { cb_hci_to_host, cb_pdu_to_medium, s };
    s->ll = vbt_ll_new(&o, s->bdaddr);
    if (!s->ll) {
        error_setg(errp, "usb-vbt: failed to create controller core");
        return;
    }
    vbt_ll_set_bredr(s->ll, s->bredr);
    usb_vbt_handle_reset(dev);

    s->m.log_prefix = "usb-vbt";
    s->m.ll = s->ll;
    s->m.after_tick = usb_vbt_after_tick;
    s->m.opaque = s;
    vbt_qmedium_start(&s->m);

    char astr[24];
    vbt_addr_format(astr, sizeof(astr), s->bdaddr);
    qemu_log_mask(LOG_GUEST_ERROR, "usb-vbt: realized bdaddr %s\n", astr);
}

static void usb_vbt_unrealize(USBDevice *dev)
{
    USBVbtState *s = USB_VBT(dev);
    if (s->ll) vbt_ll_power_off(s->ll);   /* peers hear the links end */
    vbt_qmedium_stop(&s->m);
    if (s->ll) { vbt_ll_free(s->ll); s->ll = NULL; }
    vbt_hcilog_close(&s->hci_log);
}

static const Property usb_vbt_properties[] = {
    DEFINE_PROP_STRING("medium", USBVbtState, m.path),
    DEFINE_PROP_STRING("node_id", USBVbtState, m.node_id),
    DEFINE_PROP_STRING("bdaddr", USBVbtState, bdaddr_str),
    DEFINE_PROP_STRING("hci_log", USBVbtState, hci_log_path),
    /* Dual-mode like a real dongle; Windows won't start an LE-only one. */
    DEFINE_PROP_BOOL("bredr", USBVbtState, bredr, true),
};

static const VMStateDescription vmstate_usb_vbt = {
    .name = "usb-vbt",
    .unmigratable = 1,
};

static void usb_vbt_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    USBDeviceClass *uc = USB_DEVICE_CLASS(klass);
    (void)data;

    uc->realize        = usb_vbt_realize;
    uc->unrealize      = usb_vbt_unrealize;
    uc->product_desc   = "Virtual Bluetooth radio (vbt)";
    uc->usb_desc       = &desc_usb_vbt;
    uc->handle_reset   = usb_vbt_handle_reset;
    uc->handle_control = usb_vbt_handle_control;
    uc->handle_data    = usb_vbt_handle_data;
    dc->desc           = "Virtual BLE controller as a USB Bluetooth adapter";
    dc->vmsd           = &vmstate_usb_vbt;
    device_class_set_props(dc, usb_vbt_properties);
    set_bit(DEVICE_CATEGORY_NETWORK, dc->categories);
}

static const TypeInfo usb_vbt_info = {
    .name          = TYPE_USB_VBT,
    .parent        = TYPE_USB_DEVICE,
    .instance_size = sizeof(USBVbtState),
    .class_init    = usb_vbt_class_init,
};

static void usb_vbt_register_types(void)
{
    type_register_static(&usb_vbt_info);
}

type_init(usb_vbt_register_types)
