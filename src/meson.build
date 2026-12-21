# QEMU virtual Bluetooth (vbt) devices — Meson build integration
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Placed at hw/bluetooth/meson.build inside the QEMU source tree by
# scripts/integrate.sh. The parent hw/meson.build gets a
# subdir('bluetooth') entry.
#
# The vbt-medium hub and vbt-controller host bridge are standalone tools
# built from the repo's top-level Makefile, not here.

# Controller core + hub connection, shared by both front ends.
system_ss.add(when: 'CONFIG_VBT_CORE', if_true: files(
  'vbt_ll.c',
  'vbt_qmedium.c',
))
system_ss.add(when: 'CONFIG_VBT_VIRTIO', if_true: files('vbt_virtio.c'))
system_ss.add(when: 'CONFIG_VBT_USB', if_true: files('vbt_usb.c'))
