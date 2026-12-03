#!/bin/sh
# Windows 11 arm64 reference VM.
#   install  boot the Windows ISO with the VM disk attached, to install Windows
#   boot     start the installed Windows; changes are kept (finish setup, updates)
#   test     start the installed Windows; every change is discarded on exit
# The VM only ever gets $DISK and the ISO (read-only). It has no network and no
# shared folders. Never add host disks here. $DISK is backed up before each
# session that writes it. Use 'test' to compare behaviour with LiberNT, so the
# reference image never changes.
# There is no TPM: QEMU's tpm-tis-device fails under HVF (HV_BAD_ARGUMENT), so
# Setup's TPM and Secure Boot checks are skipped with HKLM\SYSTEM\Setup\LabConfig.
set -eu
MODE="${1:-test}"
[ $# -gt 0 ] && shift
DIR="${WIN_DIR:-$HOME/win11-vm}"
DISK="$DIR/win11.qcow2"
VARS="$DIR/efivars.fd"
ISO="${WIN_ISO:-$HOME/Downloads/Windows11_Client_arm64_en-us_26300_9457.iso}"

mkdir -p "$DIR"
[ -f "$VARS" ] || cp /opt/homebrew/share/qemu/edk2-arm-vars.fd "$VARS"

if [ -f "$DISK" ] && lsof -- "$DISK" >/dev/null 2>&1; then
  echo "$DISK is in use by a running VM; close it first." >&2; exit 1
fi

case "$MODE" in
  install) [ -f "$ISO" ] || { echo "No ISO at $ISO" >&2; exit 1; }
           [ -f "$DISK" ] || qemu-img create -f qcow2 "$DISK" 64G
           set -- "$@" -drive "file=$ISO,media=cdrom,readonly=on,if=none,id=cd" \
             -device usb-storage,drive=cd,removable=true,bootindex=0
           DISKOPT="file=$DISK,format=qcow2,if=none,id=hd" ;;
  boot)    [ -f "$DISK" ] || { echo "No disk at $DISK; run '$0 install' first." >&2; exit 1; }
           cp -c "$DISK" "$DISK.bak"
           DISKOPT="file=$DISK,format=qcow2,if=none,id=hd" ;;
  test)    [ -f "$DISK" ] || { echo "No disk at $DISK; run '$0 install' first." >&2; exit 1; }
           DISKOPT="file=$DISK,format=qcow2,if=none,id=hd,snapshot=on" ;;
  *)       echo "usage: $0 [install|boot|test] [extra QEMU args]" >&2; exit 2 ;;
esac

exec qemu-system-aarch64 -M virt,gic-version=3 -accel hvf -cpu host -smp 6 -m 6G \
  -drive if=pflash,format=raw,readonly=on,file=/opt/homebrew/share/qemu/edk2-aarch64-code.fd \
  -drive "if=pflash,format=raw,file=$VARS" \
  -device ramfb -device qemu-xhci -device usb-kbd -device usb-tablet \
  -drive "$DISKOPT" -device nvme,drive=hd,serial=win11,bootindex=1 \
  -nic none -qmp "unix:/tmp/win11-qmp-$(id -u).sock,server=on,wait=off" \
  -display "${WIN_DISPLAY:-cocoa,zoom-to-fit=on,zoom-interpolation=off}" "$@"
