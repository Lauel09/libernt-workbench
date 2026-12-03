#!/bin/sh
# LiberNT arm64 VM.
#   try      boot the build image, discard all writes (default)
#   install  boot the build image (writes discarded) with a persistent target disk attached
#   boot     boot the installed persistent disk; changes are kept
#   restore  undo the last install/boot session: the disk goes back to how it
#            was before it (empty, if that session was the first install).
#            The current disk is kept as $DISK.replaced-<date>, never deleted.
# The VM only ever gets $IMG (writes discarded) and $DISK. Never add host disks
# or shared folders here. $DISK is backed up before each session that writes it.
#
# Screen: starts at 1024x768. For a sharp full screen on the 4K display, pick
# 1280x720 in LiberNT, then View > Enter Fullscreen in QEMU: that is exactly
# 3x, so every pixel stays crisp. A dragged window size scales unevenly.
# Only pick 1280x720, 1280x800, 1280x1024, 1152x864 or 640x480: 1920x1200,
# 1920x1080, 1600x1200 and 1680x1050 crash QEMU, others are untested.
# The screen stays black until the driver loads; LNT_VIDEO=basic shows boot
# screens and the boot menu instead, fixed at 800x600.
set -eu
MODE="${1:-try}"
[ $# -gt 0 ] && shift
IMG="${LNT_IMG:-$HOME/Documents/libernt/output-Clang-arm64-debug/LiberNT.img}"
DISK="${LNT_DISK:-$HOME/libernt-vm/arm64.qcow2}"

source_disk() {
  set -- -drive "file=$IMG,format=raw,if=none,id=src,snapshot=on" -device nvme,drive=src,serial=lntsrc,bootindex=1
  printf '%s\n' "$@"
}
target_disk() {
  printf '%s\n' -drive "file=$DISK,format=qcow2,if=none,id=dst" -device "nvme,drive=dst,serial=lntdst,bootindex=$1"
}

not_in_use() {
  if [ -f "$DISK" ] && lsof -- "$DISK" >/dev/null 2>&1; then
    echo "$DISK is in use by a running VM; close it first." >&2; exit 1
  fi
}
# APFS clones: instant, and only changed blocks take extra space. Keeps three.
backup_disk() {
  not_in_use
  [ -f "$DISK" ] || return 0
  [ ! -f "$DISK.bak2" ] || mv -f "$DISK.bak2" "$DISK.bak3"
  [ ! -f "$DISK.bak1" ] || mv -f "$DISK.bak1" "$DISK.bak2"
  cp -c "$DISK" "$DISK.bak1"
}

case "$MODE" in
  restore) not_in_use
           [ -f "$DISK.bak1" ] || { echo "No backup of $DISK." >&2; exit 1; }
           KEPT="$DISK.replaced-$(date +%Y%m%d-%H%M%S)"
           [ ! -e "$KEPT" ] || { echo "$KEPT already exists; try again in a second." >&2; exit 1; }
           [ ! -f "$DISK" ] || mv -n "$DISK" "$KEPT"
           [ ! -e "$DISK" ] || { echo "Could not move $DISK aside; nothing changed." >&2; exit 1; }
           cp -c "$DISK.bak1" "$DISK"
           echo "Restored $DISK from $DISK.bak1 (previous disk kept as $KEPT)."
           exit 0 ;;
  try)     DISKS=$(source_disk) ;;
  install) mkdir -p "$(dirname "$DISK")"
           backup_disk
           [ -f "$DISK" ] || qemu-img create -f qcow2 "$DISK" 32G
           DISKS="$(source_disk)
$(target_disk 2)" ;;
  boot)    [ -f "$DISK" ] || { echo "No disk at $DISK; run '$0 install' first." >&2; exit 1; }
           backup_disk
           DISKS=$(target_disk 1) ;;
  *)       echo "usage: $0 [try|install|boot|restore] [extra QEMU args]" >&2; exit 2 ;;
esac

# One argument per line, so paths with spaces survive.
OLDIFS=$IFS
IFS='
'
set -f
set -- "$@" $DISKS
set +f
IFS=$OLDIFS

case "${LNT_VIDEO:-desktop}" in
  desktop) VIDEO=secondary-vga ;;
  basic)   VIDEO=ramfb ;;
  *)       echo "LNT_VIDEO must be desktop or basic" >&2; exit 2 ;;
esac

exec qemu-system-aarch64 -M virt,gic-version=3 -accel hvf -cpu host -smp 4 -m 4G \
  -bios /opt/homebrew/share/qemu/edk2-aarch64-code.fd \
  -device "$VIDEO" -device qemu-xhci -device usb-kbd -device usb-tablet \
  -audiodev coreaudio,id=snd0 -device ich9-intel-hda -device hda-duplex,audiodev=snd0 \
  -display "${LNT_DISPLAY:-cocoa,zoom-to-fit=on,zoom-interpolation=off}" -serial "${LNT_SERIAL:-stdio}" "$@"
