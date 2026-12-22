#!/system/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# ==============================================================================
# SAN_I_Tools — Common Android Recovery High-Speed USB Virtual Disk (UMS) Helper
#
# Exposes ONLY `/dev/block/by-name/userdata` via Linux USB Gadget ConfigFS
# `mass_storage` so the PC sees ONLY the safe userdata window as a High-Speed
# USB Flashdisk (~30-40 MB/s on USB 2.0 HS, 200+ MB/s on USB 3.0) — outer GPT,
# super, nvram, nvdata, proinfo, persist, and lk remain 100% invisible to PC!
#
# Works across MediaTek, Qualcomm, Exynos recoveries that mount /config/usb_gadget.
# Usage (from adb shell in recovery):
#   sh /tmp/Setup-RecoveryUms.sh start
#   sh /tmp/Setup-RecoveryUms.sh stop
# ==============================================================================
set -eu

ACTION="${1:-status}"
USERDATA_BLK=""

for cand in \
    /dev/block/by-name/userdata \
    /dev/block/bootdevice/by-name/userdata \
    /dev/block/platform/bootdevice/by-name/userdata; do
    if [ -e "$cand" ]; then
        USERDATA_BLK="$(readlink -f "$cand" 2>/dev/null || echo "$cand")"
        break
    fi
done

GADGET_ROOT="/config/usb_gadget/g1"
[ -d "$GADGET_ROOT" ] || GADGET_ROOT="/sys/kernel/config/usb_gadget/g1"

if [ ! -d "$GADGET_ROOT" ]; then
    echo "ERROR: USB ConfigFS gadget root not found (/config/usb_gadget/g1)." >&2
    exit 1
fi

ACTIVE_UDC="$(cat "$GADGET_ROOT/UDC" 2>/dev/null || true)"
if [ -n "$ACTIVE_UDC" ]; then
    UDC_NAME="$ACTIVE_UDC"
else
    UDC_NAME="$(ls /sys/class/udc 2>/dev/null | grep -v '^dummy_udc' | head -n 1 || true)"
    [ -n "$UDC_NAME" ] || UDC_NAME="$(ls /sys/class/udc 2>/dev/null | head -n 1 || true)"
fi

if [ -d "$GADGET_ROOT/functions/mass_storage.usb0" ]; then
    UMS_FUNC="mass_storage.usb0"
else
    UMS_FUNC="mass_storage.0"
fi
CFG_DIR="$GADGET_ROOT/configs/b.1"
UMS_LINK="$CFG_DIR/f_san_ums"

case "$ACTION" in
    status)
        SE_MODE="$(getenforce 2>/dev/null || echo UNKNOWN)"
        echo "Gadget root : $GADGET_ROOT"
        echo "UDC         : ${UDC_NAME:-NONE}"
        echo "UMS Func    : $UMS_FUNC"
        echo "Userdata    : ${USERDATA_BLK:-NOT_FOUND}"
        echo "Active UDC  : ${ACTIVE_UDC:-NONE}"
        echo "SELinux     : $SE_MODE"
        if [ "$SE_MODE" = "Enforcing" ]; then
            echo "WARNING     : Stock Enforcing kernels deny f_mass_storage (u:r:kernel:s0) block_device access."
            echo "              If PC sees CRC/bad-block errors, use a permissive recovery kernel or SAN_I_Tools deploy-fastboot."
        fi
        ;;
    start)
        if [ -z "$USERDATA_BLK" ]; then
            echo "ERROR: Could not locate by-name/userdata block device!" >&2
            exit 1
        fi
        SE_MODE="$(getenforce 2>/dev/null || echo UNKNOWN)"
        if [ "$SE_MODE" = "Enforcing" ]; then
            echo "WARNING: SELinux is Enforcing. Stock Android user kernels reject kernel file-storage I/O on userdata (avc: denied)." >&2
            echo "         If diskpart/Windows reports CRC/bad-block errors on the USB disk, use Transport 2 (deploy-fastboot) instead." >&2
        fi
        # Safety check: refuse exposing whole disk (sda/sdb/sdc/mmcblk0) directly!
        case "$USERDATA_BLK" in
            */sda|*/sdb|*/sdc|*/mmcblk0)
                echo "SAFETY BLOCK: Refusing to expose whole physical disk ($USERDATA_BLK)!" >&2
                exit 1
                ;;
        esac
        # Unmount /data cleanly if recovery auto-mounted it
        umount /data 2>/dev/null || true
        umount /sdcard 2>/dev/null || true
        sync

        # Preserve existing ADB function (f1 -> ffs.adb) and add composite mass_storage
        echo "" > "$GADGET_ROOT/UDC"
        mkdir -p "$GADGET_ROOT/functions/$UMS_FUNC/lun.0"
        echo 0 > "$GADGET_ROOT/functions/$UMS_FUNC/lun.0/ro"
        echo 1 > "$GADGET_ROOT/functions/$UMS_FUNC/lun.0/removable"
        echo "$USERDATA_BLK" > "$GADGET_ROOT/functions/$UMS_FUNC/lun.0/file"

        if [ ! -e "$UMS_LINK" ]; then
            ln -s "$GADGET_ROOT/functions/$UMS_FUNC" "$UMS_LINK"
        fi
        echo "$UDC_NAME" > "$GADGET_ROOT/UDC"
        echo "[OK] SAN I Recovery Virtual Disk ACTIVE (ONLY userdata: $USERDATA_BLK on $UDC_NAME)"
        ;;
    stop)
        sync
        echo "" > "$GADGET_ROOT/UDC"
        if [ -e "$GADGET_ROOT/functions/$UMS_FUNC/lun.0/file" ]; then
            echo "" > "$GADGET_ROOT/functions/$UMS_FUNC/lun.0/file"
        fi
        rm -f "$UMS_LINK" "$CFG_DIR/mass_storage.0" 2>/dev/null || true
        [ -n "$UDC_NAME" ] && echo "$UDC_NAME" > "$GADGET_ROOT/UDC"
        echo "[OK] SAN I Recovery Virtual Disk stopped."
        ;;
    *)
        echo "Usage: $0 {status|start|stop}" >&2
        exit 2
        ;;
esac
