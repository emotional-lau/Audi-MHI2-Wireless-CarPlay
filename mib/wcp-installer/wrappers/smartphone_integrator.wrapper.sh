#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH
WCP_ROOT=${WCP_ROOT:-}
ORIG="${WCP_ROOT}/mnt/app/eso/bin/apps/smartphone_integrator.orig"
TARGET="${WCP_ROOT}/mnt/app/mhi2_wcp/bin/smartphone_integrator"
PREP="${WCP_ROOT}/mnt/app/mhi2_wcp/wcp_prep_ram.sh"
RAM="${WCP_ROOT}/ramdisk/p0916-btstack-trial"

wlog() {
    if [ -d "${WCP_ROOT}/ramdisk" ]; then
        [ -d "$RAM" ] || mkdir "$RAM" 2>/dev/null || mkdir -p "$RAM" 2>/dev/null || :
        echo "$1" >> "$RAM/wrapper.log" 2>/dev/null || :
    fi
}

if [ -r "${WCP_ROOT}/dev/ooc/startup" ] && [ "$(cat "${WCP_ROOT}/dev/ooc/startup" 2>/dev/null)" != normal ]; then
    wlog 'smartphone_integrator: fallback_orig reason=ooc_not_normal'
    exec "$ORIG" "$@"
fi
if [ -e "${WCP_ROOT}/mnt/ota/mhi2_wcp/disabled" ] || [ -e "${WCP_ROOT}/mnt/app/mhi2_wcp/disabled" ] || \
   [ -e "${WCP_ROOT}/mnt/ota/p0916_wcp/disabled" ] || [ -e "${WCP_ROOT}/mnt/app/p0916_wcp/disabled" ]; then
    wlog 'smartphone_integrator: fallback_orig reason=disabled'
    exec "$ORIG" "$@"
fi
for d in sda0 sda1 usb0 usb1; do
    if [ -e "${WCP_ROOT}/fs/$d/mhi2_wcp_disable" ] || [ -e "${WCP_ROOT}/fs/$d/MHI2_WCP_DISABLE" ] || \
       [ -e "${WCP_ROOT}/fs/$d/p0916_wcp_disable" ] || [ -e "${WCP_ROOT}/fs/$d/P0916_WCP_DISABLE" ]; then
        wlog "smartphone_integrator: fallback_orig reason=ext_disable_$d"
        exec "$ORIG" "$@"
    fi
done
if [ ! -x "$TARGET" ] || [ ! -r "$PREP" ]; then
    wlog 'smartphone_integrator: fallback_orig reason=missing_target'
    exec "$ORIG" "$@"
fi
if ! /bin/sh "$PREP"; then
    wlog 'smartphone_integrator: fallback_orig reason=prep_fail'
    exec "$ORIG" "$@"
fi
wlog 'smartphone_integrator: exec_target'
exec "$TARGET" "$@"
