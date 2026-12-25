#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH

WCP_ROOT=${WCP_ROOT:-}
echo '=== MHI2 Wireless CarPlay - Enable ==='
echo 'Running: removing disabled flag ...'
rm -f "${WCP_ROOT}/mnt/ota/mhi2_wcp/disabled" "${WCP_ROOT}/mnt/app/mhi2_wcp/disabled" \
      "${WCP_ROOT}/mnt/ota/p0916_wcp/disabled" "${WCP_ROOT}/mnt/app/p0916_wcp/disabled" 2>/dev/null || {
    echo 'MHI2 WCP ERROR: failed to remove disabled marker.'
    echo '----------------------------------------'
    echo '[FAILED] Operation failed. Press BACK to exit.'
    exit 1
}
echo 'Running: syncing filesystem ...'
sync >/dev/null 2>&1 || :
echo 'Result : Wireless CarPlay: ENABLED (reboot MMI to take effect).'
echo '----------------------------------------'
echo '[DONE] Operation finished. Press BACK to exit.'
exit 0
