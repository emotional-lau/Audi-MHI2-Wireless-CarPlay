#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH

WCP_ROOT=${WCP_ROOT:-}
ensure_dir() {
    for _ed_path in "$@"; do
        [ -d "$_ed_path" ] && continue
        mkdir "$_ed_path" 2>/dev/null || mkdir -p "$_ed_path" 2>/dev/null || [ -d "$_ed_path" ] || return 1
    done
    return 0
}

echo '=== MHI2 Wireless CarPlay - Disable ==='
echo 'Running: writing disabled flag ...'
ota_base="${WCP_ROOT}/mnt/ota/mhi2_wcp"
ensure_dir "$ota_base" || {
    echo 'MHI2 WCP ERROR: /mnt/ota/mhi2_wcp unavailable.'
    echo '----------------------------------------'
    echo '[FAILED] Operation failed. Press BACK to exit.'
    exit 1
}
echo 'disabled_by_gem' > "$ota_base/disabled.tmp" 2>/dev/null && mv -f "$ota_base/disabled.tmp" "$ota_base/disabled" 2>/dev/null || {
    rm -f "$ota_base/disabled.tmp" 2>/dev/null
    echo 'MHI2 WCP ERROR: failed to write disabled marker.'
    echo '----------------------------------------'
    echo '[FAILED] Operation failed. Press BACK to exit.'
    exit 1
}
echo 'Running: syncing filesystem ...'
sync >/dev/null 2>&1 || :
echo 'Result : Wireless CarPlay: DISABLED / Stock Wired Mode (reboot MMI to take effect).'
echo 'Note   : All wrappers (including Anti-SIM popup patch) fall back to stock.'
echo '----------------------------------------'
echo '[DONE] Operation finished. Press BACK to exit.'
exit 0
