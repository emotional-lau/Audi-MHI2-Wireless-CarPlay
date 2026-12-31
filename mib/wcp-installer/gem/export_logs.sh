#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH

WCP_ROOT=${WCP_ROOT:-}
echo '=== P0916 Native Wireless CarPlay - Export Logs ==='
echo 'Running: locating SD card ...'
daemon_sh="${WCP_ROOT}/mnt/app/p0916_wcp/wcp_daemon.sh"
if [ ! -r "$daemon_sh" ]; then
    echo 'P0916 ERROR: wcp_daemon.sh not found.'
    echo '----------------------------------------'
    echo '[FAILED] Export failed. Press BACK to exit.'
    exit 1
fi

sd_dir=
for cand in "${WCP_ROOT}/fs/sda0" "${WCP_ROOT}/net/mmx/fs/sda0"; do
    if [ -d "$cand" ]; then
        sd_dir=$cand
        break
    fi
done
if [ -z "$sd_dir" ]; then
    echo 'P0916 ERROR: SD card not inserted.'
    echo '----------------------------------------'
    echo '[FAILED] Export failed. Press BACK to exit.'
    exit 1
fi

echo 'Running: copying RAM logs to SD (please wait) ...'
out=$(/bin/sh "$daemon_sh" snapshot_once "$sd_dir" export) || {
    echo 'P0916 ERROR: failed to export RAM logs to SD card.'
    echo '----------------------------------------'
    echo '[FAILED] Export failed. Press BACK to exit.'
    exit 1
}
out_dir=${out%% *}
echo 'Running: collecting system & Wi-Fi/PF diagnostics ...'
if [ -n "$out_dir" ] && [ -d "$out_dir" ]; then
    ram="${WCP_ROOT}/ramdisk/p0916-btstack-trial"
    uap_bin="${WCP_ROOT}/mnt/app/armle/sbin/uaputl"
    [ -x "$uap_bin" ] || uap_bin=$(command -v uaputl 2>/dev/null || echo '')
    pf_bin="${WCP_ROOT}/mnt/app/armle/sbin/pfctl"
    [ -x "$pf_bin" ] || pf_bin=$(command -v pfctl 2>/dev/null || echo '')
    {
        echo '[Ramdisk & Files]'
        df -k "${WCP_ROOT}/ramdisk" 2>&1 || :
        ls -la "$ram" 2>&1 || :
        echo '[Processes]'
        pidin -F '%a %e %n' 2>/dev/null | awk '$3 ~ /(^|\/)(servicemgrmibhigh|connectivity_launcher|btstack(\.orig)?|bluetooth|connectionmanager(\.orig)?|smartphone_integrator(\.orig)?|dio_manager|mfi_signer|mfi_cert|wcp_daemon|mdnsd|altscreen_render|maneuver_render|cursor_render)$/ {print}' || :
        echo '[Touchpad cursor]'
        for cursor_log in /tmp/cursor_render.log /tmp/touch_cursor.log /tmp/touch_pinch.log; do
            [ -r "${WCP_ROOT}$cursor_log" ] || continue
            echo "$cursor_log"
            tail -n 40 "${WCP_ROOT}$cursor_log" 2>/dev/null || :
        done
        echo '[Wi-Fi & PF]'
        if [ -x "$uap_bin" ]; then
            "$uap_bin" -i uap0 sys_cfg_bss_status 2>&1 || :
            "$uap_bin" -i uap0 sys_cfg_custom_ie 2>&1 | awk '/Querying|^Index|^Management Subtype Mask|^IE Buffer:/ {print}' || :
            "$uap_bin" -i uap0 sta_list 2>&1 | awk '/Number of STA/ {print}' || :
        fi
        if [ -x "$pf_bin" ]; then
            "$pf_bin" -sr 2>&1 || :
        fi
        echo '[pf.conf source: wlan rules]'
        awk '/wlan_if|ppp_if|ecm_if|altq/ { print NR ": " $0 }' "${WCP_ROOT}/etc/pf.conf" 2>&1 || :
        echo '[Forensics & Sloginfo]'
        core_dir="${WCP_ROOT}/mnt/ota/system/core"
        if [ -d "$core_dir" ]; then
            echo "core_dir=$core_dir"
            ls -lt "$core_dir" 2>&1 | awk 'NR <= 20 { print }' || :
            latest_core=$(ls -1 "$core_dir" 2>/dev/null | awk '/^[0-9]+$/ { if (($0 + 0) > max) { max = $0 + 0; best = $0 } } END { if (best != "") print best }')
            if [ -n "$latest_core" ] && [ -d "$core_dir/$latest_core" ]; then
                echo "core_sub=$core_dir/$latest_core"
                ls -lt "$core_dir/$latest_core" 2>&1 | awk 'NR <= 20 { print }' || :
            fi
        else
            echo 'core_dir=missing'
        fi
        if command -v sloginfo >/dev/null 2>&1; then
            sloginfo 2>/dev/null | awk '
                {
                    sub(/\r$/, "")
                    lc = tolower($0)
                    if (lc ~ /(mac|ssid|psk|pass|vin|uuid|bdaddr|btaddr|iphone|name=)/) next
                    if (lc ~ /[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]/) next
                    if (lc ~ /(btstack|connectivity_launcher|reset_bt|smartphone_integrator|cdiomanager|p0916|<screen>|bluetooth)/) {
                        ln[n++ % 80] = $0
                    }
                }
                END {
                    start = (n > 80) ? (n - 80) : 0
                    for (i = start; i < n; i++) print ln[i % 80]
                    print "slog_filtered_total=" (n + 0)
                }' || :
        fi
    } > "$out_dir/diag.txt.tmp" 2>/dev/null && mv -f "$out_dir/diag.txt.tmp" "$out_dir/diag.txt" 2>/dev/null || rm -f "$out_dir/diag.txt.tmp" 2>/dev/null
    sync >/dev/null 2>&1 || :
fi
echo "Result : Exported RAM logs -> $out"
echo '----------------------------------------'
echo '[DONE] Export complete. Safe to press BACK and remove SD.'
exit 0
