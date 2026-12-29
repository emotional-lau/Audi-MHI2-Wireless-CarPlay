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

echo '=== MHI2 Wireless CarPlay - Export Logs ==='
echo 'Running: locating SD card ...'
daemon_sh="${WCP_ROOT}/mnt/app/mhi2_wcp/wcp_daemon.sh"
if [ ! -r "$daemon_sh" ]; then
    echo 'MHI2 WCP ERROR: wcp_daemon.sh not found.'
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
    echo 'MHI2 WCP ERROR: SD card not inserted.'
    echo '----------------------------------------'
    echo '[FAILED] Export failed. Press BACK to exit.'
    exit 1
fi

echo 'Running: copying RAM logs to SD (please wait) ...'
out=$(/bin/sh "$daemon_sh" snapshot_once "$sd_dir" export) || {
    echo 'MHI2 WCP ERROR: failed to export RAM logs to SD card.'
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
        pidin -F '%a %e %n' 2>/dev/null | awk '$3 ~ /(^|\/)(servicemgrmibhigh|connectivity_launcher|btstack(\.orig)?|bluetooth|connectionmanager(\.orig)?|smartphone_integrator(\.orig)?|dio_manager|mfi_signer|mfi_cert|wcp_daemon|mdnsd|altscreen_render|maneuver_render)$/ {print}' || :
        echo '[Wi-Fi & PF]'
        if [ -x "$uap_bin" ]; then
            "$uap_bin" -i uap0 sys_cfg_bss_status 2>&1 || :
            "$uap_bin" -i uap0 sys_cfg_channel 2>&1 || :
            "$uap_bin" -i uap0 sys_cfg_custom_ie 2>&1 | awk '/Querying|^Index|^Management Subtype Mask|^IE Buffer:/ {print}' || :
            "$uap_bin" -i uap0 sta_list 2>&1 | awk '/Number of STA/ {print}' || :
        fi
        if [ -r "$ram/wifi_ap_acs.state" ] && [ -s "$ram/wifi_ap_acs.state" ]; then
            acs_st=$(awk 'NR == 1 { sub(/\r$/, ""); print; exit }' "$ram/wifi_ap_acs.state" 2>/dev/null)
            echo "wifi_ap_acs=${acs_st:-unknown}"
        else
            echo 'wifi_ap_acs=none'
        fi
        ls -la "${WCP_ROOT}/tmp"/pf.conf "${WCP_ROOT}/tmp"/pf.*.conf 2>&1 || :
        if [ -x "$pf_bin" ]; then
            "$pf_bin" -sr 2>&1 || :
        fi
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
                    if (lc ~ /(btstack|connectivity_launcher|reset_bt|smartphone_integrator|cdiomanager|p0916|mhi2_wcp|<screen>|bluetooth)/) {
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
    if [ -f "$ram/hooks.log" ] && [ -s "$ram/hooks.log" ]; then
        cat "$ram/hooks.log" 2>/dev/null | awk '
            {
                sub(/\r$/, "")
                lc = tolower($0)
                if (lc ~ /(mac|ssid|psk|pass|vin|uuid|bdaddr|btaddr|iphone|name=)/) next
                if (lc ~ /[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]/) next
                if (lc ~ /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/) next
                ln[n++ % 200] = $0
            }
            END {
                start = (n > 200) ? (n - 200) : 0
                for (i = start; i < n; i++) print ln[i % 200]
            }' > "$out_dir/hooks.log.tmp" 2>/dev/null && mv -f "$out_dir/hooks.log.tmp" "$out_dir/hooks.log" 2>/dev/null || rm -f "$out_dir/hooks.log.tmp" 2>/dev/null
    fi
    sync >/dev/null 2>&1 || :
fi
echo "Result : Exported RAM logs -> $out"

# Opt-in incremental allowlisted core grab (never mixed into MHI2_WCP_LOGS).
grab_trig=
for tc in \
    "$sd_dir/MHI2_WCP_GRAB_CORES.TXT" \
    "$sd_dir/mhi2_wcp_grab_cores.txt" \
    "$sd_dir/P0916_WCP_GRAB_CORES.TXT" \
    "$sd_dir/p0916_wcp_grab_cores.txt"
do
    if [ -e "$tc" ]; then
        grab_trig=$tc
        break
    fi
done

if [ -n "$grab_trig" ]; then
    echo 'Running: opt-in core grab triggered, checking new allowlisted cores ...'
    core_dir="${WCP_ROOT}/mnt/ota/system/core"
    core_base="${WCP_ROOT}/mnt/ota/mhi2_wcp/core_baseline.txt"
    cores_root="$sd_dir/MHI2_WCP_CORES"
    if [ ! -d "$cores_root" ]; then
        ensure_dir "$cores_root" || {
            [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
            ensure_dir "$cores_root" || :
        }
    fi
    grab_dir=
    if [ -d "$cores_root" ]; then
        gn=1
        while [ "$gn" -le 99 ]; do
            case "$gn" in
                ?) gnum="0$gn" ;;
                *) gnum=$gn ;;
            esac
            if [ ! -e "$cores_root/grab-$gnum" ]; then
                grab_dir="$cores_root/grab-$gnum"
                break
            fi
            gn=$((gn + 1))
        done
        if [ -n "$grab_dir" ]; then
            ensure_dir "$grab_dir" || {
                [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
                ensure_dir "$grab_dir" || grab_dir=
            }
        fi
    fi

    core_name_allowed() {
        case "$1" in
            btstack*|dio_manager*|smartphone_integrator*|connectionmanager*) return 0 ;;
            *) return 1 ;;
        esac
    }

    in_core_baseline() {
        [ -r "$core_base" ] || return 1
        WCP_CORE_REL="$1" awk 'BEGIN { t = ENVIRON["WCP_CORE_REL"] } { sub(/\r$/, ""); if ($0 == t) { f = 1; exit } } END { exit f ? 0 : 1 }' "$core_base" 2>/dev/null
    }

    grab_copied=0
    grab_list=
    if [ -n "$grab_dir" ] && [ -d "$grab_dir" ]; then
        if [ -d "$core_dir" ]; then
            for cf in "$core_dir"/*; do
                if [ -f "$cf" ]; then
                    cbn=${cf##*/}
                    core_name_allowed "$cbn" || continue
                    in_core_baseline "$cbn" && continue
                    if cp "$cf" "$grab_dir/$cbn.tmp" 2>/dev/null && mv -f "$grab_dir/$cbn.tmp" "$grab_dir/$cbn" 2>/dev/null; then
                        grab_copied=$((grab_copied + 1))
                        grab_list="${grab_list}  - ${cbn}
"
                    else
                        rm -f "$grab_dir/$cbn.tmp" 2>/dev/null || :
                    fi
                elif [ -d "$cf" ]; then
                    sub=${cf##*/}
                    case "$sub" in
                        ''|*[!0-9]*) continue ;;
                    esac
                    for scf in "$cf"/*; do
                        [ -f "$scf" ] || continue
                        sbn=${scf##*/}
                        core_name_allowed "$sbn" || continue
                        srel="$sub/$sbn"
                        in_core_baseline "$srel" && continue
                        ensure_dir "$grab_dir/$sub" || continue
                        if cp "$scf" "$grab_dir/$sub/$sbn.tmp" 2>/dev/null && mv -f "$grab_dir/$sub/$sbn.tmp" "$grab_dir/$sub/$sbn" 2>/dev/null; then
                            grab_copied=$((grab_copied + 1))
                            grab_list="${grab_list}  - ${srel}
"
                        else
                            rm -f "$grab_dir/$sub/$sbn.tmp" 2>/dev/null || :
                        fi
                    done
                fi
            done
        fi
        {
            echo '========================================================================'
            echo 'DO NOT UPLOAD PUBLICLY / 请勿公开发布'
            echo '========================================================================'
            echo 'Core dumps may contain raw process memory, OEM code, and personal data.'
            echo 'Only share privately with a developer for crash triage, never in public'
            echo 'GitHub Issues or forums.'
            echo ''
            echo "Copied new allowlisted cores: $grab_copied"
            if [ -n "$grab_list" ]; then
                echo "$grab_list"
            fi
        } > "$grab_dir/DO_NOT_UPLOAD_PUBLICLY.txt.tmp" 2>/dev/null && \
            mv -f "$grab_dir/DO_NOT_UPLOAD_PUBLICLY.txt.tmp" "$grab_dir/DO_NOT_UPLOAD_PUBLICLY.txt" 2>/dev/null || \
            rm -f "$grab_dir/DO_NOT_UPLOAD_PUBLICLY.txt.tmp" 2>/dev/null
    fi

    rm -f "$sd_dir/MHI2_WCP_GRAB_CORES.TXT" "$sd_dir/mhi2_wcp_grab_cores.txt" \
          "$sd_dir/P0916_WCP_GRAB_CORES.TXT" "$sd_dir/p0916_wcp_grab_cores.txt" 2>/dev/null || {
        [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
        rm -f "$sd_dir/MHI2_WCP_GRAB_CORES.TXT" "$sd_dir/mhi2_wcp_grab_cores.txt" \
              "$sd_dir/P0916_WCP_GRAB_CORES.TXT" "$sd_dir/p0916_wcp_grab_cores.txt" 2>/dev/null || :
    }
    sync >/dev/null 2>&1 || :
    echo "Result : Core grab -> ${grab_dir:-unavailable}"
    echo "Core grab: copied=$grab_copied (trigger removed)"
fi
echo '----------------------------------------'
echo '[DONE] Export complete. Safe to press BACK and remove SD.'
exit 0
