#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH

WCP_ROOT=${WCP_ROOT:-}
app_base="${WCP_ROOT}/mnt/app/mhi2_wcp"
ota_base="${WCP_ROOT}/mnt/ota/mhi2_wcp"
ram="${WCP_ROOT}/ramdisk/p0916-btstack-trial"

echo '=== MHI2 Wireless CarPlay - Status ==='
echo 'Free & Open Source (GNU GPLv3)'
echo 'If you paid for this software, you were scammed.'
echo 'Repo: github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay'
echo 'Running: checking system status ...'
echo '----------------------------------------'

if [ -r "$ota_base/installed_profile.tsv" ]; then
    inst_pid=$(awk -F '\t' '
        $1 == "profile_id" && NF == 2 {
            v = $2
            sub(/\r$/, "", v)
            if (v ~ /^[a-z][a-z0-9_]*$/ && length(v) <= 48) {
                print v
            }
            exit
        }' "$ota_base/installed_profile.tsv" 2>/dev/null)
    if [ -n "$inst_pid" ]; then
        echo "Profile       : $inst_pid"
    fi
fi

mode_flag=enabled
if [ -e "$ota_base/disabled" ] || [ -e "$app_base/disabled" ] || \
   [ -e "${WCP_ROOT}/mnt/ota/p0916_wcp/disabled" ] || [ -e "${WCP_ROOT}/mnt/app/p0916_wcp/disabled" ]; then
    mode_flag=disabled_local
fi
ext_flag=none
for d in sda0 sda1 usb0 usb1; do
    if [ -e "${WCP_ROOT}/fs/$d/mhi2_wcp_disable" ] || [ -e "${WCP_ROOT}/fs/$d/MHI2_WCP_DISABLE" ] || \
       [ -e "${WCP_ROOT}/fs/$d/p0916_wcp_disable" ] || [ -e "${WCP_ROOT}/fs/$d/P0916_WCP_DISABLE" ]; then
        ext_flag="fs/$d"
        break
    fi
done
echo "Config switch : $mode_flag"
echo "SD/USB bypass : $ext_flag"

if [ -r "${WCP_ROOT}/dev/ooc/startup" ]; then
    ooc_val=$(cat "${WCP_ROOT}/dev/ooc/startup" 2>/dev/null)
    echo "OOC startup   : ${ooc_val:-empty}"
fi

proc_tbl=$(pidin -F '%a %n' 2>/dev/null || true)
for pname in btstack smartphone_integrator connectionmanager; do
    pstate=$(echo "$proc_tbl" | awk -v t="$pname" '
        $2 ~ ("(mhi2_wcp|p0916_wcp)/bin/" t "$") { s = "running(patched)" }
        $2 ~ ("(^|/)" t "\\.orig$") && s == "" { s = "running(orig)" }
        $2 ~ ("(^|/)" t "$") && s == "" { s = "running(stock)" }
        END { print (s != "" ? s : "stopped") }' 2>/dev/null)
    echo "Proc $pname : ${pstate:-stopped}"
done
for pname in dio_manager mfi_signer altscreen_render maneuver_render; do
    pstate=stopped
    if echo "$proc_tbl" | awk -v t="$pname" '$2 ~ ("(^|/)" t "$") { f = 1 } END { exit f ? 0 : 1 }' 2>/dev/null; then
        pstate=running
    fi
    echo "Proc $pname : $pstate"
done

daemon_state=stopped
if [ -r "$ram/daemon.pid" ]; then
    dpid=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$ram/daemon.pid" 2>/dev/null)
    if [ -n "$dpid" ] && kill -0 "$dpid" 2>/dev/null; then
        daemon_state="running(pid=$dpid)"
    fi
fi
echo "Daemon        : $daemon_state"

if command -v df >/dev/null 2>&1; then
    ram_usage=$(df -k "${WCP_ROOT}/ramdisk" 2>/dev/null | awk '
        {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^[0-9]+%$/) {
                    if (i >= 4 && $(i - 3) ~ /^[0-9]+$/ && $(i - 2) ~ /^[0-9]+$/) {
                        print $i " (" $(i - 2) "K / " $(i - 3) "K)"
                    } else {
                        print $i
                    }
                    exit
                }
            }
        }')
    echo "Ramdisk usage : ${ram_usage:-unknown}"
fi

pair_dir="$ota_base/pair"
has_pid=no
has_id=no
peer_cnt=0
if [ -s "$pair_dir/pairing_id.txt" ]; then
    has_pid=yes
fi
if [ -s "$pair_dir/identity.v1" ] || [ -s "$pair_dir/IDENTITY.V1" ]; then
    has_id=yes
fi
for pf in "$pair_dir"/peer-* "$pair_dir"/PEER-*; do
    if [ -f "$pf" ] && [ -s "$pf" ]; then
        peer_cnt=$((peer_cnt + 1))
    fi
done
echo "Pairing store : pairing_id=$has_pid identity=$has_id peers=$peer_cnt"
psk_src=unknown
if [ -r "$ram/wifi_psk.src" ]; then
    psk_val=$(awk 'NR == 1 { sub(/\r$/, ""); print $1; exit }' "$ram/wifi_psk.src" 2>/dev/null)
    if [ -n "$psk_val" ]; then
        psk_src=$psk_val
    fi
fi
echo "Wi-Fi PSK src : $psk_src"
if [ -r "$ram/wifi_ap_acs.state" ] && [ -s "$ram/wifi_ap_acs.state" ]; then
    acs_parsed=$(awk '
        NR == 1 {
            sub(/\r$/, "")
            st = $1
            mode = "unknown"
            ch = "unknown"
            for (i = 2; i <= NF; i++) {
                if (substr($i, 1, 5) == "mode=") mode = substr($i, 6)
                else if (substr($i, 1, 3) == "ch=") ch = substr($i, 4)
            }
            print st " " mode " " ch
            exit
        }' "$ram/wifi_ap_acs.state" 2>/dev/null)
    acs_st=${acs_parsed%% *}
    acs_rest=${acs_parsed#* }
    acs_mode=${acs_rest%% *}
    acs_ch=${acs_rest#* }
    if [ "$acs_st" = ok ]; then
        echo "Wi-Fi AP heal : ok (mode=${acs_mode:-unknown} ch=${acs_ch:-unknown})"
        echo 'Wi-Fi AP tip  : Set fixed ch 1/6/11 in GEM to avoid relapse.'
    else
        echo "Wi-Fi AP heal : WARN auto-ch=0 failed (ch=${acs_ch:-unknown})"
        echo 'Wi-Fi AP tip  : Set fixed ch 1/6/11 in GEM and reboot MMI.'
    fi
fi
echo '----------------------------------------'
echo '[DONE] Status check complete. Press BACK to exit.'
exit 0
