#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH
unset LD_PRELOAD

WCP_ROOT=${WCP_ROOT:-}
app_base="${WCP_ROOT}/mnt/app/mhi2_wcp"
ota_base="${WCP_ROOT}/mnt/ota/mhi2_wcp"
ram="${WCP_ROOT}/ramdisk/p0916-btstack-trial"
runtime_libs="${WCP_ROOT}/lib:${WCP_ROOT}/mnt/app/root/lib-target:${WCP_ROOT}/eso/lib:${WCP_ROOT}/mnt/app/armle/lib:${WCP_ROOT}/mnt/app/armle/lib/dll:${WCP_ROOT}/mnt/app/armle/usr/lib:${WCP_ROOT}/mnt/app/eso/lib:${WCP_ROOT}/usr/lib:/proc/boot:/root/lib-target:/mnt/app/eso/lib/factories"
uaputl_bin="${WCP_ROOT}/mnt/app/armle/sbin/uaputl"
pfctl_bin="${WCP_ROOT}/mnt/app/armle/sbin/pfctl"
if [ ! -x "$uaputl_bin" ]; then
    uaputl_bin=$(command -v uaputl 2>/dev/null || echo "")
fi
if [ ! -x "$pfctl_bin" ]; then
    pfctl_bin=$(command -v pfctl 2>/dev/null || echo "")
fi

ensure_dir() {
    for _ed_path in "$@"; do
        [ -d "$_ed_path" ] && continue
        mkdir "$_ed_path" 2>/dev/null || mkdir -p "$_ed_path" 2>/dev/null || [ -d "$_ed_path" ] || return 1
    done
    return 0
}

daemon_log() {
    ensure_dir "$ram" || return 0
    echo "$1" >> "$ram/daemon.log" 2>/dev/null || :
}

find_sd_card() {
    for cand in "${WCP_ROOT}/fs/sda0" "${WCP_ROOT}/net/mmx/fs/sda0"; do
        if [ -d "$cand" ]; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}

snapshot_logs_to_sd() {
    sd_dir=$1
    prefix=${2:-snap}
    [ -n "$sd_dir" ] && [ -d "$sd_dir" ] || return 1
    log_root="$sd_dir/MHI2_WCP_LOGS"
    if [ ! -d "$log_root" ]; then
        ensure_dir "$log_root" || {
            [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
            ensure_dir "$log_root" || return 1
        }
    fi

    target_dir=
    if [ "$prefix" = snap ]; then
        idx=1
        if [ -r "$log_root/.next_snap" ]; then
            idx=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$log_root/.next_snap" 2>/dev/null)
            [ -n "$idx" ] || idx=1
        fi
        if [ "$idx" -lt 1 ] || [ "$idx" -gt 20 ]; then
            idx=1
        fi
        case "$idx" in
            ?) num="0$idx" ;;
            *) num=$idx ;;
        esac
        target_dir="$log_root/snap-$num"
        next_idx=$((idx + 1))
        if [ "$next_idx" -gt 20 ]; then
            next_idx=1
        fi
        echo "$next_idx" > "$log_root/.next_snap.tmp" 2>/dev/null && mv -f "$log_root/.next_snap.tmp" "$log_root/.next_snap" 2>/dev/null || :
        ensure_dir "$target_dir" || {
            [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
            ensure_dir "$target_dir" || return 1
        }
        for oldf in "$target_dir"/*.log; do
            [ -e "$oldf" ] && rm -f "$oldf" 2>/dev/null || :
        done
    else
        n=1
        while [ "$n" -le 99 ]; do
            case "$n" in
                ?) num="0$n" ;;
                *) num=$n ;;
            esac
            if [ ! -e "$log_root/${prefix}-$num" ]; then
                target_dir="$log_root/${prefix}-$num"
                break
            fi
            n=$((n + 1))
        done
        [ -n "$target_dir" ] || return 2
        ensure_dir "$target_dir" || {
            [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
            ensure_dir "$target_dir" || return 1
        }
    fi

    copied=0
    for lf in wcp-live.log wcp_receiver.log si_wcp.log daemon.log certprep.log signer.log lifecycle.log wrapper.log; do
        src="$ram/$lf"
        [ -f "$src" ] && [ -s "$src" ] || continue
        dst="$target_dir/$lf"
        if cp "$src" "$dst.tmp" 2>/dev/null && mv -f "$dst.tmp" "$dst" 2>/dev/null; then
            copied=$((copied + 1))
        else
            rm -f "$dst.tmp" 2>/dev/null
            if [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null; then
                if cp "$src" "$dst.tmp" 2>/dev/null && mv -f "$dst.tmp" "$dst" 2>/dev/null; then
                    copied=$((copied + 1))
                else
                    rm -f "$dst.tmp" 2>/dev/null
                fi
            fi
        fi
    done
    sync >/dev/null 2>&1 || :
    echo "$target_dir $copied"
    return 0
}

build_pf_wireless_conf() {
    [ -r "$1" ] || return 1
    awk '
        {
            if (/^[ \t]*(altq|queue)[ \t]/) {
                dropped_altq++
                next
            }
            if (!inserted_dns && $0 == "pass in quick on $wlan_if proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain keep state allow-opts queue(control_out, control_ack)") {
                print "block drop in quick on $wlan_if inet proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain"
                print "block drop in quick on $wlan_if inet6 proto {udp,tcp} from any to ($wlan_if) port domain"
                inserted_dns = 1
                next
            }
            if (!inserted_wlan && $0 == "block in quick on $wlan_if from any to ($wlan_if)") {
                print "pass in quick on $wlan_if inet proto udp from any to 224.0.0.251 port 5353"
                print "pass in quick on $wlan_if inet6 proto udp from any to FF02::FB port 5353"
                print "pass in quick on $wlan_if inet6 proto ipv6-icmp all keep state allow-opts"
                print "pass in quick on $wlan_if proto tcp from any to ($wlan_if) port { 5000:5001, 5010, 6000:6001, 6030:6032, 6100, 6200, 7000:7001, 7100 } keep state allow-opts"
                print "pass in quick on $wlan_if proto tcp from any port 5001 to ($wlan_if) keep state allow-opts"
                print "pass in quick on $wlan_if proto udp from any to ($wlan_if) port { 5001, 5020, 5353, 6000:6003, 6010:6011, 6020:6021, 7010:7011, 7070:7071 } keep state allow-opts"
                inserted_wlan = 1
            }
            if (!inserted_nosim && $0 == "anchor dns_data out on $ppp_if from ($ppp_if) to <dns_server>") {
                print "block drop out quick on $ppp_if from ($ppp_if) to <dns_server>"
                print "block drop out quick on $ecm_if from ($ecm_if) to <dns_server>"
                print "block drop in quick on $wlan_if from ($wlan_if:network) to any"
                inserted_nosim = 1
            }
            if (!inserted_mmi && $0 == "anchor mmi_data out on $ppp_if from ($ppp_if) to any") {
                print "block drop out quick on $ppp_if from ($ppp_if) to any"
                print "block drop out quick on $ecm_if from ($ecm_if) to any"
                inserted_mmi = 1
            }
            sub(/[ \t]+queue\([^)]*\)/, "")
            sub(/[ \t]+queue[ \t]+[A-Za-z0-9_]+/, "")
            print $0
        }
        END {
            if (!inserted_dns || !inserted_wlan || !inserted_nosim || !inserted_mmi || !dropped_altq) exit 1
        }' "$1" > "$2"
}

build_pf_ext_wireless_conf() {
    [ -r "$1" ] || return 1
    awk '
        {
            if (/^[ \t]*(altq|queue)[ \t]/) {
                dropped_altq++
                next
            }
            if (!inserted_wlan && $0 == "block in quick on $wlan_if from any to ($wlan_if)") {
                print "pass in quick on $wlan_if inet proto udp from any to 224.0.0.251 port 5353"
                print "pass in quick on $wlan_if inet6 proto udp from any to FF02::FB port 5353"
                print "pass in quick on $wlan_if inet6 proto ipv6-icmp all keep state allow-opts"
                print "pass in quick on $wlan_if proto tcp from any to ($wlan_if) port { 5000:5001, 5010, 6000:6001, 6030:6032, 6100, 6200, 7000:7001, 7100 } keep state allow-opts"
                print "pass in quick on $wlan_if proto tcp from any port 5001 to ($wlan_if) keep state allow-opts"
                print "pass in quick on $wlan_if proto udp from any to ($wlan_if) port { 5001, 5020, 5353, 6000:6003, 6010:6011, 6020:6021, 7010:7011, 7070:7071 } keep state allow-opts"
                inserted_wlan = 1
            }
            sub(/[ \t]+queue\([^)]*\)/, "")
            sub(/[ \t]+queue[ \t]+[A-Za-z0-9_]+/, "")
            print $0
        }
        END {
            if (!inserted_wlan || !dropped_altq) exit 1
        }' "$1" > "$2"
}

ensure_pf_tmp_all() {
    pf_tmp_status=fail
    pf_conf_wireless=no
    pf_tmp_dir="${WCP_ROOT}/tmp"
    ensure_dir "$pf_tmp_dir" || return 1
    pf_total=0
    pf_gen_ok=0
    pf_gen_fb=0
    pf_gen_fail=0
    for pf_name in pf.conf pf.ecm0.conf pf.mlan0.conf pf.ppp0.conf; do
        pf_src="${WCP_ROOT}/etc/$pf_name"
        [ -r "$pf_src" ] || continue
        pf_total=$((pf_total + 1))
        pf_dst="$pf_tmp_dir/$pf_name"
        pf_stage="$pf_tmp_dir/$pf_name.tmp.$$"
        rm -f "$pf_stage" 2>/dev/null || :
        pf_built=no
        if [ "$pf_name" = pf.conf ]; then
            if build_pf_wireless_conf "$pf_src" "$pf_stage"; then
                pf_built=yes
            fi
        else
            if build_pf_ext_wireless_conf "$pf_src" "$pf_stage"; then
                pf_built=yes
            fi
        fi
        if [ "$pf_built" = yes ] && [ -x "$pfctl_bin" ] && "$pfctl_bin" -nf "$pf_stage" >/dev/null 2>&1 && \
           chmod 644 "$pf_stage" 2>/dev/null && mv -f "$pf_stage" "$pf_dst" 2>/dev/null; then
            pf_gen_ok=$((pf_gen_ok + 1))
            if [ "$pf_name" = pf.conf ]; then
                pf_conf_wireless=yes
            fi
        else
            rm -f "$pf_stage" 2>/dev/null || :
            if cp "$pf_src" "$pf_stage" 2>/dev/null && chmod 644 "$pf_stage" 2>/dev/null && mv -f "$pf_stage" "$pf_dst" 2>/dev/null; then
                pf_gen_fb=$((pf_gen_fb + 1))
            else
                rm -f "$pf_stage" 2>/dev/null || :
                pf_gen_fail=$((pf_gen_fail + 1))
            fi
        fi
    done
    if [ "$pf_total" -eq 4 ] && [ "$pf_gen_ok" -eq 4 ]; then
        pf_tmp_status='ok(4/4)'
    elif [ "$pf_gen_ok" -gt 0 ]; then
        pf_tmp_status="partial(${pf_gen_ok}/${pf_total})"
    elif [ "$pf_gen_fb" -gt 0 ]; then
        pf_tmp_status="fallback(${pf_gen_fb}/${pf_total})"
    else
        pf_tmp_status="fail(0/${pf_total})"
    fi
    [ -r "${WCP_ROOT}/tmp/pf.conf" ]
}

if [ "${1:-}" = gen_pf_all ]; then
    ensure_pf_tmp_all
    pf_rc=$?
    echo "$pf_tmp_status"
    exit "$pf_rc"
fi

if [ "${1:-}" = snapshot_once ]; then
    snap_sd=${2:-}
    snap_prefix=${3:-snap}
    if [ -z "$snap_sd" ]; then
        snap_sd=$(find_sd_card) || exit 1
    fi
    snapshot_logs_to_sd "$snap_sd" "$snap_prefix"
    exit $?
fi

ensure_dir "$ram" || exit 1
if [ -r "$ram/daemon.pid" ]; then
    existing_pid=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$ram/daemon.pid" 2>/dev/null)
    if [ -n "$existing_pid" ] && [ "$existing_pid" != "$$" ] && kill -0 "$existing_pid" 2>/dev/null; then
        exit 0
    fi
fi
echo "$$" > "$ram/daemon.pid" || exit 1
trap 'rm -f "$ram/daemon.pid" 2>/dev/null || :' 0 1 2 15

daemon_log "wcp_daemon_started pid=$$"
if [ "${WCP_SKIP_BOOT_STAGGER:-0}" != 1 ]; then
    sleep 4 2>/dev/null || :
fi

# Run the MFi certificate and signing tools directly from flash.
if [ -x "$app_base/bin/mfi_cert" ] && [ ! -s "$ram/certificate.once" ]; then
    (
        umask 077
        export LD_LIBRARY_PATH="$runtime_libs"
        exec "$app_base/bin/mfi_cert" 3>"$ram/certificate.once" >"$ram/certprep.log" 2>&1
    ) &
    cert_pid=$!
    cwait=0
    while kill -0 "$cert_pid" 2>/dev/null && [ "$cwait" -lt 25 ]; do
        sleep 1 || break
        cwait=$((cwait + 1))
    done
    if kill -0 "$cert_pid" 2>/dev/null; then
        kill -KILL "$cert_pid" 2>/dev/null || :
    fi
    wait "$cert_pid" 2>/dev/null || :
    daemon_log "mfi_cert_done size=$(wc -c < "$ram/certificate.once" 2>/dev/null | awk '{print $1}')"
fi

signer_pid=
start_signer() {
    [ -x "$app_base/bin/mfi_signer" ] || return 1
    if [ -n "$signer_pid" ] && kill -0 "$signer_pid" 2>/dev/null; then
        return 0
    fi
    rm -f "$ram/signer.ready" "$ram/signer.stop" "$ram/sign.req" "$ram/sign.go" "$ram/sign.rsp" "$ram/sign.done" 2>/dev/null
    (
        trap '' 1
        umask 077
        export LD_LIBRARY_PATH="$runtime_libs"
        exec "$app_base/bin/mfi_signer" </dev/null >"$ram/signer.log" 2>&1
    ) &
    signer_pid=$!
    echo "$signer_pid" > "$ram/signer.pid" 2>/dev/null || :
    swait=0
    while [ "$swait" -lt 8 ]; do
        if [ -f "$ram/signer.ready" ] && kill -0 "$signer_pid" 2>/dev/null; then
            daemon_log "mfi_signer_ready pid=$signer_pid"
            return 0
        fi
        kill -0 "$signer_pid" 2>/dev/null || break
        sleep 1 || break
        swait=$((swait + 1))
    done
    daemon_log 'mfi_signer_warn=not_ready'
    return 1
}

start_signer || :

# Wait for /mnt/ota, which may mount after /mnt/app.
ota_wait=0
while [ ! -d "${WCP_ROOT}/mnt/ota" ] && [ "$ota_wait" -lt 30 ]; do
    sleep 1 || break
    ota_wait=$((ota_wait + 1))
done
pair_dir="$ota_base/pair"
ensure_dir "$ota_base" "$pair_dir" "$ota_base/conf" "$ram" "$ram/pair_store" "$ram/pair_synced" || :
chmod 700 "$ram/pair_store" 2>/dev/null || :

valid_uuid_from_file() {
    awk '
        NR == 1 {
            sub(/\r$/, "")
            s = tolower($0)
            if (length(s) == 36 &&
                substr(s, 9, 1) == "-" && substr(s, 14, 1) == "-" &&
                substr(s, 19, 1) == "-" && substr(s, 24, 1) == "-" &&
                (substr(s, 1, 8) substr(s, 10, 4) substr(s, 15, 4) substr(s, 20, 4) substr(s, 25, 12)) ~ /^[0-9a-f]+$/) {
                print s
                ok = 1
            }
            exit
        }
        END { exit ok ? 0 : 1 }' "$1" 2>/dev/null
}

generate_uuid_v4() {
    wifi_cfg_bin="$app_base/bin/wcp_wifi_cfg"
    [ -x "$wifi_cfg_bin" ] || return 1
    LD_LIBRARY_PATH="$runtime_libs" "$wifi_cfg_bin" --gen-uuid 2>/dev/null | awk '
        NR == 1 {
            sub(/\r$/, "")
            s = $0
            if (length(s) == 36 &&
                substr(s, 9, 1) == "-" && substr(s, 14, 1) == "-" &&
                substr(s, 15, 1) == "4" &&
                substr(s, 19, 1) == "-" && index("89ab", substr(s, 20, 1)) > 0 &&
                substr(s, 24, 1) == "-" &&
                (substr(s, 1, 8) substr(s, 10, 4) substr(s, 15, 4) substr(s, 20, 4) substr(s, 25, 12)) ~ /^[0-9a-f]+$/) {
                print s
                ok = 1
            }
            exit
        }
        END { exit ok ? 0 : 1 }'
}

wcp_pi=
wcp_pi_state=fail
if [ -r "$pair_dir/pairing_id.txt" ]; then
    wcp_pi=$(valid_uuid_from_file "$pair_dir/pairing_id.txt") || wcp_pi=
    if [ -n "$wcp_pi" ]; then
        wcp_pi_state=loaded
    fi
fi
if [ -z "$wcp_pi" ]; then
    wcp_pi=$(generate_uuid_v4) || wcp_pi=
    if [ -n "$wcp_pi" ]; then
        wcp_pi_state=generated
        (
            umask 077
            echo "$wcp_pi" > "$pair_dir/pairing_id.txt.tmp" && mv -f "$pair_dir/pairing_id.txt.tmp" "$pair_dir/pairing_id.txt"
        ) 2>/dev/null || rm -f "$pair_dir/pairing_id.txt.tmp" 2>/dev/null
        has_peer=no
        for pf_chk in "$pair_dir"/peer-* "$pair_dir"/PEER-*; do
            [ -f "$pf_chk" ] && [ -s "$pf_chk" ] || continue
            pbn_chk=${pf_chk##*/}
            case "$pbn_chk" in *.tmp|*.TMP) continue ;; esac
            has_peer=yes
            break
        done
        if [ "$has_peer" = no ]; then
            if [ -e "$pair_dir/identity.v1" ] || [ -e "$pair_dir/IDENTITY.V1" ] || [ -e "$ram/pair_store/identity.v1" ]; then
                rm -f "$pair_dir/identity.v1" "$pair_dir/IDENTITY.V1" "$ram/pair_store/identity.v1" "$ram/pair_synced/identity.v1.stat" 2>/dev/null || :
                daemon_log 'pair_orphan_identity=cleaned'
            fi
        fi
        sync >/dev/null 2>&1 || :
    fi
fi
daemon_log "pairing_id=$wcp_pi_state"
if [ -n "$wcp_pi" ]; then
    (
        umask 077
        echo "$wcp_pi" > "$ram/pairing_id.txt.tmp" && mv -f "$ram/pairing_id.txt.tmp" "$ram/pairing_id.txt"
    ) 2>/dev/null || rm -f "$ram/pairing_id.txt.tmp" 2>/dev/null
    chmod 600 "$ram/pairing_id.txt" 2>/dev/null || :
fi

for id_cand in "$pair_dir/identity.v1" "$pair_dir/IDENTITY.V1"; do
    if [ -f "$id_cand" ] && [ -s "$id_cand" ] && [ ! -s "$ram/pair_store/identity.v1" ]; then
        if cp "$id_cand" "$ram/pair_store/identity.v1" 2>/dev/null; then
            chmod 600 "$ram/pair_store/identity.v1" 2>/dev/null || :
            ls -l "$ram/pair_store/identity.v1" > "$ram/pair_synced/identity.v1.stat" 2>/dev/null || :
        fi
        break
    fi
done
for pf in "$pair_dir"/peer-* "$pair_dir"/PEER-*; do
    [ -f "$pf" ] && [ -s "$pf" ] || continue
    pbn=${pf##*/}
    case "$pbn" in *.tmp|*.TMP) continue ;; esac
    lbn=$(echo "$pbn" | awk '{print tolower($0)}')
    [ -n "$lbn" ] || lbn=$pbn
    [ ! -e "$ram/pair_store/$lbn" ] || continue
    if cp "$pf" "$ram/pair_store/$lbn" 2>/dev/null; then
        chmod 600 "$ram/pair_store/$lbn" 2>/dev/null || :
        ls -l "$ram/pair_store/$lbn" > "$ram/pair_synced/$lbn.stat" 2>/dev/null || :
    fi
done
for lp_cand in "$pair_dir/last_bt_peer.bin" "$pair_dir/LAST_BT_PEER.BIN"; do
    if [ -f "$lp_cand" ] && [ -s "$lp_cand" ] && [ ! -s "$ram/last_bt_peer.bin" ]; then
        lp_sz=$(wc -c < "$lp_cand" 2>/dev/null | awk '{print $1}')
        if [ "$lp_sz" = "6" ]; then
            if cp "$lp_cand" "$ram/last_bt_peer.bin" 2>/dev/null; then
                chmod 600 "$ram/last_bt_peer.bin" 2>/dev/null || :
                ls -l "$ram/last_bt_peer.bin" > "$ram/pair_synced/last_bt_peer.bin.stat" 2>/dev/null || :
            fi
        fi
        break
    fi
done
daemon_log 'pair_restore_done'

files_equal_or_unchanged() {
    f_src=$1
    f_dst=$2
    f_bn=$3
    [ -f "$f_dst" ] && [ -s "$f_dst" ] || return 1
    if command -v cmp >/dev/null 2>&1; then
        cmp -s "$f_src" "$f_dst" >/dev/null 2>&1
        return $?
    fi
    src_stat=$(ls -l "$f_src" 2>/dev/null) || return 1
    if [ -r "$ram/pair_synced/$f_bn.stat" ]; then
        old_stat=$(cat "$ram/pair_synced/$f_bn.stat" 2>/dev/null)
        [ "$src_stat" = "$old_stat" ] && return 0
    fi
    return 1
}

sync_pair_store_to_ota() {
    [ -d "$pair_dir" ] || return 1
    synced_now=0
    for src_f in "$ram/pair_store/identity.v1" "$ram/pair_store"/peer-*; do
        [ -f "$src_f" ] && [ -s "$src_f" ] || continue
        bn=${src_f##*/}
        case "$bn" in *.tmp) continue ;; esac
        dst_f="$pair_dir/$bn"
        if files_equal_or_unchanged "$src_f" "$dst_f" "$bn"; then
            continue
        fi
        if cp "$src_f" "$dst_f.tmp" 2>/dev/null && mv -f "$dst_f.tmp" "$dst_f" 2>/dev/null; then
            ls -l "$src_f" > "$ram/pair_synced/$bn.stat" 2>/dev/null || :
            synced_now=$((synced_now + 1))
        else
            rm -f "$dst_f.tmp" 2>/dev/null
        fi
    done
    if [ -f "$ram/last_bt_peer.bin" ] && [ -s "$ram/last_bt_peer.bin" ]; then
        lp_sz=$(wc -c < "$ram/last_bt_peer.bin" 2>/dev/null | awk '{print $1}')
        if [ "$lp_sz" = "6" ]; then
            dst_lp="$pair_dir/last_bt_peer.bin"
            if ! files_equal_or_unchanged "$ram/last_bt_peer.bin" "$dst_lp" last_bt_peer.bin; then
                if cp "$ram/last_bt_peer.bin" "$dst_lp.tmp" 2>/dev/null && mv -f "$dst_lp.tmp" "$dst_lp" 2>/dev/null; then
                    ls -l "$ram/last_bt_peer.bin" > "$ram/pair_synced/last_bt_peer.bin.stat" 2>/dev/null || :
                    synced_now=$((synced_now + 1))
                else
                    rm -f "$dst_lp.tmp" 2>/dev/null
                fi
            fi
        fi
    fi
    if [ "$synced_now" -gt 0 ]; then
        sync >/dev/null 2>&1 || :
        daemon_log "pair_synced_count=$synced_now"
    fi
    return 0
}

find_pass_file() {
    for p in "$ota_base/conf/wifi_pass.txt" "$app_base/conf/wifi_pass.txt"; do
        if [ -r "$p" ] && [ -s "$p" ]; then
            echo "$p"
            return 0
        fi
    done
    return 1
}

read_bt_mac_hex() {
    [ -r "$ram/wcp_bt_mac.txt" ] && [ -s "$ram/wcp_bt_mac.txt" ] || return 1
    awk '
        NR == 1 {
            sub(/\r$/, "")
            if (split($0, oct, /:/) == 6) {
                val = ""
                for (i = 1; i <= 6; i++) val = val tolower(oct[i])
                if (length(val) == 12 && val ~ /^[0-9a-f]+$/ &&
                    val != "000000000000" && val != "ffffffffffff") {
                    print val
                    ok = 1
                }
            }
            exit
        }
        END { exit ok ? 0 : 1 }' "$ram/wcp_bt_mac.txt" 2>/dev/null
}

probe_wlan_active() {
    wifi_cfg_bin="$app_base/bin/wcp_wifi_cfg"
    if [ ! -x "$wifi_cfg_bin" ]; then
        echo 'unknown wlan_active=-1 ap_active=-1'
        return 0
    fi
    diag_out=$(LD_LIBRARY_PATH="$runtime_libs" "$wifi_cfg_bin" \
        --db "${WCP_ROOT}/mnt/persist/var/fw/persistence.sqlite" \
        --uaputl-cfg "${WCP_ROOT}/tmp/uaputl.cfg" \
        --diag 2>/dev/null) || :
    if [ -z "$diag_out" ]; then
        echo 'unknown wlan_active=-1 ap_active=-1'
        return 0
    fi
    echo "$diag_out" | awk '
        BEGIN { wa = -1; aa = -1 }
        {
            for (i = 1; i <= NF; i++) {
                if (substr($i, 1, 12) == "wlan_active=") wa = substr($i, 13) + 0
                else if (substr($i, 1, 10) == "ap_active=") aa = substr($i, 11) + 0
            }
        }
        END {
            if (wa == 0 || aa == 0) st = "off"
            else if (wa == 1 && aa == 1) st = "on"
            else st = "unknown"
            print st " wlan_active=" wa " ap_active=" aa
        }'
}

wifi_channel=
uap_mac_hex=
uap_mac_colon=
wifi_ie_slot=
pf_checked_by_us=no
pf_loaded_by_us=no
ie_loaded_by_us=no
ie_no_slot_logged=no
wlan_silent_logged=no
wifi_ap_acs_tried=no

emit_wifi_psk_sqlite() {
    wifi_cfg_bin="$app_base/bin/wcp_wifi_cfg"
    [ -x "$wifi_cfg_bin" ] || return 1
    LD_LIBRARY_PATH="$runtime_libs" \
    WCP_LIVE_SSID="$1" \
    WCP_LIVE_PMK="$2" \
    "$wifi_cfg_bin" \
        --db "${WCP_ROOT}/mnt/persist/var/fw/persistence.sqlite" \
        --uaputl-cfg "${WCP_ROOT}/tmp/uaputl.cfg" \
        --diag-file "$ram/wifi_cfg.diag" \
        --print-psk
}

emit_wifi_psk_file() {
    passfile=$(find_pass_file) || return 1
    awk '
        BEGIN { bom = sprintf("%c%c%c", 239, 187, 191) }
        {
            if (NR == 1 && substr($0, 1, 3) == bom) $0 = substr($0, 4)
            sub(/\r$/, "")
            if ($0 != "") {
                print $0
                found = 1
                exit
            }
        }
        END { if (!found) exit 1 }' "$passfile"
}

read_uap_channel() {
    [ -x "$uaputl_bin" ] || return 1
    "$uaputl_bin" -i uap0 sys_cfg_channel 2>&1 | awk '
        {
            sub(/\r$/, "")
            if ($0 ~ /^[ \t]*Channel[ \t]*=/) {
                sub(/^[^=]*=[ \t]*/, "")
                sub(/[ \t]+$/, "")
                if ($0 ~ /^[0-9]+$/) {
                    ch = $0 + 0
                    if (ch >= 1 && ch <= 165) {
                        print ch
                        found = 1
                        exit
                    }
                }
            }
        }
        END { if (!found) exit 1 }' 2>/dev/null
}

read_uap_ssid() {
    [ -x "$uaputl_bin" ] || return 1
    "$uaputl_bin" -i uap0 sys_cfg_ssid 2>&1 | awk '
        {
            sub(/\r$/, "")
            if (substr($0, 1, 7) == "SSID = ") {
                v = substr($0, 8)
                if (v != "") {
                    print v
                    found = 1
                }
                exit
            }
        }
        END { if (!found) exit 1 }' 2>/dev/null
}

read_uap_wpa_passphrase() {
    [ -x "$uaputl_bin" ] || return 1
    "$uaputl_bin" -i uap0 sys_cfg_wpa_passphrase 2>&1 | awk '
        {
            sub(/\r$/, "")
            if (substr($0, 1, 17) == "WPA passphrase = ") {
                print substr($0, 18)
                found = 1
                exit
            }
        }
        END { if (!found) exit 1 }' 2>/dev/null
}

rewrite_uaputl_channel() {
    rw_src=$1
    rw_dst=$2
    rw_val=$3
    (
        umask 077
        WCP_RW_CH="$rw_val" awk '
            BEGIN { repl = ENVIRON["WCP_RW_CH"] }
            {
                sub(/\r$/, "")
                if (!done && $0 ~ /^[ \t]*Channel=0[ \t]*$/) {
                    sub(/Channel=0[ \t]*$/, "Channel=" repl)
                    done = 1
                }
                print $0
            }
            END { exit done ? 0 : 1 }' "$rw_src" > "$rw_dst"
    ) 2>/dev/null
}

write_wifi_once() {
    [ -x "$uaputl_bin" ] || return 1
    fresh_ch=$(read_uap_channel) || fresh_ch=
    if [ -n "$fresh_ch" ]; then
        wifi_channel=$fresh_ch
    fi
    [ -n "$wifi_channel" ] && [ -n "$uap_mac_colon" ] && [ -n "$wcp_pi" ] || return 1
    rm -f "$ram/wifi_psk.src" "$ram/wifi_cfg.diag" "$ram/wifi.once.tmp" 2>/dev/null || :

    live_ssid=$(read_uap_ssid) || live_ssid=
    [ -n "$live_ssid" ] || return 1

    uap_psk_raw=$(read_uap_wpa_passphrase) || uap_psk_raw=

    uap_pmk_hex=
    uap_plain_psk=
    if [ -n "$uap_psk_raw" ] && [ "$uap_psk_raw" != None ]; then
        if WCP_AWK_VAL="$uap_psk_raw" awk 'BEGIN { v = ENVIRON["WCP_AWK_VAL"]; exit (length(v) == 64 && v ~ /^[0-9a-fA-F]+$/) ? 0 : 1 }'; then
            uap_pmk_hex=$uap_psk_raw
        elif WCP_AWK_VAL="$uap_psk_raw" awk 'BEGIN { v = ENVIRON["WCP_AWK_VAL"]; exit (length(v) >= 8 && length(v) <= 63) ? 0 : 1 }'; then
            uap_plain_psk=$uap_psk_raw
        fi
    fi

    if (
        umask 077
        {
            echo 'P09W2'
            echo '2'
            echo "$wifi_channel"
            WCP_AWK_VAL="$live_ssid" awk 'BEGIN { print ENVIRON["WCP_AWK_VAL"] }'
            if emit_wifi_psk_sqlite "$live_ssid" "$uap_pmk_hex"; then
                echo 'sqlite_verified' > "$ram/wifi_psk.src" 2>/dev/null || :
            elif [ -n "$uap_plain_psk" ]; then
                WCP_AWK_VAL="$uap_plain_psk" awk 'BEGIN { print ENVIRON["WCP_AWK_VAL"] }'
                echo 'uaputl' > "$ram/wifi_psk.src" 2>/dev/null || :
            elif emit_wifi_psk_file; then
                echo 'file' > "$ram/wifi_psk.src" 2>/dev/null || :
            else
                echo 'none' > "$ram/wifi_psk.src" 2>/dev/null || :
                exit 1
            fi
            echo '10.173.189.1'
            echo '5000'
            echo "$uap_mac_colon"
            echo "$wcp_pi"
            echo '210.81'
        } > "$ram/wifi.once.tmp"
    ); then
        wifi_once_lines=$(wc -l < "$ram/wifi.once.tmp" 2>/dev/null | awk '{print $1}')
        if [ "$wifi_once_lines" = 10 ] && chmod 600 "$ram/wifi.once.tmp" 2>/dev/null && mv -f "$ram/wifi.once.tmp" "$ram/wifi.once" 2>/dev/null; then
            live_ssid=
            uap_psk_raw=
            uap_pmk_hex=
            uap_plain_psk=
            chmod 644 "$ram/wifi_psk.src" 2>/dev/null || :
            return 0
        fi
    fi
    live_ssid=
    uap_psk_raw=
    uap_pmk_hex=
    uap_plain_psk=
    chmod 644 "$ram/wifi_psk.src" 2>/dev/null || :
    rm -f "$ram/wifi.once.tmp" 2>/dev/null || :
    return 1
}

uap_bss_started() {
    [ -x "$uaputl_bin" ] || return 1
    "$uaputl_bin" -i uap0 sys_cfg_bss_status 2>&1 | awk 'tolower($0) ~ /bss status = started/ { ok = 1 } END { exit ok ? 0 : 1 }'
}

pick_custom_ie_slot() {
    [ -x "$uaputl_bin" ] || return 1
    "$uaputl_bin" -i uap0 sys_cfg_custom_ie 2>&1 | awk '
        BEGIN { cur_idx = -1 }
        function finalize_slot() {
            if (cur_idx >= 0) {
                idx_seen[cur_idx] = 1
                idx_mask[cur_idx] = cur_mask
                idx_len[cur_idx] = cur_len
                idx_hex[cur_idx] = cur_hex
            }
        }
        {
            sub(/\r$/, "")
            if (index($0, "Querying custom IE successful") > 0) queried = 1
            if ($0 ~ /^Index \[[0-9]+\]/) {
                finalize_slot()
                s = $0
                sub(/^Index \[/, "", s)
                sub(/\].*$/, "", s)
                cur_idx = s + 0
                cur_mask = ""
                cur_len = -1
                cur_hex = ""
                in_hex = 0
                next
            }
            if (cur_idx < 0) next
            if ($0 ~ /^Management Subtype Mask = /) {
                s = $0
                sub(/^Management Subtype Mask = /, "", s)
                sub(/[ \t]+$/, "", s)
                cur_mask = tolower(s)
                in_hex = 0
                next
            }
            if ($0 ~ /^IE Buffer: len=/) {
                s = $0
                sub(/^IE Buffer: len=/, "", s)
                sub(/[^0-9].*$/, "", s)
                cur_len = s + 0
                cur_hex = ""
                in_hex = (cur_len > 0) ? 1 : 0
                next
            }
            if (in_hex) {
                for (i = 1; i <= NF; i++) {
                    tok = tolower($i)
                    if (tok ~ /^[0-9a-f][0-9a-f]$/) cur_hex = cur_hex tok
                }
            }
        }
        END {
            finalize_slot()
            if (!queried) exit 1
            reuse_slot = -1
            free_slot = -1
            for (s = 0; s <= 13; s++) {
                if (!idx_seen[s]) continue
                if (reuse_slot < 0 && idx_mask[s] == "0x12a" && idx_len[s] == 26 &&
                    substr(idx_hex[s], 1, 20) == "dd1800a0400000028022") {
                    reuse_slot = s
                }
                if (free_slot < 0 && (idx_mask[s] == "0x00" || idx_mask[s] == "0x0" || idx_mask[s] == "0") &&
                    idx_len[s] == 0) {
                    free_slot = s
                }
            }
            if (reuse_slot >= 0) {
                print reuse_slot
                exit 0
            }
            if (free_slot >= 0) {
                print free_slot
                exit 0
            }
            exit 1
        }' 2>/dev/null
}

ensure_wifi_ie() {
    [ "$ie_loaded_by_us" = yes ] && return 0
    [ -x "$uaputl_bin" ] && [ -n "$uap_mac_hex" ] || return 1
    wifi_bt_hex=$(read_bt_mac_hex) || return 1
    slot=$(pick_custom_ie_slot) || {
        wifi_bt_hex=
        if [ "$ie_no_slot_logged" != yes ]; then
            ie_no_slot_logged=yes
            daemon_log 'wifi_ie=no_free_slot'
        fi
        return 1
    }
    wifi_ie_hex="0xdd1800a04000000280220606${wifi_bt_hex}0706${uap_mac_hex}"
    wifi_bt_hex=
    if "$uaputl_bin" -i uap0 sys_cfg_custom_ie "$slot" 0x12a "$wifi_ie_hex" 2>&1 | awk 'index($0, "custom IE setting successful") > 0 { ok = 1 } END { exit ok ? 0 : 1 }'; then
        ie_loaded_by_us=yes
        wifi_ie_slot=$slot
        echo "$slot" > "$ram/wifi_ie.slot.tmp" 2>/dev/null && mv -f "$ram/wifi_ie.slot.tmp" "$ram/wifi_ie.slot" 2>/dev/null || rm -f "$ram/wifi_ie.slot.tmp" 2>/dev/null
        chmod 644 "$ram/wifi_ie.slot" 2>/dev/null || :
        daemon_log "wifi_ie=installed slot=$slot"
        return 0
    fi
    daemon_log "wifi_ie=warn slot=$slot"
    return 1
}

heal_uap0_bare_channel_zero() {
    [ "$wifi_ap_acs_tried" = yes ] && return 0
    if [ -f "$ram/wifi_ap_acs.tried" ]; then
        wifi_ap_acs_tried=yes
        return 0
    fi
    [ -x "$uaputl_bin" ] || return 0
    uap_cfg_file="${WCP_ROOT}/tmp/uaputl.cfg"
    [ -r "$uap_cfg_file" ] || return 0

    cfg_ssid=$(awk '
        {
            sub(/\r$/, "")
            sub(/^[ \t]+/, "")
            sub(/[ \t]+$/, "")
            if ($0 == "Channel=0") bare_ch0 = 1
            if (substr($0, 1, 5) == "SSID=") {
                v = substr($0, 6)
                if (length(v) >= 2 && substr(v, 1, 1) == "\"" && substr(v, length(v), 1) == "\"") {
                    v = substr(v, 2, length(v) - 2)
                }
                if (v != "") ssid = v
            }
        }
        END {
            if (bare_ch0 && ssid != "") {
                print ssid
                exit 0
            }
            exit 1
        }' "$uap_cfg_file" 2>/dev/null) || return 0

    heal_live_ssid=$(read_uap_ssid) || heal_live_ssid=
    heal_live_psk=$(read_uap_wpa_passphrase) || heal_live_psk=
    if [ "$heal_live_ssid" = "$cfg_ssid" ] && [ -n "$heal_live_psk" ] && [ "$heal_live_psk" != None ]; then
        cfg_ssid=
        heal_live_ssid=
        heal_live_psk=
        return 0
    fi
    heal_live_ssid=
    heal_live_psk=

    wifi_ap_acs_tried=yes
    : > "$ram/wifi_ap_acs.tried" 2>/dev/null || :

    heal_cfg_tmp="$ram/uaputl_acs.cfg.tmp"
    heal_mode=none
    heal_cfg_applied=no

    "$uaputl_bin" -i uap0 bss_stop >/dev/null 2>&1 || :

    rm -f "$heal_cfg_tmp" 2>/dev/null || :
    if rewrite_uaputl_channel "$uap_cfg_file" "$heal_cfg_tmp" '0,1'; then
        sys_cfg_out=$("$uaputl_bin" -i uap0 sys_config "$heal_cfg_tmp" 2>&1)
        sys_cfg_rc=$?
        rm -f "$heal_cfg_tmp" 2>/dev/null || :
        if [ "$sys_cfg_rc" -eq 0 ] && echo "$sys_cfg_out" | awk 'index($0, "ERR:") > 0 { bad = 1; exit } END { exit bad ? 1 : 0 }'; then
            heal_mode='0,1'
            heal_cfg_applied=yes
        fi
        sys_cfg_out=
    else
        rm -f "$heal_cfg_tmp" 2>/dev/null || :
    fi

    if [ "$heal_cfg_applied" != yes ]; then
        rm -f "$heal_cfg_tmp" 2>/dev/null || :
        if rewrite_uaputl_channel "$uap_cfg_file" "$heal_cfg_tmp" '6'; then
            sys_cfg_out=$("$uaputl_bin" -i uap0 sys_config "$heal_cfg_tmp" 2>&1)
            sys_cfg_rc=$?
            rm -f "$heal_cfg_tmp" 2>/dev/null || :
            if [ "$sys_cfg_rc" -eq 0 ] && echo "$sys_cfg_out" | awk 'index($0, "ERR:") > 0 { bad = 1; exit } END { exit bad ? 1 : 0 }'; then
                heal_mode=fallback6
                heal_cfg_applied=yes
            fi
            sys_cfg_out=
        else
            rm -f "$heal_cfg_tmp" 2>/dev/null || :
        fi
    fi

    "$uaputl_bin" -i uap0 bss_start >/dev/null 2>&1 || :

    heal_ok=no
    post_ch=
    if [ "$heal_cfg_applied" = yes ]; then
        hwait=0
        while [ "$hwait" -le 5 ]; do
            if uap_bss_started; then
                post_ssid=$(read_uap_ssid) || post_ssid=
                post_ch=$(read_uap_channel) || post_ch=
                if [ "$post_ssid" = "$cfg_ssid" ] && [ -n "$post_ch" ]; then
                    heal_ok=yes
                    post_ssid=
                    break
                fi
                post_ssid=
            fi
            [ "$hwait" -lt 5 ] && sleep 1 2>/dev/null || :
            hwait=$((hwait + 1))
        done
    else
        post_ch=$(read_uap_channel) || post_ch=
    fi

    if [ "$heal_ok" = yes ]; then
        acs_state_line="ok mode=$heal_mode ch=$post_ch"
        daemon_log "wifi_ap_acs_heal=ok mode=$heal_mode ch=$post_ch"
    else
        acs_state_line="fail mode=$heal_mode ch=${post_ch:-unknown}"
        daemon_log "wifi_ap_acs_heal=fail mode=$heal_mode ch=${post_ch:-unknown}"
    fi
    echo "$acs_state_line" > "$ram/wifi_ap_acs.state.tmp" 2>/dev/null && \
        chmod 644 "$ram/wifi_ap_acs.state.tmp" 2>/dev/null && \
        mv -f "$ram/wifi_ap_acs.state.tmp" "$ram/wifi_ap_acs.state" 2>/dev/null || \
        rm -f "$ram/wifi_ap_acs.state.tmp" 2>/dev/null

    cfg_ssid=
    post_ssid=
    sys_cfg_out=
    return 0
}

setup_wireless_ap() {
    heal_uap0_bare_channel_zero

    fresh_ch=$(read_uap_channel) || fresh_ch=
    if [ -n "$fresh_ch" ]; then
        wifi_channel=$fresh_ch
    fi

    uap_mac_hex=$(ifconfig uap0 2>&1 | awk '
        {
            sub(/\r$/, "")
            if ($0 ~ /^[ \t]*address:[ \t]*/) {
                sub(/^[ \t]*address:[ \t]*/, "")
                sub(/[ \t]+$/, "")
                if (split($0, oct, /:/) == 6) {
                    val = ""
                    for (i = 1; i <= 6; i++) val = val tolower(oct[i])
                    if (length(val) == 12 && val ~ /^[0-9a-f]+$/) { print val; found = 1; exit }
                }
            }
        }
        END { if (!found) exit 1 }' 2>/dev/null) || uap_mac_hex=

    if [ -n "$uap_mac_hex" ]; then
        uap_mac_colon=$(echo "$uap_mac_hex" | awk '{ printf "%s:%s:%s:%s:%s:%s\n", substr($1,1,2), substr($1,3,2), substr($1,5,2), substr($1,7,2), substr($1,9,2), substr($1,11,2) }')
        (
            umask 077
            echo "$uap_mac_colon" > "$ram/wcp_dev_mac.txt.tmp" && mv -f "$ram/wcp_dev_mac.txt.tmp" "$ram/wcp_dev_mac.txt"
        ) 2>/dev/null || rm -f "$ram/wcp_dev_mac.txt.tmp" 2>/dev/null
        chmod 600 "$ram/wcp_dev_mac.txt" 2>/dev/null || :
    fi

    if [ -n "$wifi_channel" ] && [ -n "$uap_mac_colon" ] && [ -n "$wcp_pi" ]; then
        if write_wifi_once; then
            psk_src_val=$(cat "$ram/wifi_psk.src" 2>/dev/null)
            [ -n "$psk_src_val" ] || psk_src_val=unknown
            daemon_log "wifi_once=ready psk_src=$psk_src_val"
        else
            psk_src_val=$(cat "$ram/wifi_psk.src" 2>/dev/null)
            [ -n "$psk_src_val" ] || psk_src_val=none
            daemon_log "wifi_once=fail psk_src=$psk_src_val"
        fi
        if [ -r "$ram/wifi_cfg.diag" ] && [ -s "$ram/wifi_cfg.diag" ]; then
            wifi_cfg_diag_val=$(awk 'NR == 1 { sub(/\r$/, ""); print; exit }' "$ram/wifi_cfg.diag" 2>/dev/null)
            [ -n "$wifi_cfg_diag_val" ] && daemon_log "wifi_cfg_diag=$wifi_cfg_diag_val"
        fi
    else
        skip_reason=
        [ -n "$wifi_channel" ] || skip_reason="${skip_reason}no_ch,"
        [ -n "$uap_mac_colon" ] || skip_reason="${skip_reason}no_mac,"
        [ -n "$wcp_pi" ] || skip_reason="${skip_reason}no_pi,"
        skip_reason=${skip_reason%,}
        daemon_log "wifi_once=skip reason=${skip_reason:-unknown}"
    fi

    ensure_wifi_ie || :

    if [ "$pf_checked_by_us" != yes ] && [ -x "$pfctl_bin" ]; then
        ensure_pf_tmp_all || :
        if "$pfctl_bin" -sr 2>/dev/null | awk 'index($0, "on uap0") > 0 && index($0, "5000:5001") > 0 { ok = 1; exit } END { exit ok ? 0 : 1 }'; then
            pf_checked_by_us=yes
            daemon_log 'pf_wireless=already_active'
        elif [ "$pf_conf_wireless" = yes ] && [ -r "${WCP_ROOT}/tmp/pf.conf" ]; then
            if "$pfctl_bin" -f "${WCP_ROOT}/tmp/pf.conf" >/dev/null 2>&1; then
                pf_checked_by_us=yes
                pf_loaded_by_us=yes
                if [ -r "${WCP_ROOT}/etc/pf.data.default" ]; then
                    "$pfctl_bin" -a dns_data -f "${WCP_ROOT}/etc/pf.data.default" >/dev/null 2>&1 || :
                    "$pfctl_bin" -a wlan_data -f "${WCP_ROOT}/etc/pf.data.default" >/dev/null 2>&1 || :
                    "$pfctl_bin" -a mmi_data -f "${WCP_ROOT}/etc/pf.data.default" >/dev/null 2>&1 || :
                fi
                ifconfig pflog0 down >/dev/null 2>&1 || :
                daemon_log 'pf_wireless=loaded'
            else
                daemon_log 'pf_wireless=load_fail'
            fi
        fi
    fi
}

# Wait for the access point, then apply the wireless IE and PF rules once.
uap_ready=no
if uap_bss_started; then
    uap_ready=yes
elif [ ! -f "$ram/daemon.stop" ]; then
    wlan_probe=$(probe_wlan_active)
    case "$wlan_probe" in
        off\ *)
            wlan_diag=${wlan_probe#off }
            wlan_silent_logged=yes
            daemon_log "wifi_wlan_active=0 waiting_silent bss=stopped $wlan_diag"
            ;;
        *)
            uap_wait=0
            while [ ! -f "$ram/daemon.stop" ] && [ "$uap_wait" -lt 30 ]; do
                if uap_bss_started; then
                    uap_ready=yes
                    break
                fi
                if [ "$uap_wait" -eq 5 ] || [ "$uap_wait" -eq 15 ]; then
                    wlan_probe=$(probe_wlan_active)
                    case "$wlan_probe" in
                        off\ *)
                            wlan_diag=${wlan_probe#off }
                            wlan_silent_logged=yes
                            daemon_log "wifi_wlan_active=0 waiting_silent bss=stopped $wlan_diag"
                            break
                            ;;
                    esac
                fi
                sleep 2 || break
                uap_wait=$((uap_wait + 1))
            done
            ;;
    esac
fi

if [ "$uap_ready" = yes ] && [ ! -f "$ram/daemon.stop" ]; then
    setup_wireless_ap
fi

if [ "${WCP_TEST_EXIT_AFTER_AP_SETUP:-0}" = 1 ]; then
    exit 0
fi

total_log_bytes() {
    sz=0
    for lf in wcp-live.log wcp_receiver.log si_wcp.log daemon.log signer.log; do
        if [ -f "$ram/$lf" ]; then
            n=$(wc -c < "$ram/$lf" 2>/dev/null | awk '{print $1}')
            sz=$((sz + ${n:-0}))
        fi
    done
    echo "$sz"
}

last_snap_bytes=0
snap_sd_if_armed() {
    sd_dir=$(find_sd_card) || return 0
    if [ -e "$sd_dir/MHI2_WCP_LOG_SD.TXT" ] || [ -e "$sd_dir/P0916_WCP_LOG_SD.TXT" ]; then
        snapshot_logs_to_sd "$sd_dir" snap >/dev/null 2>&1 || :
        last_snap_bytes=$(total_log_bytes)
    fi
}

snap_sd_if_armed

ensure_vc_renderers_once() {
    vc_rgd=skipped
    vc_alt=skipped
    vc_pids=$(pidin -F '%a %n' 2>/dev/null)
    if [ ! -f "${WCP_ROOT}/mnt/app/rgd_disable" ] && [ -x "${WCP_ROOT}/mnt/app/eso/hmi/lib/rgd_render_sup.sh" ]; then
        if echo "$vc_pids" | awk '$2 ~ /(^|\/)maneuver_render$/ { f = 1 } END { exit f ? 0 : 1 }'; then
            vc_rgd=present
        else
            /bin/sh "${WCP_ROOT}/mnt/app/eso/hmi/lib/rgd_render_sup.sh" </dev/null >/dev/null 2>&1 &
            vc_rgd=started
            sleep 2 2>/dev/null || :
            vc_pids=$(pidin -F '%a %n' 2>/dev/null)
        fi
    fi
    if [ -f "${WCP_ROOT}/mnt/app/altscreen_inject" ] && [ -x "${WCP_ROOT}/mnt/app/eso/hmi/lib/altscreen_render" ]; then
        if echo "$vc_pids" | awk '$2 ~ /(^|\/)altscreen_render$/ { f = 1 } END { exit f ? 0 : 1 }'; then
            vc_alt=present
        else
            "${WCP_ROOT}/mnt/app/eso/hmi/lib/altscreen_render" --listen </dev/null >/dev/null 2>&1 &
            vc_alt=started
        fi
    fi
    vc_pids=
    daemon_log "vc_renderers rgd=$vc_rgd alt=$vc_alt"
}

run_vc_hooks() {
    hk_event=$1
    hk_ran=0
    for hk_dir in "$app_base/hooks.d" "$ota_base/hooks.d"; do
        [ -d "$hk_dir" ] || continue
        for hk_sh in "$hk_dir"/*.sh; do
            [ -f "$hk_sh" ] && [ -r "$hk_sh" ] || continue
            WCP_EVENT="$hk_event" WCP_RAM_DIR="$ram" WCP_APP_DIR="$app_base" WCP_OTA_DIR="$ota_base" \
                /bin/sh "$hk_sh" "$hk_event" </dev/null >>"$ram/hooks.log" 2>&1 &
            hk_ran=$((hk_ran + 1))
        done
    done
    if [ "$hk_ran" -gt 0 ]; then
        daemon_log "vc_hooks event=$hk_event count=$hk_ran"
    fi
}

ensure_vc_renderers_once
run_vc_hooks boot

# Avoid network queries during active CarPlay sessions.
tick=0
vc_session_checked=no
while [ ! -f "$ram/daemon.stop" ]; do
    if [ "$uap_ready" != yes ] && [ $((tick % 5)) -eq 0 ]; then
        if uap_bss_started; then
            uap_ready=yes
            daemon_log 'wifi_wlan_active=1 recovered bss=started'
            setup_wireless_ap
        elif [ "$wlan_silent_logged" != yes ]; then
            wlan_probe=$(probe_wlan_active)
            case "$wlan_probe" in
                off\ *)
                    wlan_diag=${wlan_probe#off }
                    wlan_silent_logged=yes
                    daemon_log "wifi_wlan_active=0 waiting_silent bss=stopped $wlan_diag"
                    ;;
            esac
        fi
    fi

    if [ "$uap_ready" = yes ] && [ "$ie_loaded_by_us" != yes ] && [ -s "$ram/wcp_bt_mac.txt" ]; then
        ensure_wifi_ie || :
    fi

    if [ -f "$ram/wired_carplay.active" ]; then
        if [ -f "$ram/sta.ready" ]; then
            rm -f "$ram/sta.ready" 2>/dev/null || :
        fi
    elif [ "$uap_ready" = yes ] && [ -x "$uaputl_bin" ] && [ ! -f "$ram/sta.ready" ]; then
        if "$uaputl_bin" -i uap0 sta_list 2>&1 | awk '{ sub(/\r$/, ""); if ($0 ~ /^Number of STA = [0-9]+/) { sub(/^Number of STA = /, ""); if (($0 + 0) >= 1) ok = 1 } } END { exit ok ? 0 : 1 }' && [ -s "${WCP_ROOT}/ramdisk/dnsmasq.leases" ]; then
            : > "$ram/sta.ready" 2>/dev/null || :
        fi
    fi

    if [ $((tick % 10)) -eq 9 ]; then
        sync_pair_store_to_ota || :
    fi

    if [ -f "$ram/wcp_rearm.req" ]; then
        if write_wifi_once; then
            rm -f "$ram/wcp_rearm.req" 2>/dev/null || :
            psk_src_val=$(cat "$ram/wifi_psk.src" 2>/dev/null)
            [ -n "$psk_src_val" ] || psk_src_val=unknown
            daemon_log "wifi_rearm=ready psk_src=$psk_src_val"
        fi
    fi

    if [ $((tick % 5)) -eq 4 ] && [ -n "$signer_pid" ] && ! kill -0 "$signer_pid" 2>/dev/null && [ ! -f "$ram/daemon.stop" ]; then
        start_signer || :
    fi

    if [ -f "$ram/wcp_server.ready" ]; then
        if [ "$vc_session_checked" = no ]; then
            ensure_vc_renderers_once
            vc_session_checked=yes
            run_vc_hooks session_start
        fi
    else
        if [ "$vc_session_checked" = yes ]; then
            vc_session_checked=no
            run_vc_hooks session_stop
        fi
    fi

    if [ $((tick % 3)) -eq 0 ] && [ -f "$ram/wcp_server.ready" ]; then
        k_pids=$(pidin -F '%a %n' 2>/dev/null)
        if ! echo "$k_pids" | awk '$2 ~ /(^|\/)dio_manager$/ { f = 1 } END { exit f ? 0 : 1 }'; then
            rm -f "$ram/wcp_server.ready" "$ram/wcp_airplay.active" "$ram/sta.ready" 2>/dev/null || :
            snap_sd_if_armed
        fi
        k_pids=
    fi

    # Periodic low-frequency log snapshot (~150s) when dedicated log SD card is inserted
    if [ $((tick % 75)) -eq 74 ]; then
        cur_bytes=$(total_log_bytes)
        if [ "$cur_bytes" -ne "$last_snap_bytes" ]; then
            snap_sd_if_armed
        fi
    fi

    tick=$((tick + 1))
    sleep 2 || break
done

: > "$ram/signer.stop" 2>/dev/null || :
if [ -n "$signer_pid" ]; then
    kill "$signer_pid" 2>/dev/null || :
    wait "$signer_pid" 2>/dev/null || :
fi
if [ "$ie_loaded_by_us" = yes ] && [ -n "$wifi_ie_slot" ] && [ -x "$uaputl_bin" ]; then
    "$uaputl_bin" -i uap0 sys_cfg_custom_ie "$wifi_ie_slot" 0 >/dev/null 2>&1 || :
    rm -f "$ram/wifi_ie.slot" 2>/dev/null || :
fi
if [ "$pf_loaded_by_us" = yes ] && [ -x "$pfctl_bin" ] && [ -r "${WCP_ROOT}/etc/pf.conf" ]; then
    "$pfctl_bin" -f "${WCP_ROOT}/etc/pf.conf" >/dev/null 2>&1 || :
fi
daemon_log 'wcp_daemon_stopped'
exit 0
