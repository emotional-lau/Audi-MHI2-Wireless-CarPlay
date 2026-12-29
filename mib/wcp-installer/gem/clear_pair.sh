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

echo '=== MHI2 Wireless CarPlay - Clear Pairing ==='
echo 'Running: checking existing pairing store ...'
pair_dir="${WCP_ROOT}/mnt/ota/mhi2_wcp/pair"
ram_dir="${WCP_ROOT}/ramdisk/p0916-btstack-trial"

sd_dir=
for cand in "${WCP_ROOT}/fs/sda0" "${WCP_ROOT}/net/mmx/fs/sda0"; do
    if [ -d "$cand" ]; then
        sd_dir=$cand
        break
    fi
done

has_pair_files=no
for pf in "$pair_dir/pairing_id.txt" "$pair_dir/last_bt_peer.bin" "$pair_dir/LAST_BT_PEER.BIN" "$pair_dir/identity.v1" "$pair_dir/IDENTITY.V1" "$pair_dir"/peer-* "$pair_dir"/PEER-*; do
    if [ -f "$pf" ] && [ -s "$pf" ]; then
        has_pair_files=yes
        break
    fi
done

bak_msg=none
echo 'Running: backing up to SD (if inserted) and clearing ...'
if [ "$has_pair_files" = yes ] && [ -n "$sd_dir" ]; then
    bak_root="$sd_dir/MHI2_WCP_PAIR_BAK"
    if [ ! -d "$bak_root" ]; then
        ensure_dir "$bak_root" || {
            [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
            ensure_dir "$bak_root" || :
        }
    fi
    if [ -d "$bak_root" ]; then
        n=1
        bak_dir=
        while [ "$n" -le 99 ]; do
            case "$n" in
                ?) num="0$n" ;;
                *) num=$n ;;
            esac
            if [ ! -e "$bak_root/bak-$num" ]; then
                bak_dir="$bak_root/bak-$num"
                break
            fi
            n=$((n + 1))
        done
        if [ -n "$bak_dir" ] && ensure_dir "$bak_dir"; then
            for pf in "$pair_dir/pairing_id.txt" "$pair_dir/last_bt_peer.bin" "$pair_dir/LAST_BT_PEER.BIN" "$pair_dir/identity.v1" "$pair_dir/IDENTITY.V1" "$pair_dir"/peer-* "$pair_dir"/PEER-*; do
                [ -f "$pf" ] && [ -s "$pf" ] || continue
                pbn=${pf##*/}
                cp "$pf" "$bak_dir/$pbn.tmp" 2>/dev/null && mv -f "$bak_dir/$pbn.tmp" "$bak_dir/$pbn" 2>/dev/null || rm -f "$bak_dir/$pbn.tmp" 2>/dev/null
            done
            sync >/dev/null 2>&1 || :
            bak_msg="$bak_dir"
        fi
    fi
fi

for pf in "$pair_dir/pairing_id.txt" "$pair_dir/last_bt_peer.bin" "$pair_dir/LAST_BT_PEER.BIN" "$pair_dir/identity.v1" "$pair_dir/IDENTITY.V1" "$pair_dir"/peer-* "$pair_dir"/PEER-*; do
    [ -e "$pf" ] && rm -f "$pf" 2>/dev/null || :
done
rm -f "$ram_dir/pairing_id.txt" "$ram_dir/last_bt_peer.bin" "$ram_dir/auth_peer_name.txt" 2>/dev/null || :
if [ -d "$ram_dir/pair_store" ]; then
    for rf in "$ram_dir/pair_store/identity.v1" "$ram_dir/pair_store/IDENTITY.V1" "$ram_dir/pair_store"/peer-* "$ram_dir/pair_store"/PEER-*; do
        [ -e "$rf" ] && rm -f "$rf" 2>/dev/null || :
    done
fi
if [ -d "$ram_dir/pair_synced" ]; then
    for sf in "$ram_dir/pair_synced"/*.stat; do
        [ -e "$sf" ] && rm -f "$sf" 2>/dev/null || :
    done
fi
sync >/dev/null 2>&1 || :
echo "Result : Pairing data cleared (SD backup: $bak_msg). Reboot MMI before re-pairing."
echo '----------------------------------------'
echo '[DONE] Operation finished. Press BACK to exit.'
exit 0
