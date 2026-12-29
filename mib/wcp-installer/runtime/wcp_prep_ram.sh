#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH
unset LD_PRELOAD

WCP_ROOT=${WCP_ROOT:-}
base_app="${WCP_ROOT}/mnt/app/mhi2_wcp"
ram="${WCP_ROOT}/ramdisk/p0916-btstack-trial"
lock_file="${WCP_ROOT}/ramdisk/p0916-wcp-prep.lock.pid"
hook_src="${base_app}/lib/libp0916_wcp_hook.so"
dio_src="${WCP_ROOT}/etc/eso/production/dio_manager.json"
daemon_sh="${base_app}/wcp_daemon.sh"

ensure_dir() {
    for _ed_path in "$@"; do
        [ -d "$_ed_path" ] && continue
        mkdir "$_ed_path" 2>/dev/null || mkdir -p "$_ed_path" 2>/dev/null || [ -d "$_ed_path" ] || return 1
    done
    return 0
}

if [ "${1:-}" = btstack ] && [ -e "$ram/prep.done" ] && [ -d "$ram" ]; then
    if [ ! -e "$ram/lifecycle.log" ]; then
        : > "$ram/lifecycle.log" 2>/dev/null || :
        chmod 666 "$ram/lifecycle.log" 2>/dev/null || :
    fi
    : > "$ram/publish.once" 2>/dev/null || :
    exit 0
fi

ram_wait=0
while [ ! -d "${WCP_ROOT}/ramdisk" ] && [ "$ram_wait" -lt 10 ]; do
    sleep 1 2>/dev/null || break
    ram_wait=$((ram_wait + 1))
done
ensure_dir "${WCP_ROOT}/ramdisk" "${WCP_ROOT}/var" "${WCP_ROOT}/var/run" "${WCP_ROOT}/var/run/mdnsd" || exit 1

lock_held=no
tries=0
while [ "$tries" -lt 10 ]; do
    if (set -C; echo "$$" > "$lock_file") 2>/dev/null; then
        lock_held=yes
        break
    fi
    holder=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$lock_file" 2>/dev/null)
    if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
        rm -f "$lock_file" 2>/dev/null || :
        continue
    fi
    sleep 1 2>/dev/null || break
    tries=$((tries + 1))
done
if [ "$lock_held" != yes ]; then
    rm -f "$lock_file" 2>/dev/null || :
    (set -C; echo "$$" > "$lock_file") 2>/dev/null || exit 1
fi
trap 'rm -f "$lock_file" 2>/dev/null || :' 0 1 2 15

ensure_dir "$ram" "$ram/pair_store" "$ram/dio_cfg" || exit 1
chmod 755 "$ram" "$ram/dio_cfg" 2>/dev/null || :
chmod 700 "$ram/pair_store" 2>/dev/null || :

if [ -r "$hook_src" ] && [ ! -L "$ram/libp0916_wcp_hook.so" ] && [ ! -s "$ram/libp0916_wcp_hook.so" ]; then
    ln -s "$hook_src" "$ram/libp0916_wcp_hook.so" 2>/dev/null || cp "$hook_src" "$ram/libp0916_wcp_hook.so" 2>/dev/null || exit 1
fi

if [ -r "$dio_src" ] && [ ! -s "$ram/dio_cfg/dio_manager.json" ]; then
    awk '{ gsub(/MDNS_DIRECTLINK_IFACE=carplay0/, "MDNS_DIRECTLINK_IFACE=uap0"); print $0 }' "$dio_src" > "$ram/dio_cfg/dio_manager.json.tmp" && \
        chmod 644 "$ram/dio_cfg/dio_manager.json.tmp" && \
        mv -f "$ram/dio_cfg/dio_manager.json.tmp" "$ram/dio_cfg/dio_manager.json" || {
        rm -f "$ram/dio_cfg/dio_manager.json.tmp" 2>/dev/null
        exit 1
    }
fi

for log_f in lifecycle.log wcp_receiver.log si_wcp.log wcp-live.log wrapper.log; do
    if [ ! -e "$ram/$log_f" ]; then
        : > "$ram/$log_f" 2>/dev/null || :
    fi
    chmod 666 "$ram/$log_f" 2>/dev/null || :
done
echo "$ram/wcp-live.log" > "$ram/wcp_live_log.path" 2>/dev/null || :
chmod 644 "$ram/wcp_live_log.path" 2>/dev/null || :

if [ "${1:-}" = btstack ] || [ ! -e "$ram/prep.done" ]; then
    rm -f "$ram/wired_carplay.active" 2>/dev/null || :
    : > "$ram/publish.once" 2>/dev/null || :
fi

if [ "${WCP_SKIP_DAEMON:-0}" != 1 ] && [ -r "$daemon_sh" ]; then
    need_daemon=yes
    if [ -r "$ram/daemon.pid" ]; then
        old_dpid=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$ram/daemon.pid" 2>/dev/null)
        if [ -n "$old_dpid" ] && kill -0 "$old_dpid" 2>/dev/null; then
            need_daemon=no
        fi
    fi
    if [ "$need_daemon" = yes ]; then
        rm -f "$ram/daemon.stop" 2>/dev/null || :
        /bin/sh "$daemon_sh" </dev/null >/dev/null 2>&1 &
    fi
fi

: > "$ram/prep.done" 2>/dev/null || :

exit 0
