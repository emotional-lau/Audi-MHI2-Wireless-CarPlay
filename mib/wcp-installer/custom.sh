#!/bin/sh
# M.I.B. green-menu entrypoint for P0916 Native Wireless CarPlay
case "${0##*/}" in
    command.sh|custom.sh) ;;
    *) return 0 2>/dev/null || exit 0 ;;
esac
unset LD_PRELOAD

WCP_ROOT=${WCP_ROOT:-}
if [ ! -d "${WCP_ROOT}/mnt/app/eso/bin/apps" ]; then
    if [ "${1:-}" != mmx ] && [ -f "${WCP_ROOT}/net/mmx/fs/sda0/mod/wcp_p0916/wcp_installer.sh" ]; then
        exec on -f mmx /bin/sh /fs/sda0/mod/custom.sh mmx
    fi
    echo 'P0916 ERROR: MMX application directory not visible.'
    exit 1
fi

card="${WCP_ROOT}/fs/sda0"
if [ ! -r "$card/mod/wcp_p0916/wcp_installer.sh" ]; then
    card="${WCP_ROOT}/net/mmx/fs/sda0"
fi
pkg="$card/mod/wcp_p0916"
installer="$pkg/wcp_installer.sh"
action_file="$pkg/ACTION.txt"

if [ ! -r "$installer" ]; then
    echo 'P0916 ERROR: mod/wcp_p0916/wcp_installer.sh missing from SD card.'
    exit 1
fi
if [ -e "$card/P0916_WCP_DUMP.TXT" ] || [ -e "${WCP_ROOT}/fs/sda0/P0916_WCP_DUMP.TXT" ]; then
    exec /bin/sh "$installer" dump --pkg-dir "$pkg" --sd-dir "$card"
fi
if [ ! -r "$action_file" ]; then
    echo 'P0916 ERROR: mod/wcp_p0916/ACTION.txt missing from SD card.'
    exit 1
fi

action=$(awk '
    NR == 1 {
        sub(/\r$/, "")
        gsub(/^[ \t]+|[ \t]+$/, "")
        print tolower($0)
        exit
    }' "$action_file" 2>/dev/null)

case "$action" in
    check|install|restore|status|dump) ;;
    *)
        echo "P0916 ERROR: invalid ACTION.txt value '$action' (expected CHECK/INSTALL/RESTORE/STATUS/DUMP)."
        exit 1
        ;;
esac

exec /bin/sh "$installer" "$action" --pkg-dir "$pkg" --sd-dir "$card"
