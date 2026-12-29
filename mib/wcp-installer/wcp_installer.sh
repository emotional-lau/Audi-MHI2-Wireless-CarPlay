#!/bin/sh
LC_ALL=C
PATH=/proc/boot:/bin:/sbin:/usr/bin:/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/bin:/mnt/app/armle/usr/sbin
if [ -n "${WCP_TEST_PATH:-}" ]; then
    PATH="$WCP_TEST_PATH:$PATH"
fi
export LC_ALL PATH
unset LD_PRELOAD

WCP_ROOT=${WCP_ROOT:-}
# Replaced by stage_wcp_installer.py after validating all approved inputs.
EXPECTED_MANIFEST_SHA1=UNSTAGED

ACTIVE_PROFILE_ID=
ACTIVE_PROFILE_NAME=
ACTIVE_PROFILE_DIR=
ACTIVE_ALLOWED_TRAINS=
ACTIVE_MATCHED_TRAIN=
ACTIVE_TRAIN_FILE=
STOCK_SHA_btstack=
STOCK_SHA_smartphone_integrator=
STOCK_SHA_connectionmanager=
TARGET_SHA_btstack=
TARGET_SHA_smartphone_integrator=
TARGET_SHA_connectionmanager=

APP_BIN_DIR="${WCP_ROOT}/mnt/app/eso/bin/apps"
ENGDEFS_DIR="${WCP_ROOT}/mnt/app/eso/hmi/engdefs"
ESD_TARGET="${ENGDEFS_DIR}/y_mhi2_wcp.esd"
ESD_LEGACY_Y="${ENGDEFS_DIR}/y_p0916_wcp.esd"
ESD_LEGACY_Z="${ENGDEFS_DIR}/z_p0916_wcp.esd"
APP_OWNED="${WCP_ROOT}/mnt/app/mhi2_wcp"
APP_LEGACY="${WCP_ROOT}/mnt/app/p0916_wcp"
OTA_OWNED="${WCP_ROOT}/mnt/ota/mhi2_wcp"
OTA_LEGACY="${WCP_ROOT}/mnt/ota/p0916_wcp"
INSTALLED_PROFILE_FILE="${OTA_OWNED}/installed_profile.tsv"
RAM_DIR="${WCP_ROOT}/ramdisk/p0916-btstack-trial"
LOCK_FILE="${WCP_ROOT}/ramdisk/p0916-wcp-installer.lock.pid"

usage() {
    echo 'Usage: sh wcp_installer.sh <check|install|restore|status|dump> [--pkg-dir DIR] [--sd-dir DIR]'
}

action=${1:-}
if [ -z "$action" ]; then
    usage
    exit 1
fi
shift
action=$(echo "$action" | awk '{print tolower($0)}')
case "$action" in
    check|install|restore|status|dump) ;;
    *) usage; exit 1 ;;
esac

script_dir=${0%/*}
if [ "$script_dir" = "$0" ]; then
    script_dir=.
fi
pkg_dir=$script_dir
sd_dir=

while [ "$#" -gt 0 ]; do
    case "$1" in
        --pkg-dir)
            [ "$#" -ge 2 ] || { usage; exit 1; }
            pkg_dir=$2
            shift 2
            ;;
        --sd-dir)
            [ "$#" -ge 2 ] || { usage; exit 1; }
            sd_dir=$2
            shift 2
            ;;
        *)
            echo "MHI2 WCP ERROR: unknown option $1"
            usage
            exit 1
            ;;
    esac
done

if [ -z "$sd_dir" ]; then
    for cand in "${WCP_ROOT}/fs/sda0" "${WCP_ROOT}/net/mmx/fs/sda0"; do
        if [ -d "$cand" ]; then
            sd_dir=$cand
            break
        fi
    done
fi

ensure_dir() {
    for _ed_path in "$@"; do
        [ -d "$_ed_path" ] && continue
        mkdir "$_ed_path" 2>/dev/null || mkdir -p "$_ed_path" 2>/dev/null || [ -d "$_ed_path" ] || return 1
    done
    return 0
}

log_file=
init_sd_log() {
    [ -n "$sd_dir" ] && [ -d "$sd_dir" ] || return 0
    diag_dir="$sd_dir/MHI2_WCP_DIAG"
    if [ ! -d "$diag_dir" ]; then
        ensure_dir "$diag_dir" || {
            [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
            ensure_dir "$diag_dir" || return 0
        }
    fi
    idx=1
    while [ "$idx" -le 99 ]; do
        case "$idx" in ?) n="0$idx" ;; *) n=$idx ;; esac
        cand="$diag_dir/wcp-installer-$n.log"
        if [ ! -e "$cand" ]; then
            (set -C; : > "$cand") 2>/dev/null || {
                [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
                (set -C; : > "$cand") 2>/dev/null || return 0
            }
            log_file=$cand
            return 0
        fi
        idx=$((idx + 1))
    done
}

log_msg() {
    echo "$1"
    if [ -n "$log_file" ]; then
        echo "$1" >> "$log_file" 2>/dev/null || :
    fi
}

safe_rm_owned_dir() {
    target=$1
    case "$target" in
        */mnt/app/mhi2_wcp|*/mnt/ota/mhi2_wcp|*/mnt/app/mhi2_wcp/.stage|*/mnt/app/mhi2_wcp/.prev|*/mnt/app/mhi2_wcp/bin|*/mnt/app/mhi2_wcp/lib|*/mnt/app/mhi2_wcp/conf|*/mnt/app/mhi2_wcp/gem|*/mnt/app/p0916_wcp|*/mnt/ota/p0916_wcp|*/mnt/app/p0916_wcp/.stage|*/mnt/app/p0916_wcp/.prev|*/ramdisk/p0916-btstack-trial|*/ramdisk/p0916-wcp-prep.lock)
            ;;
        *)
            log_msg "MHI2 WCP ERROR: refused unsafe directory removal: $target"
            return 1
            ;;
    esac
    if [ -e "$target" ]; then
        rm -rf "$target"
    fi
}

acquire_lock() {
    ensure_dir "${WCP_ROOT}/ramdisk" || return 1
    if (set -C; echo "$$" > "$LOCK_FILE") 2>/dev/null; then
        return 0
    fi
    holder=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$LOCK_FILE" 2>/dev/null)
    if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
        rm -f "$LOCK_FILE" 2>/dev/null || :
        if (set -C; echo "$$" > "$LOCK_FILE") 2>/dev/null; then
            return 0
        fi
    fi
    log_msg "MHI2 WCP ERROR: another wcp_installer instance is active ($LOCK_FILE)."
    return 1
}

release_lock() {
    rm -f "$LOCK_FILE" 2>/dev/null || :
}

find_sha1_tool() {
    if [ -n "$sd_dir" ] && [ -x "$sd_dir/apps/sbin/sha1sum" ]; then
        echo "$sd_dir/apps/sbin/sha1sum"
        return 0
    fi
    command -v sha1sum 2>/dev/null
}

file_sha1() {
    [ -r "$1" ] || return 1
    out=$("$hash_tool" "$1" 2>/dev/null) || return 1
    echo "$out" | awk 'NR == 1 { print tolower($1) }'
}

stock_sha_for() {
    case "$1" in
        btstack) echo "$STOCK_SHA_btstack" ;;
        smartphone_integrator) echo "$STOCK_SHA_smartphone_integrator" ;;
        connectionmanager) echo "$STOCK_SHA_connectionmanager" ;;
        *) return 1 ;;
    esac
}

probe_dir_writable() {
    probe_dir=$1
    [ -d "$probe_dir" ] || return 1
    if [ "${WCP_TEST_SIM_RO:-0}" = 1 ] && [ "${app_mounted_rw_by_us:-no}" != yes ] && [ "$probe_dir" = "${WCP_ROOT}/mnt/app" ]; then
        return 1
    fi
    probe_f="$probe_dir/.wcp_rw_probe.$$"
    rm -f "$probe_f" 2>/dev/null || :
    if (set -C; : > "$probe_f") 2>/dev/null; then
        rm -f "$probe_f" 2>/dev/null || :
        return 0
    fi
    return 1
}

detect_app_mount_ro() {
    mount_mode=$(mount 2>/dev/null | awk '
        $3 == "/mnt/app" || $3 == "/mnt/app/" {
            low = tolower($0)
            if (low ~ /(\(|,| )ro(\)|,| |$)/ || low ~ /read-only/) {
                print "ro"
            } else {
                print "rw"
            }
            found = 1
            exit
        }
        END { if (!found) print "unknown" }')
    if [ "$mount_mode" = ro ]; then
        echo ro
        return 0
    fi
    if ! probe_dir_writable "${WCP_ROOT}/mnt/app"; then
        echo ro
        return 0
    fi
    echo "$mount_mode"
}

sync_wait() {
    sync >/dev/null 2>&1 || :
    if [ "${WCP_SKIP_SYNC_SLEEP:-0}" != 1 ]; then
        sleep 2 || :
    fi
    sync >/dev/null 2>&1 || :
}

app_initial_mode=unknown
app_mounted_rw_by_us=no
ensure_app_rw() {
    app_initial_mode=$(detect_app_mount_ro)
    if [ "$app_initial_mode" = ro ]; then
        if ! mount -uw /mnt/app 2>/dev/null && ! mount -uw /net/mmx/mnt/app 2>/dev/null; then
            log_msg 'MHI2 WCP ERROR: failed to remount /mnt/app rw.'
            return 1
        fi
        app_mounted_rw_by_us=yes
        if ! probe_dir_writable "${WCP_ROOT}/mnt/app"; then
            log_msg 'MHI2 WCP ERROR: /mnt/app still not writable after mount -uw.'
            return 1
        fi
        log_msg 'Mount /mnt/app : remounted rw (initial=ro)'
    fi
    return 0
}

restore_app_mount() {
    sync_wait
    if [ "$app_mounted_rw_by_us" = yes ] && [ "$app_initial_mode" = ro ]; then
        if mount -ur /mnt/app 2>/dev/null || mount -ur /net/mmx/mnt/app 2>/dev/null; then
            log_msg 'Mount /mnt/app : restored ro'
        else
            log_msg 'MHI2 WCP WARN: failed to remount /mnt/app ro.'
        fi
        app_mounted_rw_by_us=no
    fi
}

ensure_ota_rw() {
    if [ -d "${WCP_ROOT}/mnt/ota" ] && ! probe_dir_writable "${WCP_ROOT}/mnt/ota"; then
        mount -uw /mnt/ota 2>/dev/null || mount -uw /net/mmx/mnt/ota 2>/dev/null || :
    fi
}

validate_profile_tsv() {
    vpt_file=$1
    vpt_expected_pid=$2
    [ -r "$vpt_file" ] && [ -s "$vpt_file" ] || return 1
    awk -F '\t' -v exp_pid="$vpt_expected_pid" '
        BEGIN {
            req["profile_id"] = 1
            req["display_name"] = 1
            req["allowed_trains"] = 1
            req["stock_sha_btstack"] = 1
            req["stock_sha_smartphone_integrator"] = 1
            req["stock_sha_connectionmanager"] = 1
            req["target_sha_btstack"] = 1
            req["target_sha_smartphone_integrator"] = 1
            req["target_sha_connectionmanager"] = 1
            bad = 0
            count = 0
        }
        {
            if ($0 ~ /\r/ || NF != 2) { bad = 1; exit }
            k = $1
            v = $2
            if (!(k in req) || seen[k]++) { bad = 1; exit }
            if (v == "" || v !~ /^[ -~]+$/) { bad = 1; exit }
            if (k == "profile_id") {
                if (v !~ /^[a-z][a-z0-9_]*$/ || length(v) > 48) { bad = 1; exit }
                if (exp_pid != "" && v != exp_pid) { bad = 1; exit }
            } else if (k == "allowed_trains") {
                if (v !~ /^[A-Za-z0-9_.-]+( [A-Za-z0-9_.-]+)*$/) { bad = 1; exit }
            } else if (k ~ /^(stock|target)_sha_/) {
                if (length(v) != 40 || v !~ /^[0-9a-f]+$/) { bad = 1; exit }
            }
            count++
        }
        END {
            if (bad || count != 9) exit 1
            exit 0
        }' "$vpt_file"
}

tsv_get_field() {
    awk -F '\t' -v want="$2" '
        $1 == want && NF == 2 {
            print $2
            found = 1
            exit
        }
        END { exit found ? 0 : 1 }' "$1"
}

read_device_train_info() {
    device_train_status=missing
    device_train_file=
    device_train_raw=
    for rdt_tf in "${WCP_ROOT}/net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt" "${WCP_ROOT}/mnt/efs-persist/SWDL/CachedTrain.txt"; do
        if [ -r "$rdt_tf" ]; then
            device_train_status=present
            device_train_file=$rdt_tf
            device_train_raw=$(awk '
                {
                    sub(/\r$/, "")
                    gsub(/[^A-Za-z0-9_.-]/, " ")
                    gsub(/^[ ]+|[ ]+$/, "")
                    if ($0 != "") {
                        print substr($0, 1, 64)
                        exit
                    }
                }' "$rdt_tf" 2>/dev/null)
            return 0
        fi
    done
    return 1
}

match_device_train() {
    mdt_trains=$1
    matched_train_val=
    matched_train_file=
    for mdt_tf in "${WCP_ROOT}/net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt" "${WCP_ROOT}/mnt/efs-persist/SWDL/CachedTrain.txt"; do
        if [ -r "$mdt_tf" ]; then
            for mdt_cand in $mdt_trains; do
                if grep -Fq "$mdt_cand" "$mdt_tf" 2>/dev/null; then
                    matched_train_val=$mdt_cand
                    matched_train_file=$mdt_tf
                    return 0
                fi
            done
        fi
    done
    return 1
}

report_coexistence() {
    hook_so="${WCP_ROOT}/mnt/app/eso/hmi/lib/libcarplay_hook.so"
    cover_jar="${WCP_ROOT}/mnt/app/eso/hmi/lsd/jars/coverart_hook.jar"
    if [ -r "$hook_so" ]; then
        h=$(file_sha1 "$hook_so" || echo err)
        log_msg "Coexist libcarplay_hook.so : present sha1=$h"
    else
        log_msg 'Coexist libcarplay_hook.so : absent'
    fi
    if [ -r "$cover_jar" ]; then
        h=$(file_sha1 "$cover_jar" || echo err)
        log_msg "Coexist coverart_hook.jar  : present (untouched) sha1=$h"
    else
        log_msg 'Coexist coverart_hook.jar  : absent'
    fi
}

manifest_sha_for() {
    rel=$1
    mf="$pkg_dir/manifest.txt"
    [ -r "$mf" ] || return 1
    awk -v target="$rel" '
        /^[ \t]*#/ || /^[ \t]*$/ { next }
        {
            sub(/\r$/, "")
            if ($2 == target) {
                print tolower($1)
                found = 1
                exit
            }
        }
        END { exit found ? 0 : 1 }' "$mf"
}

verify_pkg_file() {
    rel=$1
    src="$pkg_dir/$rel"
    [ -r "$src" ] && [ -s "$src" ] || {
        log_msg "MHI2 WCP ERROR: package file missing or empty: $rel"
        return 1
    }
    exp=$(manifest_sha_for "$rel" 2>/dev/null || echo '')
    valid_hex=$(echo "$exp" | awk 'length($0) == 40 && $0 ~ /^[0-9a-f]+$/ { print "1"; exit }')
    if [ -z "$exp" ] || [ "$valid_hex" != 1 ]; then
        log_msg "MHI2 WCP ERROR: manifest entry missing or invalid for $rel"
        return 1
    fi
    got=$(file_sha1 "$src" || echo '')
    if [ "$got" != "$exp" ]; then
        log_msg "MHI2 WCP ERROR: manifest SHA-1 mismatch for $rel (got=$got expected=$exp)"
        return 1
    fi
    return 0
}

target_sha_for() {
    case "$1" in
        btstack) echo "$TARGET_SHA_btstack" ;;
        smartphone_integrator) echo "$TARGET_SHA_smartphone_integrator" ;;
        connectionmanager) echo "$TARGET_SHA_connectionmanager" ;;
        *) return 1 ;;
    esac
}

enumerate_manifest_profiles() {
    SIGNED_PROFILES=
    check_manifest_pin || return 1
    for emp_bname in btstack smartphone_integrator connectionmanager; do
        if [ -e "$pkg_dir/payload/$emp_bname" ]; then
            log_msg "MHI2 WCP ERROR: legacy full binary in delta package: $emp_bname"
            return 1
        fi
        if [ -e "$pkg_dir/payload/$emp_bname.wcpatch" ]; then
            log_msg "MHI2 WCP ERROR: legacy flat delta in payload/: $emp_bname.wcpatch"
            return 1
        fi
    done
    if [ -e "$pkg_dir/payload/libp0916_wcp_hook.so" ]; then
        log_msg 'MHI2 WCP ERROR: legacy flat hook in payload/: libp0916_wcp_hook.so'
        return 1
    fi
    SIGNED_PROFILES=$(awk '
        /^[ \t]*#/ || /^[ \t]*$/ { next }
        {
            sub(/\r$/, "")
            p = $2
            if (p ~ /^profiles\/[a-z][a-z0-9_]*\/profile\.tsv$/) {
                pid = p
                sub(/^profiles\//, "", pid)
                sub(/\/profile\.tsv$/, "", pid)
                if (!seen[pid]++) print pid
            }
        }' "$pkg_dir/manifest.txt" 2>/dev/null)
    if [ -z "$SIGNED_PROFILES" ]; then
        log_msg 'MHI2 WCP ERROR: no signed profiles in manifest.txt'
        return 1
    fi
    if [ ! -d "$pkg_dir/profiles" ]; then
        log_msg 'MHI2 WCP ERROR: package profiles directory missing'
        return 1
    fi
    emp_manifest_rels=$(awk '
        /^[ \t]*#/ || /^[ \t]*$/ { next }
        {
            sub(/\r$/, "")
            if ($2 ~ /^profiles\//) print $2
        }' "$pkg_dir/manifest.txt" 2>/dev/null)
    emp_nl='
'
    for emp_entry in "$pkg_dir/profiles"/*; do
        [ -e "$emp_entry" ] || continue
        emp_pid=${emp_entry##*/}
        if [ ! -d "$emp_entry" ]; then
            log_msg "MHI2 WCP ERROR: unexpected file in package profiles/: $emp_pid"
            return 1
        fi
        case "${emp_nl}${emp_manifest_rels}${emp_nl}" in
            *"${emp_nl}profiles/$emp_pid/profile.tsv${emp_nl}"*) ;;
            *)
                log_msg "MHI2 WCP ERROR: unsigned profile directory in package: profiles/$emp_pid"
                return 1
                ;;
        esac
        for emp_fentry in "$emp_entry"/*; do
            [ -e "$emp_fentry" ] || continue
            emp_fname=${emp_fentry##*/}
            case "$emp_fname" in
                btstack|smartphone_integrator|connectionmanager|*.orig)
                    log_msg "MHI2 WCP ERROR: legacy full binary in delta package: profiles/$emp_pid/$emp_fname"
                    return 1
                    ;;
            esac
            case "${emp_nl}${emp_manifest_rels}${emp_nl}" in
                *"${emp_nl}profiles/$emp_pid/$emp_fname${emp_nl}"*) ;;
                *)
                    log_msg "MHI2 WCP ERROR: unsigned file in profile directory: profiles/$emp_pid/$emp_fname"
                    return 1
                    ;;
            esac
        done
    done
    return 0
}

resolve_active_profile() {
    ACTIVE_PROFILE_ID=
    ACTIVE_PROFILE_NAME=
    ACTIVE_PROFILE_DIR=
    ACTIVE_ALLOWED_TRAINS=
    ACTIVE_MATCHED_TRAIN=
    ACTIVE_TRAIN_FILE=
    STOCK_SHA_btstack=
    STOCK_SHA_smartphone_integrator=
    STOCK_SHA_connectionmanager=
    TARGET_SHA_btstack=
    TARGET_SHA_smartphone_integrator=
    TARGET_SHA_connectionmanager=

    enumerate_manifest_profiles || return 1

    rap_orig_cnt=0
    rap_cur_cnt=0
    rap_missing=
    for rap_b in btstack smartphone_integrator connectionmanager; do
        if [ -r "$APP_BIN_DIR/$rap_b.orig" ]; then
            rap_orig_cnt=$((rap_orig_cnt + 1))
        elif [ -r "$APP_BIN_DIR/$rap_b" ]; then
            rap_cur_cnt=$((rap_cur_cnt + 1))
        else
            rap_missing=$rap_b
        fi
    done
    if [ "$rap_orig_cnt" -eq 3 ]; then
        rap_state=installed
        rap_dev_bt=$(file_sha1 "$APP_BIN_DIR/btstack.orig" 2>/dev/null || echo '')
        rap_dev_si=$(file_sha1 "$APP_BIN_DIR/smartphone_integrator.orig" 2>/dev/null || echo '')
        rap_dev_cm=$(file_sha1 "$APP_BIN_DIR/connectionmanager.orig" 2>/dev/null || echo '')
    elif [ "$rap_orig_cnt" -eq 0 ] && [ "$rap_cur_cnt" -eq 3 ]; then
        rap_state=stock
        rap_dev_bt=$(file_sha1 "$APP_BIN_DIR/btstack" 2>/dev/null || echo '')
        rap_dev_si=$(file_sha1 "$APP_BIN_DIR/smartphone_integrator" 2>/dev/null || echo '')
        rap_dev_cm=$(file_sha1 "$APP_BIN_DIR/connectionmanager" 2>/dev/null || echo '')
    elif [ "$rap_orig_cnt" -gt 0 ]; then
        log_msg "MHI2 WCP ERROR: partial install state (orig=$rap_orig_cnt stock=$rap_cur_cnt)"
        return 1
    else
        log_msg "MHI2 WCP ERROR: missing $APP_BIN_DIR/$rap_missing"
        return 1
    fi
    if [ -z "$rap_dev_bt" ] || [ -z "$rap_dev_si" ] || [ -z "$rap_dev_cm" ]; then
        log_msg 'MHI2 WCP ERROR: failed hashing device baseline ELF binaries'
        return 1
    fi

    if ! read_device_train_info; then
        log_msg 'MHI2 WCP ERROR: firmware train lock failed (status=missing, no CachedTrain.txt found).'
        log_msg "Observed ELFs ($rap_state) : btstack=$rap_dev_bt si=$rap_dev_si cm=$rap_dev_cm"
        return 1
    fi

    rap_matches=0
    rap_matched_pids=
    rap_train_pids=
    rap_m_pid=
    rap_m_name=
    rap_m_trains=
    rap_m_train=
    rap_m_tfile=
    rap_m_sbt=
    rap_m_ssi=
    rap_m_scm=
    rap_m_tbt=
    rap_m_tsi=
    rap_m_tcm=

    for rap_pid in $SIGNED_PROFILES; do
        verify_pkg_file "profiles/$rap_pid/profile.tsv" || return 1
        rap_tsv="$pkg_dir/profiles/$rap_pid/profile.tsv"
        validate_profile_tsv "$rap_tsv" "$rap_pid" || {
            log_msg "MHI2 WCP ERROR: invalid profile.tsv for $rap_pid"
            return 1
        }
        rap_trains=$(tsv_get_field "$rap_tsv" allowed_trains) || return 1
        if match_device_train "$rap_trains"; then
            rap_train_pids="$rap_train_pids $rap_pid"
            rap_sbt=$(tsv_get_field "$rap_tsv" stock_sha_btstack) || return 1
            rap_ssi=$(tsv_get_field "$rap_tsv" stock_sha_smartphone_integrator) || return 1
            rap_scm=$(tsv_get_field "$rap_tsv" stock_sha_connectionmanager) || return 1
            if [ "$rap_dev_bt" = "$rap_sbt" ] && [ "$rap_dev_si" = "$rap_ssi" ] && [ "$rap_dev_cm" = "$rap_scm" ]; then
                rap_name=$(tsv_get_field "$rap_tsv" display_name) || return 1
                rap_tbt=$(tsv_get_field "$rap_tsv" target_sha_btstack) || return 1
                rap_tsi=$(tsv_get_field "$rap_tsv" target_sha_smartphone_integrator) || return 1
                rap_tcm=$(tsv_get_field "$rap_tsv" target_sha_connectionmanager) || return 1
                rap_matches=$((rap_matches + 1))
                rap_matched_pids="$rap_matched_pids $rap_pid"
                rap_m_pid=$rap_pid
                rap_m_name=$rap_name
                rap_m_trains=$rap_trains
                rap_m_train=$matched_train_val
                rap_m_tfile=$matched_train_file
                rap_m_sbt=$rap_sbt
                rap_m_ssi=$rap_ssi
                rap_m_scm=$rap_scm
                rap_m_tbt=$rap_tbt
                rap_m_tsi=$rap_tsi
                rap_m_tcm=$rap_tcm
            fi
        fi
    done

    if [ "$rap_matches" -eq 1 ]; then
        ACTIVE_PROFILE_ID=$rap_m_pid
        ACTIVE_PROFILE_NAME=$rap_m_name
        ACTIVE_PROFILE_DIR="profiles/$rap_m_pid"
        ACTIVE_ALLOWED_TRAINS=$rap_m_trains
        ACTIVE_MATCHED_TRAIN=$rap_m_train
        ACTIVE_TRAIN_FILE=$rap_m_tfile
        STOCK_SHA_btstack=$rap_m_sbt
        STOCK_SHA_smartphone_integrator=$rap_m_ssi
        STOCK_SHA_connectionmanager=$rap_m_scm
        TARGET_SHA_btstack=$rap_m_tbt
        TARGET_SHA_smartphone_integrator=$rap_m_tsi
        TARGET_SHA_connectionmanager=$rap_m_tcm
        log_msg "Firmware train lock : PASS ($ACTIVE_MATCHED_TRAIN in $ACTIVE_TRAIN_FILE)"
        log_msg "Matched profile : $ACTIVE_PROFILE_ID ($ACTIVE_PROFILE_NAME, train=$ACTIVE_MATCHED_TRAIN)"
        return 0
    elif [ "$rap_matches" -ge 2 ]; then
        log_msg "MHI2 WCP ERROR: ambiguous profile match ($rap_matches profiles matched:$rap_matched_pids)"
        return 1
    else
        if [ -z "$rap_train_pids" ]; then
            log_msg "MHI2 WCP ERROR: firmware train lock failed (status=no, observed_train=${device_train_raw:-empty}, no matching profile)."
        else
            log_msg "MHI2 WCP ERROR: stock ELF SHA-1 mismatch for train=${device_train_raw:-empty} (train-matched profiles:$rap_train_pids; different internal firmware build or modified binary)."
        fi
        log_msg "Observed train  : ${device_train_raw:-empty} ($device_train_file)"
        log_msg "Observed ELFs ($rap_state) : btstack=$rap_dev_bt si=$rap_dev_si cm=$rap_dev_cm"
        return 1
    fi
}

has_verified_stock_source() {
    hvs_name=$1
    hvs_exp=$2
    hvs_cur="$APP_BIN_DIR/$hvs_name"
    hvs_orig="$APP_BIN_DIR/$hvs_name.orig"
    if [ -r "$hvs_orig" ] && [ "$(file_sha1 "$hvs_orig" 2>/dev/null || echo '')" = "$hvs_exp" ]; then
        return 0
    fi
    if [ -n "$sd_dir" ] && [ -r "$sd_dir/MHI2_WCP_BACKUP/stock/$hvs_name" ] && \
       [ "$(file_sha1 "$sd_dir/MHI2_WCP_BACKUP/stock/$hvs_name" 2>/dev/null || echo '')" = "$hvs_exp" ]; then
        return 0
    fi
    if [ -n "$sd_dir" ] && [ -r "$sd_dir/P0916_WCP_BACKUP/stock/$hvs_name" ] && \
       [ "$(file_sha1 "$sd_dir/P0916_WCP_BACKUP/stock/$hvs_name" 2>/dev/null || echo '')" = "$hvs_exp" ]; then
        return 0
    fi
    if [ -r "$hvs_cur" ] && [ "$(file_sha1 "$hvs_cur" 2>/dev/null || echo '')" = "$hvs_exp" ]; then
        return 0
    fi
    return 1
}

resolve_restore_profile() {
    ACTIVE_PROFILE_ID=
    ACTIVE_PROFILE_NAME=
    ACTIVE_PROFILE_DIR=
    ACTIVE_ALLOWED_TRAINS=
    ACTIVE_MATCHED_TRAIN=
    ACTIVE_TRAIN_FILE=
    STOCK_SHA_btstack=
    STOCK_SHA_smartphone_integrator=
    STOCK_SHA_connectionmanager=
    TARGET_SHA_btstack=
    TARGET_SHA_smartphone_integrator=
    TARGET_SHA_connectionmanager=

    # Priority 1: installed_profile.tsv on /mnt/ota/mhi2_wcp (supports detached standalone restore)
    if [ -r "$INSTALLED_PROFILE_FILE" ]; then
        validate_profile_tsv "$INSTALLED_PROFILE_FILE" "" || {
            log_msg "MHI2 WCP ERROR: invalid installed_profile.tsv ($INSTALLED_PROFILE_FILE)"
            return 1
        }
        rrp_pid=$(tsv_get_field "$INSTALLED_PROFILE_FILE" profile_id) || return 1
        rrp_name=$(tsv_get_field "$INSTALLED_PROFILE_FILE" display_name) || return 1
        rrp_trains=$(tsv_get_field "$INSTALLED_PROFILE_FILE" allowed_trains) || return 1
        rrp_sbt=$(tsv_get_field "$INSTALLED_PROFILE_FILE" stock_sha_btstack) || return 1
        rrp_ssi=$(tsv_get_field "$INSTALLED_PROFILE_FILE" stock_sha_smartphone_integrator) || return 1
        rrp_scm=$(tsv_get_field "$INSTALLED_PROFILE_FILE" stock_sha_connectionmanager) || return 1

        if ! read_device_train_info; then
            log_msg "MHI2 WCP ERROR: firmware train lock failed (status=missing, expected=$rrp_trains)."
            return 1
        fi
        if ! match_device_train "$rrp_trains"; then
            log_msg "MHI2 WCP ERROR: firmware train lock failed for installed_profile.tsv ($rrp_pid, observed=${device_train_raw:-empty}, expected=$rrp_trains)."
            return 1
        fi
        # Cross-check stock SHA-1s when the same profile is present in the package
        rrp_pkg_tsv="$pkg_dir/profiles/$rrp_pid/profile.tsv"
        if [ -r "$rrp_pkg_tsv" ]; then
            check_manifest_pin || return 1
            verify_pkg_file "profiles/$rrp_pid/profile.tsv" || return 1
            validate_profile_tsv "$rrp_pkg_tsv" "$rrp_pid" || {
                log_msg "MHI2 WCP ERROR: invalid package profile.tsv for $rrp_pid"
                return 1
            }
            rrp_p_sbt=$(tsv_get_field "$rrp_pkg_tsv" stock_sha_btstack) || return 1
            rrp_p_ssi=$(tsv_get_field "$rrp_pkg_tsv" stock_sha_smartphone_integrator) || return 1
            rrp_p_scm=$(tsv_get_field "$rrp_pkg_tsv" stock_sha_connectionmanager) || return 1
            if [ "$rrp_sbt" != "$rrp_p_sbt" ] || [ "$rrp_ssi" != "$rrp_p_ssi" ] || [ "$rrp_scm" != "$rrp_p_scm" ]; then
                log_msg "MHI2 WCP ERROR: installed_profile.tsv stock SHA-1 conflicts with package profile $rrp_pid"
                return 1
            fi
        fi
        ACTIVE_PROFILE_ID=$rrp_pid
        ACTIVE_PROFILE_NAME=$rrp_name
        ACTIVE_ALLOWED_TRAINS=$rrp_trains
        ACTIVE_MATCHED_TRAIN=$matched_train_val
        ACTIVE_TRAIN_FILE=$matched_train_file
        STOCK_SHA_btstack=$rrp_sbt
        STOCK_SHA_smartphone_integrator=$rrp_ssi
        STOCK_SHA_connectionmanager=$rrp_scm
        log_msg "Firmware train lock : PASS ($ACTIVE_MATCHED_TRAIN in $ACTIVE_TRAIN_FILE)"
        log_msg "Restore profile : $ACTIVE_PROFILE_ID ($ACTIVE_PROFILE_NAME, source=installed_profile.tsv)"
        return 0
    fi

    # Priority 2: legacy install without installed_profile.tsv -> match package profiles against Train + 3x stock sources
    enumerate_manifest_profiles || return 1
    if ! read_device_train_info; then
        log_msg 'MHI2 WCP ERROR: firmware train lock failed (status=missing, no CachedTrain.txt found).'
        return 1
    fi

    rrp_matches=0
    rrp_matched_pids=
    rrp_train_pids=
    rrp_m_pid=
    rrp_m_name=
    rrp_m_trains=
    rrp_m_train=
    rrp_m_tfile=
    rrp_m_sbt=
    rrp_m_ssi=
    rrp_m_scm=

    for rrp_pid in $SIGNED_PROFILES; do
        verify_pkg_file "profiles/$rrp_pid/profile.tsv" || return 1
        rrp_tsv="$pkg_dir/profiles/$rrp_pid/profile.tsv"
        validate_profile_tsv "$rrp_tsv" "$rrp_pid" || {
            log_msg "MHI2 WCP ERROR: invalid profile.tsv for $rrp_pid"
            return 1
        }
        rrp_trains=$(tsv_get_field "$rrp_tsv" allowed_trains) || return 1
        if match_device_train "$rrp_trains"; then
            rrp_train_pids="$rrp_train_pids $rrp_pid"
            rrp_sbt=$(tsv_get_field "$rrp_tsv" stock_sha_btstack) || return 1
            rrp_ssi=$(tsv_get_field "$rrp_tsv" stock_sha_smartphone_integrator) || return 1
            rrp_scm=$(tsv_get_field "$rrp_tsv" stock_sha_connectionmanager) || return 1
            if has_verified_stock_source btstack "$rrp_sbt" && \
               has_verified_stock_source smartphone_integrator "$rrp_ssi" && \
               has_verified_stock_source connectionmanager "$rrp_scm"; then
                rrp_name=$(tsv_get_field "$rrp_tsv" display_name) || return 1
                rrp_matches=$((rrp_matches + 1))
                rrp_matched_pids="$rrp_matched_pids $rrp_pid"
                rrp_m_pid=$rrp_pid
                rrp_m_name=$rrp_name
                rrp_m_trains=$rrp_trains
                rrp_m_train=$matched_train_val
                rrp_m_tfile=$matched_train_file
                rrp_m_sbt=$rrp_sbt
                rrp_m_ssi=$rrp_ssi
                rrp_m_scm=$rrp_scm
            fi
        fi
    done

    if [ "$rrp_matches" -eq 1 ]; then
        ACTIVE_PROFILE_ID=$rrp_m_pid
        ACTIVE_PROFILE_NAME=$rrp_m_name
        ACTIVE_PROFILE_DIR="profiles/$rrp_m_pid"
        ACTIVE_ALLOWED_TRAINS=$rrp_m_trains
        ACTIVE_MATCHED_TRAIN=$rrp_m_train
        ACTIVE_TRAIN_FILE=$rrp_m_tfile
        STOCK_SHA_btstack=$rrp_m_sbt
        STOCK_SHA_smartphone_integrator=$rrp_m_ssi
        STOCK_SHA_connectionmanager=$rrp_m_scm
        log_msg "Firmware train lock : PASS ($ACTIVE_MATCHED_TRAIN in $ACTIVE_TRAIN_FILE)"
        log_msg "Restore profile : $ACTIVE_PROFILE_ID ($ACTIVE_PROFILE_NAME, source=package_match)"
        return 0
    elif [ "$rrp_matches" -ge 2 ]; then
        log_msg "MHI2 WCP ERROR: ambiguous restore profile match ($rrp_matches profiles matched:$rrp_matched_pids)"
        return 1
    else
        if [ -z "$rrp_train_pids" ]; then
            log_msg "MHI2 WCP ERROR: firmware train lock failed (status=no, observed_train=${device_train_raw:-empty}, no matching profile)."
        else
            log_msg "MHI2 WCP ERROR: no SHA-1 verified stock backup set matched train=${device_train_raw:-empty} (candidates:$rrp_train_pids)."
        fi
        return 1
    fi
}

# The signed-off hashes are independent of the header supplied by the delta.
# Run the tool from the private staging directory, never from the FAT volume.
prepare_binaries() {
    dest_bin_dir=$1
    dest_lib_dir=$2
    [ -n "$ACTIVE_PROFILE_DIR" ] || {
        log_msg 'MHI2 WCP ERROR: active profile not resolved before prepare_binaries'
        return 1
    }
    ensure_dir "$dest_bin_dir" "$dest_lib_dir" || return 1
    pb_tool="$APP_OWNED/.stage/wcp_patch"
    check_manifest_pin || return 1
    verify_pkg_file tools/wcp_patch || return 1
    pb_exp=$exp
    cp "$pkg_dir/tools/wcp_patch" "$pb_tool" || return 1
    if [ "$(file_sha1 "$pb_tool" || echo '')" != "$pb_exp" ]; then
        log_msg 'MHI2 WCP ERROR: staged wcp_patch SHA-1 mismatch'
        return 1
    fi
    chmod 700 "$pb_tool" || return 1
    for bname in btstack smartphone_integrator connectionmanager; do
        pb_src="$APP_BIN_DIR/$bname"
        if [ "$install_is_upgrade" = yes ]; then
            pb_src="$pb_src.orig"
        fi
        pb_stock=$(stock_sha_for "$bname") || return 1
        pb_target=$(target_sha_for "$bname") || return 1
        pb_dst="$dest_bin_dir/$bname"
        if [ "$(file_sha1 "$pb_src")" != "$pb_stock" ]; then
            log_msg "MHI2 WCP ERROR: invalid original for $bname"
            return 1
        fi
        verify_pkg_file "$ACTIVE_PROFILE_DIR/$bname.wcpatch" || return 1
        pb_out=$("$pb_tool" "$pb_src" "$pkg_dir/$ACTIVE_PROFILE_DIR/$bname.wcpatch" "$pb_dst" 2>&1)
        pb_rc=$?
        if [ "$pb_rc" -ne 0 ]; then
            log_msg "MHI2 WCP ERROR: patch failed for $bname (rc=$pb_rc)"
            if [ -n "$pb_out" ]; then
                log_msg "MHI2 WCP PATCH OUT: $pb_out"
            fi
            return 1
        fi
        if [ "$(file_sha1 "$pb_dst")" != "$pb_target" ]; then
            log_msg "MHI2 WCP ERROR: reconstructed SHA-1 mismatch for $bname"
            return 1
        fi
        log_msg "MHI2 WCP PATCH: $bname PASS sha1=$pb_target"
    done
    rm -f "$pb_tool" || return 1
    for bname in btstack smartphone_integrator connectionmanager; do
        chmod 755 "$dest_bin_dir/$bname" || return 1
    done
    for bname in mfi_cert mfi_signer wcp_wifi_cfg; do
        verify_pkg_file "payload/$bname" || return 1
        pb_exp=$exp
        cp "$pkg_dir/payload/$bname" "$dest_bin_dir/$bname" || return 1
        if [ "$(file_sha1 "$dest_bin_dir/$bname" || echo '')" != "$pb_exp" ]; then
            log_msg "MHI2 WCP ERROR: staged $bname SHA-1 mismatch"
            return 1
        fi
        chmod 755 "$dest_bin_dir/$bname" || return 1
    done
    verify_pkg_file "$ACTIVE_PROFILE_DIR/libp0916_wcp_hook.so" || return 1
    pb_exp=$exp
    cp "$pkg_dir/$ACTIVE_PROFILE_DIR/libp0916_wcp_hook.so" "$dest_lib_dir/libp0916_wcp_hook.so" || return 1
    if [ "$(file_sha1 "$dest_lib_dir/libp0916_wcp_hook.so" || echo '')" != "$pb_exp" ]; then
        log_msg 'MHI2 WCP ERROR: staged libp0916_wcp_hook.so SHA-1 mismatch'
        return 1
    fi
    chmod 755 "$dest_lib_dir/libp0916_wcp_hook.so"
}

check_manifest_pin() {
    if [ ! -r "$pkg_dir/manifest.txt" ] || [ ! -s "$pkg_dir/manifest.txt" ]; then
        log_msg 'MHI2 WCP ERROR: package manifest.txt missing or empty'
        return 1
    fi
    if [ "$(file_sha1 "$pkg_dir/manifest.txt")" != "$EXPECTED_MANIFEST_SHA1" ]; then
        log_msg 'MHI2 WCP ERROR: manifest SHA-1 mismatch with staged installer'
        return 1
    fi
    return 0
}

verify_package_layout() {
    [ -n "$ACTIVE_PROFILE_DIR" ] || {
        log_msg 'MHI2 WCP ERROR: active profile not resolved before verify_package_layout'
        return 1
    }
    check_manifest_pin || return 1
    for rel in \
        tools/wcp_patch \
        payload/mfi_cert \
        payload/mfi_signer \
        payload/wcp_wifi_cfg \
        "$ACTIVE_PROFILE_DIR/profile.tsv" \
        "$ACTIVE_PROFILE_DIR/btstack.wcpatch" \
        "$ACTIVE_PROFILE_DIR/smartphone_integrator.wcpatch" \
        "$ACTIVE_PROFILE_DIR/connectionmanager.wcpatch" \
        "$ACTIVE_PROFILE_DIR/libp0916_wcp_hook.so" \
        wrappers/btstack.wrapper.sh \
        wrappers/smartphone_integrator.wrapper.sh \
        wrappers/connectionmanager.wrapper.sh \
        runtime/wcp_prep_ram.sh \
        runtime/wcp_daemon.sh \
        gem/y_mhi2_wcp.esd \
        gem/status.sh \
        gem/enable.sh \
        gem/disable.sh \
        gem/export_logs.sh \
        gem/clear_pair.sh
    do
        verify_pkg_file "$rel" || return 1
    done
    return 0
}

atomic_copy_file() {
    src=$1
    dst=$2
    mode=$3
    stage="${dst}.wcp.stage"
    src_sha=$(file_sha1 "$src") || return 1
    cp "$src" "$stage" && chmod "$mode" "$stage" || {
        rm -f "$stage" 2>/dev/null
        return 1
    }
    st_sha=$(file_sha1 "$stage" || echo '')
    if [ "$st_sha" != "$src_sha" ]; then
        rm -f "$stage" 2>/dev/null
        return 1
    fi
    mv -f "$stage" "$dst" || {
        rm -f "$stage" 2>/dev/null
        return 1
    }
    dst_sha=$(file_sha1 "$dst" || echo '')
    [ "$dst_sha" = "$src_sha" ]
}

detect_install_state() {
    orig_count=0
    stock_count=0
    for name in btstack smartphone_integrator connectionmanager; do
        exp=$(stock_sha_for "$name")
        cur_p="$APP_BIN_DIR/$name"
        orig_p="$APP_BIN_DIR/$name.orig"
        if [ -r "$orig_p" ]; then
            orig_sha=$(file_sha1 "$orig_p" || echo '')
            if [ "$orig_sha" = "$exp" ]; then
                orig_count=$((orig_count + 1))
            else
                log_msg "MHI2 WCP ERROR: $orig_p SHA-1 mismatch ($orig_sha != $exp)"
                return 2
            fi
        elif [ -r "$cur_p" ]; then
            cur_sha=$(file_sha1 "$cur_p" || echo '')
            if [ "$cur_sha" = "$exp" ]; then
                stock_count=$((stock_count + 1))
            else
                log_msg "MHI2 WCP ERROR: $cur_p is neither stock ($exp) nor backed up with .orig"
                return 2
            fi
        else
            log_msg "MHI2 WCP ERROR: missing $cur_p"
            return 2
        fi
    done
    if [ "$orig_count" -eq 3 ]; then
        echo installed
    elif [ "$stock_count" -eq 3 ]; then
        echo stock
    else
        log_msg "MHI2 WCP ERROR: partial install state (orig=$orig_count stock=$stock_count)"
        return 2
    fi
}

do_status() {
    log_msg '=== MHI2 Wireless CarPlay - STATUS ==='
    st_prof_resolved=no
    if [ -r "$INSTALLED_PROFILE_FILE" ] && validate_profile_tsv "$INSTALLED_PROFILE_FILE" ""; then
        st_pid=$(tsv_get_field "$INSTALLED_PROFILE_FILE" profile_id 2>/dev/null || echo '')
        if [ -n "$st_pid" ]; then
            log_msg "Installed prof: $st_pid"
        fi
        STOCK_SHA_btstack=$(tsv_get_field "$INSTALLED_PROFILE_FILE" stock_sha_btstack 2>/dev/null || echo '')
        STOCK_SHA_smartphone_integrator=$(tsv_get_field "$INSTALLED_PROFILE_FILE" stock_sha_smartphone_integrator 2>/dev/null || echo '')
        STOCK_SHA_connectionmanager=$(tsv_get_field "$INSTALLED_PROFILE_FILE" stock_sha_connectionmanager 2>/dev/null || echo '')
        st_prof_resolved=yes
    elif resolve_active_profile >/dev/null 2>&1; then
        st_prof_resolved=yes
    fi
    if [ "$st_prof_resolved" = yes ]; then
        if state_label=$(detect_install_state); then
            log_msg "Install state : $state_label"
        else
            log_msg 'Install state : inconsistent'
        fi
    else
        st_orig_cnt=0
        for name in btstack smartphone_integrator connectionmanager; do
            [ -e "$APP_BIN_DIR/$name.orig" ] && st_orig_cnt=$((st_orig_cnt + 1))
        done
        if [ "$st_orig_cnt" -eq 3 ]; then
            log_msg 'Install state : installed (unverified profile)'
        elif [ "$st_orig_cnt" -eq 0 ]; then
            log_msg 'Install state : stock (unverified profile)'
        else
            log_msg 'Install state : inconsistent'
        fi
    fi
    for name in btstack smartphone_integrator connectionmanager; do
        cur_p="$APP_BIN_DIR/$name"
        orig_p="$APP_BIN_DIR/$name.orig"
        cur_h=$(file_sha1 "$cur_p" 2>/dev/null || echo missing)
        has_o=no
        [ -e "$orig_p" ] && has_o=yes
        log_msg "Target $name : orig=$has_o cur_sha1=$cur_h"
    done
    if [ -e "$ESD_TARGET" ]; then
        log_msg "GEM screen    : present ($ESD_TARGET)"
    else
        log_msg 'GEM screen    : absent'
    fi
    if [ -d "$APP_OWNED" ]; then
        log_msg "App owned dir : present ($APP_OWNED)"
    else
        log_msg 'App owned dir : absent'
    fi
    if [ -d "$OTA_OWNED" ]; then
        log_msg "OTA owned dir : present ($OTA_OWNED)"
    else
        log_msg 'OTA owned dir : absent'
    fi
    report_coexistence
    return 0
}

do_check() {
    log_msg '=== MHI2 Wireless CarPlay - CHECK ==='
    log_msg 'Free & Open Source (GNU GPLv3)'
    log_msg 'If you paid for this software, you were scammed.'
    log_msg 'Repo: github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay'
    resolve_active_profile || return 1
    state_label=$(detect_install_state) || return 1
    log_msg "Install state : $state_label"
    if [ -e "$APP_OWNED/.prev" ] || [ -e "$APP_LEGACY/.prev" ]; then
        log_msg 'MHI2 WCP ERROR: previous rollback snapshot exists, preserving it for recovery.'
        return 1
    fi
    verify_package_layout || return 1
    log_msg 'Package files : PASS'
    [ -d "$ENGDEFS_DIR" ] || { log_msg "MHI2 WCP ERROR: missing $ENGDEFS_DIR"; return 1; }
    report_coexistence
    log_msg 'MHI2 WCP CHECK: PASS'
    return 0
}

rollback_install() {
    rollback_armed=no
    rb_err=0
    log_msg 'MHI2 WCP WARN: installation interrupted or failed, starting automatic rollback ...'
    if [ "${install_is_upgrade:-no}" = no ]; then
        for name in connectionmanager smartphone_integrator btstack; do
            exp=$(stock_sha_for "$name")
            cur_p="$APP_BIN_DIR/$name"
            orig_p="$APP_BIN_DIR/$name.orig"
            if [ -r "$orig_p" ] && [ "$(file_sha1 "$orig_p" 2>/dev/null || echo '')" = "$exp" ]; then
                atomic_copy_file "$orig_p" "$cur_p" 755 && rm -f "$orig_p" 2>/dev/null || :
            fi
            rm -f "$cur_p.orig.stage" "$cur_p.wcp.stage" 2>/dev/null || :
        done
        rm -f "$ESD_TARGET" "$ESD_TARGET.wcp.stage" 2>/dev/null || :
        rm -f "$INSTALLED_PROFILE_FILE" "$INSTALLED_PROFILE_FILE.wcp.stage" 2>/dev/null || :
        safe_rm_owned_dir "$APP_OWNED" || :
        if [ "${ota_owned_existed_before:-yes}" = no ]; then
            safe_rm_owned_dir "$OTA_OWNED" || :
        fi
    else
        safe_rm_owned_dir "$APP_OWNED/.stage" || :
        for name in connectionmanager smartphone_integrator btstack; do
            rm -f "$APP_BIN_DIR/$name.wcp.stage" 2>/dev/null || :
        done
        if [ -d "$APP_OWNED/.prev" ]; then
            if [ -d "$APP_OWNED/.prev/wrappers" ]; then
                for name in connectionmanager smartphone_integrator btstack; do
                    if [ -r "$APP_OWNED/.prev/wrappers/$name" ]; then
                        if [ "${WCP_TEST_ROLLBACK_FAIL:-}" = wrap_si ] && [ "$name" = smartphone_integrator ]; then
                            rb_err=1
                        else
                            atomic_copy_file "$APP_OWNED/.prev/wrappers/$name" "$APP_BIN_DIR/$name" 755 || rb_err=1
                        fi
                    fi
                done
            fi
            if [ -r "$APP_OWNED/.prev/esd/y_mhi2_wcp.esd" ]; then
                atomic_copy_file "$APP_OWNED/.prev/esd/y_mhi2_wcp.esd" "$ESD_TARGET" 644 || rb_err=1
            elif [ -e "$APP_OWNED/.prev/esd/no_esd" ]; then
                rm -f "$ESD_TARGET" 2>/dev/null || rb_err=1
            fi
            if [ -r "$APP_OWNED/.prev/ota/installed_profile.tsv" ]; then
                ensure_ota_rw
                ensure_dir "$OTA_OWNED" || :
                atomic_copy_file "$APP_OWNED/.prev/ota/installed_profile.tsv" "$INSTALLED_PROFILE_FILE" 644 || rb_err=1
            elif [ -e "$APP_OWNED/.prev/ota/no_installed_profile" ]; then
                ensure_ota_rw
                rm -f "$INSTALLED_PROFILE_FILE" "$INSTALLED_PROFILE_FILE.wcp.stage" 2>/dev/null || rb_err=1
            fi
            if [ "${app_owned_existed_before:-yes}" = yes ] && [ ! -e "$APP_OWNED/.prev/new_app_owned" ]; then
                for d in bin lib conf gem; do
                    if [ -d "$APP_OWNED/.prev/$d" ]; then
                        safe_rm_owned_dir "$APP_OWNED/$d" || rb_err=1
                        mv -f "$APP_OWNED/.prev/$d" "$APP_OWNED/$d" 2>/dev/null || rb_err=1
                    fi
                done
                for sf in wcp_prep_ram.sh wcp_daemon.sh; do
                    if [ -r "$APP_OWNED/.prev/$sf" ]; then
                        mv -f "$APP_OWNED/.prev/$sf" "$APP_OWNED/$sf" 2>/dev/null || rb_err=1
                    fi
                done
            fi
            if [ "$rb_err" -eq 0 ]; then
                if [ "${app_owned_existed_before:-yes}" = no ] || [ -e "$APP_OWNED/.prev/new_app_owned" ]; then
                    safe_rm_owned_dir "$APP_OWNED" || rb_err=1
                else
                    safe_rm_owned_dir "$APP_OWNED/.prev" || rb_err=1
                fi
            fi
        elif [ "${app_owned_existed_before:-yes}" = no ]; then
            safe_rm_owned_dir "$APP_OWNED" || rb_err=1
        fi
        if [ "${ota_owned_existed_before:-yes}" = no ] && [ "$rb_err" -eq 0 ]; then
            safe_rm_owned_dir "$OTA_OWNED" || :
        fi
        rm -f "$ESD_TARGET.wcp.stage" "$INSTALLED_PROFILE_FILE.wcp.stage" 2>/dev/null || :
    fi
    restore_app_mount
    if [ "$rb_err" -ne 0 ]; then
        log_msg 'MHI2 WCP ROLLBACK: INCOMPLETE (preserved .prev for recovery).'
    else
        log_msg 'MHI2 WCP ROLLBACK: completed.'
    fi
}

migrate_legacy_ota() {
    ensure_ota_rw
    ensure_dir "$OTA_OWNED" "$OTA_OWNED/pair" "$OTA_OWNED/conf" || return 1
    migrated=no
    if [ -d "$OTA_LEGACY" ]; then
        if [ "${WCP_TEST_FAIL_AT:-}" = ota_migrate ]; then
            log_msg 'MHI2 WCP TEST INJECTED FAIL: ota_migrate'
            return 1
        fi
        if [ -s "$OTA_LEGACY/pair/pairing_id.txt" ] && [ ! -s "$OTA_OWNED/pair/pairing_id.txt" ]; then
            atomic_copy_file "$OTA_LEGACY/pair/pairing_id.txt" "$OTA_OWNED/pair/pairing_id.txt" 600 || return 1
            migrated=yes
        fi
        for id_cand in "$OTA_LEGACY/pair/identity.v1" "$OTA_LEGACY/pair/IDENTITY.V1"; do
            if [ -f "$id_cand" ] && [ -s "$id_cand" ] && [ ! -s "$OTA_OWNED/pair/identity.v1" ]; then
                atomic_copy_file "$id_cand" "$OTA_OWNED/pair/identity.v1" 600 || return 1
                migrated=yes
                break
            fi
        done
        for pf in "$OTA_LEGACY/pair"/peer-* "$OTA_LEGACY/pair"/PEER-*; do
            [ -f "$pf" ] && [ -s "$pf" ] || continue
            pbn=${pf##*/}
            case "$pbn" in *.tmp|*.TMP) continue ;; esac
            lbn=$(echo "$pbn" | awk '{print tolower($0)}')
            [ -n "$lbn" ] || lbn=$pbn
            if [ ! -s "$OTA_OWNED/pair/$lbn" ]; then
                atomic_copy_file "$pf" "$OTA_OWNED/pair/$lbn" 600 || return 1
                migrated=yes
            fi
        done
        for lp_cand in "$OTA_LEGACY/pair/last_bt_peer.bin" "$OTA_LEGACY/pair/LAST_BT_PEER.BIN"; do
            if [ -f "$lp_cand" ] && [ -s "$lp_cand" ] && [ ! -s "$OTA_OWNED/pair/last_bt_peer.bin" ]; then
                atomic_copy_file "$lp_cand" "$OTA_OWNED/pair/last_bt_peer.bin" 600 || return 1
                migrated=yes
                break
            fi
        done
        if [ -s "$OTA_LEGACY/conf/wifi_pass.txt" ] && [ ! -s "$OTA_OWNED/conf/wifi_pass.txt" ]; then
            atomic_copy_file "$OTA_LEGACY/conf/wifi_pass.txt" "$OTA_OWNED/conf/wifi_pass.txt" 600 || return 1
            migrated=yes
        fi
        if [ -e "$OTA_LEGACY/disabled" ] && [ ! -e "$OTA_OWNED/disabled" ]; then
            atomic_copy_file "$OTA_LEGACY/disabled" "$OTA_OWNED/disabled" 644 || return 1
            migrated=yes
        fi
    fi
    if [ -e "$APP_LEGACY/disabled" ] && [ ! -e "$OTA_OWNED/disabled" ]; then
        atomic_copy_file "$APP_LEGACY/disabled" "$OTA_OWNED/disabled" 644 || return 1
        migrated=yes
    fi
    if [ "$migrated" = yes ]; then
        sync >/dev/null 2>&1 || :
        log_msg 'Migrated legacy OTA data (/mnt/ota/p0916_wcp -> /mnt/ota/mhi2_wcp)'
    fi
    return 0
}

import_sd_data_once() {
    ensure_ota_rw
    ensure_dir "$OTA_OWNED" "$OTA_OWNED/pair" "$OTA_OWNED/conf" || return 1
    sd_pair_dir=
    if [ -n "$sd_dir" ]; then
        if [ -d "$sd_dir/MHI2_WCP_PAIR" ]; then
            sd_pair_dir="$sd_dir/MHI2_WCP_PAIR"
        elif [ -d "$sd_dir/P0916_WCP_PAIR" ]; then
            sd_pair_dir="$sd_dir/P0916_WCP_PAIR"
        fi
    fi
    if [ -n "$sd_pair_dir" ] && [ ! -s "$OTA_OWNED/pair/pairing_id.txt" ]; then
        if [ -s "$sd_pair_dir/pairing_id.txt" ]; then
            atomic_copy_file "$sd_pair_dir/pairing_id.txt" "$OTA_OWNED/pair/pairing_id.txt" 600 || return 1
        fi
        for id_cand in "$sd_pair_dir/identity.v1" "$sd_pair_dir/IDENTITY.V1"; do
            if [ -f "$id_cand" ] && [ -s "$id_cand" ]; then
                atomic_copy_file "$id_cand" "$OTA_OWNED/pair/identity.v1" 600 || return 1
                break
            fi
        done
        for pf in "$sd_pair_dir"/peer-* "$sd_pair_dir"/PEER-*; do
            [ -f "$pf" ] && [ -s "$pf" ] || continue
            pbn=${pf##*/}
            case "$pbn" in *.tmp|*.TMP) continue ;; esac
            lbn=$(echo "$pbn" | awk '{print tolower($0)}')
            [ -n "$lbn" ] || lbn=$pbn
            atomic_copy_file "$pf" "$OTA_OWNED/pair/$lbn" 600 || return 1
        done
        log_msg 'Imported SD pairing files into /mnt/ota/mhi2_wcp/pair/'
    fi
    sd_pass_file=
    if [ -n "$sd_dir" ]; then
        for pf_cand in "$sd_dir/MHI2_WCP_WIFI_PASS.TXT" "$sd_dir/P0916_WIFI_PASS.TXT"; do
            if [ -r "$pf_cand" ] && [ -s "$pf_cand" ]; then
                sd_pass_file=$pf_cand
                break
            fi
        done
    fi
    if [ -n "$sd_pass_file" ] && [ ! -s "$OTA_OWNED/conf/wifi_pass.txt" ]; then
        atomic_copy_file "$sd_pass_file" "$OTA_OWNED/conf/wifi_pass.txt" 600 || return 1
        log_msg 'Imported Wi-Fi password into /mnt/ota/mhi2_wcp/conf/wifi_pass.txt'
    fi
    return 0
}

record_core_baseline() {
    ensure_ota_rw
    ensure_dir "$OTA_OWNED" || return 0
    core_dir="${WCP_ROOT}/mnt/ota/system/core"
    base_tmp="$OTA_OWNED/core_baseline.txt.tmp"
    base_dst="$OTA_OWNED/core_baseline.txt"
    rm -f "$base_tmp" 2>/dev/null || :
    : > "$base_tmp" 2>/dev/null || return 0
    if [ -d "$core_dir" ]; then
        for cf in "$core_dir"/*; do
            if [ -f "$cf" ]; then
                echo "${cf##*/}" >> "$base_tmp" 2>/dev/null || :
            elif [ -d "$cf" ]; then
                sub=${cf##*/}
                case "$sub" in
                    ''|*[!0-9]*) continue ;;
                esac
                for scf in "$cf"/*; do
                    [ -f "$scf" ] || continue
                    echo "$sub/${scf##*/}" >> "$base_tmp" 2>/dev/null || :
                done
            fi
        done
    fi
    chmod 644 "$base_tmp" 2>/dev/null || :
    mv -f "$base_tmp" "$base_dst" 2>/dev/null || rm -f "$base_tmp" 2>/dev/null || :
    sync >/dev/null 2>&1 || :
    log_msg "Core baseline : recorded ($base_dst)"
    return 0
}

do_install() {
    log_msg '=== MHI2 Wireless CarPlay - INSTALL ==='
    do_check || return 1
    cur_state=$(detect_install_state) || return 1
    if [ -e "$APP_OWNED/.prev" ] || [ -e "$APP_LEGACY/.prev" ]; then
        log_msg 'MHI2 WCP ERROR: previous rollback snapshot exists, preserving it for recovery.'
        return 1
    fi
    app_owned_existed_before=no
    [ -d "$APP_OWNED" ] && app_owned_existed_before=yes
    ota_owned_existed_before=no
    [ -d "$OTA_OWNED" ] && ota_owned_existed_before=yes

    install_is_upgrade=no
    if [ "$cur_state" = installed ]; then
        install_is_upgrade=yes
        log_msg 'Mode          : in-place upgrade (preserving .orig & /mnt/ota/mhi2_wcp/pair)'
    else
        log_msg 'Mode          : fresh install'
    fi

    # Pre-install stock backup to SD card
    if [ "$install_is_upgrade" = no ] && [ -n "$sd_dir" ] && [ -d "$sd_dir" ]; then
        bak_dir="$sd_dir/MHI2_WCP_BACKUP/stock"
        if [ ! -d "$bak_dir" ]; then
            ensure_dir "$sd_dir/MHI2_WCP_BACKUP" "$bak_dir" || {
                [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
                ensure_dir "$sd_dir/MHI2_WCP_BACKUP" "$bak_dir" || { log_msg 'MHI2 WCP ERROR: cannot create SD stock backup dir.'; return 1; }
            }
        fi
        for name in btstack smartphone_integrator connectionmanager; do
            exp=$(stock_sha_for "$name")
            if [ ! -r "$bak_dir/$name" ] || [ "$(file_sha1 "$bak_dir/$name" 2>/dev/null || echo '')" != "$exp" ]; then
                atomic_copy_file "$APP_BIN_DIR/$name" "$bak_dir/$name" 644 || {
                    log_msg "MHI2 WCP ERROR: failed to save SD stock backup for $name"
                    return 1
                }
            fi
        done
        log_msg "SD stock backup : verified ($bak_dir)"
    fi

    ensure_app_rw || return 1
    rollback_armed=yes
    trap 'if [ "${rollback_armed:-no}" = yes ]; then rollback_install; fi; release_lock' 0 1 2 15

    ensure_dir "$APP_OWNED" || return 1
    safe_rm_owned_dir "$APP_OWNED/.stage" || return 1
    ensure_dir "$APP_OWNED/.stage" "$APP_OWNED/.stage/bin" "$APP_OWNED/.stage/lib" "$APP_OWNED/.stage/conf" "$APP_OWNED/.stage/gem" || return 1

    prepare_binaries "$APP_OWNED/.stage/bin" "$APP_OWNED/.stage/lib" || return 1
    if [ "${WCP_TEST_FAIL_AT:-}" = stage_payload ]; then
        log_msg 'MHI2 WCP TEST INJECTED FAIL: stage_payload'
        return 1
    fi

    [ -r "$pkg_dir/manifest.txt" ] && [ -s "$pkg_dir/manifest.txt" ] || return 1
    atomic_copy_file "$pkg_dir/manifest.txt" "$APP_OWNED/.stage/conf/manifest.installed" 644 || return 1

    atomic_copy_file "$pkg_dir/runtime/wcp_prep_ram.sh" "$APP_OWNED/.stage/wcp_prep_ram.sh" 755 || return 1
    atomic_copy_file "$pkg_dir/runtime/wcp_daemon.sh" "$APP_OWNED/.stage/wcp_daemon.sh" 755 || return 1
    for gname in status.sh enable.sh disable.sh export_logs.sh clear_pair.sh; do
        atomic_copy_file "$pkg_dir/gem/$gname" "$APP_OWNED/.stage/gem/$gname" 755 || return 1
    done

    # Snapshot existing APP_OWNED, wrappers, ESD & installed_profile for upgrade rollback safety, then promote .stage
    if [ "$install_is_upgrade" = yes ]; then
        safe_rm_owned_dir "$APP_OWNED/.prev" || return 1
        ensure_dir "$APP_OWNED/.prev" "$APP_OWNED/.prev/wrappers" "$APP_OWNED/.prev/esd" "$APP_OWNED/.prev/ota" || return 1
        if [ "$app_owned_existed_before" = no ]; then
            : > "$APP_OWNED/.prev/new_app_owned" || return 1
        fi
        if [ -r "$INSTALLED_PROFILE_FILE" ]; then
            atomic_copy_file "$INSTALLED_PROFILE_FILE" "$APP_OWNED/.prev/ota/installed_profile.tsv" 644 || return 1
        else
            : > "$APP_OWNED/.prev/ota/no_installed_profile" || return 1
        fi
        if [ "${WCP_TEST_FAIL_AT:-}" = prev_wrap ]; then
            log_msg 'MHI2 WCP FAIL: injected upgrade snapshot failure (prev_wrap).'
            return 1
        fi
        for name in btstack smartphone_integrator connectionmanager; do
            if [ -r "$APP_BIN_DIR/$name" ]; then
                atomic_copy_file "$APP_BIN_DIR/$name" "$APP_OWNED/.prev/wrappers/$name" 755 || return 1
            fi
        done
        if [ -r "$ESD_TARGET" ]; then
            atomic_copy_file "$ESD_TARGET" "$APP_OWNED/.prev/esd/y_mhi2_wcp.esd" 644 || return 1
        else
            : > "$APP_OWNED/.prev/esd/no_esd" || return 1
        fi
        if [ "$app_owned_existed_before" = yes ]; then
            for d in bin lib conf gem; do
                if [ -d "$APP_OWNED/$d" ]; then
                    mv -f "$APP_OWNED/$d" "$APP_OWNED/.prev/$d" || return 1
                fi
            done
            for sf in wcp_prep_ram.sh wcp_daemon.sh; do
                if [ -r "$APP_OWNED/$sf" ]; then
                    mv -f "$APP_OWNED/$sf" "$APP_OWNED/.prev/$sf" || return 1
                fi
            done
        fi
    fi

    for d in bin lib conf gem; do
        mv -f "$APP_OWNED/.stage/$d" "$APP_OWNED/$d" || return 1
    done
    for sf in wcp_prep_ram.sh wcp_daemon.sh; do
        mv -f "$APP_OWNED/.stage/$sf" "$APP_OWNED/$sf" || return 1
    done
    safe_rm_owned_dir "$APP_OWNED/.stage" || return 1

    # Install GEM screen (.esd; sorted before z_Launcher-sda0.esd so cardless GEM sees it)
    atomic_copy_file "$pkg_dir/gem/y_mhi2_wcp.esd" "$ESD_TARGET" 644 || return 1
    if [ "${WCP_TEST_FAIL_AT:-}" = esd ]; then
        log_msg 'MHI2 WCP TEST INJECTED FAIL: esd'
        return 1
    fi

    # Install 3 minimal business wrappers (never overwrite existing .orig on upgrade)
    for name in btstack smartphone_integrator connectionmanager; do
        exp=$(stock_sha_for "$name")
        cur_p="$APP_BIN_DIR/$name"
        orig_p="$APP_BIN_DIR/$name.orig"
        wrap_src="$pkg_dir/wrappers/$name.wrapper.sh"
        if [ "$install_is_upgrade" = no ]; then
            atomic_copy_file "$cur_p" "$orig_p.orig.stage" 755 || return 1
            [ "$(file_sha1 "$orig_p.orig.stage" 2>/dev/null || echo '')" = "$exp" ] || {
                rm -f "$orig_p.orig.stage" 2>/dev/null
                return 1
            }
            mv -f "$orig_p.orig.stage" "$orig_p" || return 1
            [ "$(file_sha1 "$orig_p" 2>/dev/null || echo '')" = "$exp" ] || return 1
        fi
        atomic_copy_file "$wrap_src" "$cur_p" 755 || return 1
        if [ "$name" = btstack ] && [ "${WCP_TEST_FAIL_AT:-}" = wrap_bt ]; then
            log_msg 'MHI2 WCP TEST INJECTED FAIL: wrap_bt'
            return 1
        fi
        if [ "$name" = smartphone_integrator ] && [ "${WCP_TEST_FAIL_AT:-}" = wrap_si ]; then
            log_msg 'MHI2 WCP TEST INJECTED FAIL: wrap_si'
            return 1
        fi
        if [ "$name" = connectionmanager ] && [ "${WCP_TEST_FAIL_AT:-}" = wrap_cm ]; then
            log_msg 'MHI2 WCP TEST INJECTED FAIL: wrap_cm'
            return 1
        fi
    done

    migrate_legacy_ota || return 1
    import_sd_data_once || return 1
    record_core_baseline
    ensure_ota_rw
    ensure_dir "$OTA_OWNED" || return 1
    atomic_copy_file "$pkg_dir/$ACTIVE_PROFILE_DIR/profile.tsv" "$INSTALLED_PROFILE_FILE" 644 || return 1
    log_msg "Profile record: $INSTALLED_PROFILE_FILE ($ACTIVE_PROFILE_ID)"
    if [ "${WCP_TEST_FAIL_AT:-}" = after_inst_profile ]; then
        log_msg 'MHI2 WCP TEST INJECTED FAIL: after_inst_profile'
        return 1
    fi

    if [ "$install_is_upgrade" = yes ]; then
        safe_rm_owned_dir "$APP_OWNED/.prev" || :
    fi
    rm -f "$ESD_LEGACY_Y" "$ESD_LEGACY_Y.wcp.stage" "$ESD_LEGACY_Z" "$ESD_LEGACY_Z.wcp.stage" 2>/dev/null || :
    safe_rm_owned_dir "$APP_LEGACY" || :
    if [ -d "$OTA_LEGACY" ] && [ -d "$OTA_OWNED" ]; then
        ota_ok=yes
        if [ -s "$OTA_LEGACY/pair/pairing_id.txt" ] && [ ! -s "$OTA_OWNED/pair/pairing_id.txt" ]; then
            ota_ok=no
        fi
        if [ -e "$OTA_LEGACY/disabled" ] && [ ! -e "$OTA_OWNED/disabled" ]; then
            ota_ok=no
        fi
        if [ "$ota_ok" = yes ]; then
            sync >/dev/null 2>&1 || :
            safe_rm_owned_dir "$OTA_LEGACY" || :
        fi
    fi
    rollback_armed=no
    restore_app_mount
    log_msg 'MHI2 WCP INSTALL: PASS (reboot MMI to start Wireless CarPlay).'
    return 0
}

do_restore() {
    log_msg '=== MHI2 Wireless CarPlay - RESTORE ==='
    resolve_restore_profile || return 1
    ensure_app_rw || return 1
    trap 'restore_app_mount; release_lock' 0 1 2 15

    # Restore the three original programs in reverse order and verify their SHA-1 hashes.
    for name in connectionmanager smartphone_integrator btstack; do
        exp=$(stock_sha_for "$name")
        cur_p="$APP_BIN_DIR/$name"
        orig_p="$APP_BIN_DIR/$name.orig"
        src_p=
        if [ -r "$orig_p" ] && [ "$(file_sha1 "$orig_p" 2>/dev/null || echo '')" = "$exp" ]; then
            src_p=$orig_p
        elif [ -n "$sd_dir" ] && [ -r "$sd_dir/MHI2_WCP_BACKUP/stock/$name" ] && \
             [ "$(file_sha1 "$sd_dir/MHI2_WCP_BACKUP/stock/$name" 2>/dev/null || echo '')" = "$exp" ]; then
            src_p="$sd_dir/MHI2_WCP_BACKUP/stock/$name"
        elif [ -n "$sd_dir" ] && [ -r "$sd_dir/P0916_WCP_BACKUP/stock/$name" ] && \
             [ "$(file_sha1 "$sd_dir/P0916_WCP_BACKUP/stock/$name" 2>/dev/null || echo '')" = "$exp" ]; then
            src_p="$sd_dir/P0916_WCP_BACKUP/stock/$name"
        elif [ -r "$cur_p" ] && [ "$(file_sha1 "$cur_p" 2>/dev/null || echo '')" = "$exp" ]; then
            rm -f "$orig_p" "$cur_p.orig.stage" "$cur_p.wcp.stage" "$cur_p.restore.stage" 2>/dev/null || :
            log_msg "Restored $name : already stock sha1=$exp"
            continue
        else
            log_msg "MHI2 WCP ERROR: no SHA-1 verified stock backup found for $name ($exp)"
            return 1
        fi

        stage_p="$cur_p.restore.stage"
        cp "$src_p" "$stage_p" && chmod 755 "$stage_p" || {
            rm -f "$stage_p" 2>/dev/null
            log_msg "MHI2 WCP ERROR: failed staging restore for $name"
            return 1
        }
        if [ "$(file_sha1 "$stage_p" 2>/dev/null || echo '')" != "$exp" ]; then
            rm -f "$stage_p" 2>/dev/null
            log_msg "MHI2 WCP ERROR: staged restore SHA-1 mismatch for $name"
            return 1
        fi
        mv -f "$stage_p" "$cur_p" || {
            rm -f "$stage_p" 2>/dev/null
            log_msg "MHI2 WCP ERROR: atomic mv restore failed for $name"
            return 1
        }
        if [ "$(file_sha1 "$cur_p" 2>/dev/null || echo '')" != "$exp" ]; then
            log_msg "MHI2 WCP ERROR: final SHA-1 verification failed for $name"
            return 1
        fi
        rm -f "$orig_p" "$cur_p.orig.stage" "$cur_p.wcp.stage" 2>/dev/null || :
        log_msg "Restored $name : PASS sha1=$exp (.orig removed)"
    done

    # Remove the GEM screens (new and legacy).
    rm -f "$ESD_TARGET" "$ESD_TARGET.wcp.stage" \
          "$ESD_LEGACY_Y" "$ESD_LEGACY_Y.wcp.stage" \
          "$ESD_LEGACY_Z" "$ESD_LEGACY_Z.wcp.stage" 2>/dev/null || :
    log_msg 'Removed GEM screen (.esd)'

    # Stop the daemon and signer, clear RAM files, restore PF and remove the uap0 IE.
    saved_ie_slot=
    if [ -r "$RAM_DIR/wifi_ie.slot" ]; then
        saved_ie_slot=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ { print $1; exit }' "$RAM_DIR/wifi_ie.slot" 2>/dev/null)
    fi

    if [ -d "$RAM_DIR" ]; then
        : > "$RAM_DIR/daemon.stop" 2>/dev/null || :
        : > "$RAM_DIR/signer.stop" 2>/dev/null || :
        if [ -r "$RAM_DIR/daemon.pid" ]; then
            dpid=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$RAM_DIR/daemon.pid" 2>/dev/null)
            if [ -n "$dpid" ]; then
                w=0
                while kill -0 "$dpid" 2>/dev/null && [ "$w" -lt 4 ]; do
                    sleep 1 || break
                    w=$((w + 1))
                done
                kill "$dpid" 2>/dev/null || :
            fi
        fi
        if [ -r "$RAM_DIR/signer.pid" ]; then
            spid=$(awk 'NR == 1 && $1 ~ /^[0-9]+$/ {print $1}' "$RAM_DIR/signer.pid" 2>/dev/null)
            [ -n "$spid" ] && kill "$spid" 2>/dev/null || :
        fi
        safe_rm_owned_dir "$RAM_DIR" || :
    fi
    safe_rm_owned_dir "${WCP_ROOT}/ramdisk/p0916-wcp-prep.lock" || :
    rm -f "${WCP_ROOT}/ramdisk/p0916-wcp-prep.lock.pid" 2>/dev/null || :

    uaputl_bin="${WCP_ROOT}/mnt/app/armle/sbin/uaputl"
    [ -x "$uaputl_bin" ] || uaputl_bin=$(command -v uaputl 2>/dev/null || echo '')
    if [ -x "$uaputl_bin" ]; then
        if [ -n "$saved_ie_slot" ]; then
            "$uaputl_bin" -i uap0 sys_cfg_custom_ie "$saved_ie_slot" 0 >/dev/null 2>&1 || :
        else
            for clear_s in $("$uaputl_bin" -i uap0 sys_cfg_custom_ie 2>&1 | awk '
                BEGIN { cur_idx = -1 }
                function check_slot() {
                    if (cur_idx >= 0 && cur_mask == "0x12a" && cur_len == 26 &&
                        substr(cur_hex, 1, 20) == "dd1800a0400000028022") {
                        print cur_idx
                    }
                }
                {
                    sub(/\r$/, "")
                    if ($0 ~ /^Index \[[0-9]+\]/) {
                        check_slot()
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
                END { check_slot() }' 2>/dev/null); do
                "$uaputl_bin" -i uap0 sys_cfg_custom_ie "$clear_s" 0 >/dev/null 2>&1 || :
            done
        fi
    fi
    for pf_name in pf.conf pf.ecm0.conf pf.mlan0.conf pf.ppp0.conf; do
        pf_tmp_p="${WCP_ROOT}/tmp/$pf_name"
        pf_etc_p="${WCP_ROOT}/etc/$pf_name"
        if [ -e "$pf_tmp_p" ] && [ -r "$pf_etc_p" ]; then
            pf_rest_stage="$pf_tmp_p.restore.$$"
            if cp "$pf_etc_p" "$pf_rest_stage" 2>/dev/null && chmod 644 "$pf_rest_stage" 2>/dev/null && mv -f "$pf_rest_stage" "$pf_tmp_p" 2>/dev/null; then
                :
            else
                rm -f "$pf_rest_stage" 2>/dev/null || :
            fi
        fi
    done
    pfctl_bin="${WCP_ROOT}/mnt/app/armle/sbin/pfctl"
    [ -x "$pfctl_bin" ] || pfctl_bin=$(command -v pfctl 2>/dev/null || echo '')
    if [ -x "$pfctl_bin" ] && [ -r "${WCP_ROOT}/etc/pf.conf" ]; then
        "$pfctl_bin" -f "${WCP_ROOT}/etc/pf.conf" >/dev/null 2>&1 || :
    fi

    # Remove the application, profile record, and pairing directories (new and legacy).
    ensure_ota_rw
    rm -f "$INSTALLED_PROFILE_FILE" "$INSTALLED_PROFILE_FILE.wcp.stage" 2>/dev/null || :
    safe_rm_owned_dir "$APP_OWNED" || return 1
    safe_rm_owned_dir "$APP_LEGACY" || return 1
    safe_rm_owned_dir "$OTA_OWNED" || return 1
    safe_rm_owned_dir "$OTA_LEGACY" || return 1

    # Sync and restore the initial /mnt/app mount mode.
    restore_app_mount
    log_msg 'MHI2 WCP RESTORE: PASS (stock programs restored, reboot MMI).'
    return 0
}

do_dump() {
    [ -n "$sd_dir" ] && [ -d "$sd_dir" ] || {
        echo 'MHI2 WCP ERROR: SD card directory not found for DUMP.'
        return 1
    }
    diag_dir="$sd_dir/MHI2_WCP_DIAG"
    if [ ! -d "$diag_dir" ]; then
        ensure_dir "$diag_dir" || {
            [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
            ensure_dir "$diag_dir" || {
                echo 'MHI2 WCP ERROR: cannot create MHI2_WCP_DIAG on SD card.'
                return 1
            }
        }
    fi
    dump_name=
    dump_file=
    dump_part=
    idx=1
    while [ "$idx" -le 99 ]; do
        case "$idx" in ?) n="0$idx" ;; *) n=$idx ;; esac
        if [ ! -e "$diag_dir/wcp-ram-dump-$n.txt" ] && [ ! -e "$diag_dir/wcp-ram-dump-$n.part" ]; then
            dump_name="wcp-ram-dump-$n.txt"
            dump_file="$diag_dir/$dump_name"
            dump_part="$diag_dir/wcp-ram-dump-$n.part"
            if ! (set -C; : > "$dump_part") 2>/dev/null; then
                [ "$sd_dir" = "${WCP_ROOT}/fs/sda0" ] && mount -uw /fs/sda0 2>/dev/null
                (set -C; : > "$dump_part") 2>/dev/null || {
                    echo 'MHI2 WCP ERROR: cannot write dump file on SD card.'
                    return 1
                }
            fi
            break
        fi
        idx=$((idx + 1))
    done
    [ -n "$dump_file" ] || {
        echo 'MHI2 WCP ERROR: 99 wcp-ram-dump slots used.'
        return 1
    }

    report_presence_size() {
        lbl=$1
        pth=$2
        if [ -e "$pth" ]; then
            sz=$(wc -c < "$pth" 2>/dev/null | awk '{print $1}')
            echo "$lbl=present size=${sz:-unknown}"
        else
            echo "$lbl=absent"
        fi
    }

    {
        echo "MHI2_WCP_RAM_DUMP file=$dump_name"
        echo "=== MHI2 Wireless CarPlay - Emergency RAM Dump ==="
        echo
        echo '[Section 1: Overview & Ramdisk]'
        df -k "${WCP_ROOT}/ramdisk" 2>&1 || :
        ls -la "$RAM_DIR" 2>&1 || :
        ls -ld "$APP_OWNED" "$OTA_OWNED" "$OTA_OWNED/pair" "$ESD_TARGET" 2>&1 || :
        ls -l "$APP_BIN_DIR/btstack" "$APP_BIN_DIR/smartphone_integrator" "$APP_BIN_DIR/connectionmanager" 2>&1 || :
        for pair_chk in \
            "ota_disabled:$OTA_OWNED/disabled" \
            "app_disabled:$APP_OWNED/disabled" \
            "ram_wifi_ie_slot:$RAM_DIR/wifi_ie.slot" \
            "wifi_pass:$OTA_OWNED/conf/wifi_pass.txt" \
            "pairing_id:$OTA_OWNED/pair/pairing_id.txt" \
            "last_bt_peer:$OTA_OWNED/pair/last_bt_peer.bin" \
            "ram_wifi_once:$RAM_DIR/wifi.once" \
            "ram_wifi_cfg_diag:$RAM_DIR/wifi_cfg.diag" \
            "ram_cert:$RAM_DIR/certificate.once" \
            "ram_signer_ready:$RAM_DIR/signer.ready" \
            "ram_peer_name:$RAM_DIR/auth_peer_name.txt" \
            "ram_last_bt_peer:$RAM_DIR/last_bt_peer.bin" \
            "ram_dev_mac:$RAM_DIR/wcp_dev_mac.txt" \
            "ram_bt_mac:$RAM_DIR/wcp_bt_mac.txt" \
            "ram_dnsmasq_leases:${WCP_ROOT}/ramdisk/dnsmasq.leases"
        do
            report_presence_size "${pair_chk%%:*}" "${pair_chk#*:}"
        done

        echo
        echo '[Section 2: Processes]'
        pidin -F '%a %e %n' 2>/dev/null | awk '
            $3 ~ /(^|\/)(servicemgrmibhigh|connectivity_launcher|btstack(\.orig)?|bluetooth|connectionmanager(\.orig)?|smartphone_integrator(\.orig)?|dio_manager|mfi_signer|mfi_cert|wcp_daemon|mdnsd|altscreen_render|maneuver_render)$/ {
                print
            }' || :

        echo
        echo '[Section 3: Wi-Fi & PF State]'
        uaputl_bin="${WCP_ROOT}/mnt/app/armle/sbin/uaputl"
        [ -x "$uaputl_bin" ] || uaputl_bin=$(command -v uaputl 2>/dev/null || echo '')
        if [ -x "$uaputl_bin" ]; then
            "$uaputl_bin" -i uap0 sys_cfg_bss_status 2>&1 || :
            "$uaputl_bin" -i uap0 sys_cfg_channel 2>&1 || :
            "$uaputl_bin" -i uap0 sys_cfg_custom_ie 2>&1 | awk '/Querying|^Index|^Management Subtype Mask|^IE Buffer:/ {print}' || :
            "$uaputl_bin" -i uap0 sta_list 2>&1 | awk '/Number of STA/ {print}' || :
        else
            echo 'uaputl=unavailable'
        fi
        pfctl_bin="${WCP_ROOT}/mnt/app/armle/sbin/pfctl"
        [ -x "$pfctl_bin" ] || pfctl_bin=$(command -v pfctl 2>/dev/null || echo '')
        if [ -x "$pfctl_bin" ]; then
            "$pfctl_bin" -sr 2>&1 || :
            "$pfctl_bin" -sq 2>&1 || :
        else
            echo 'pfctl=unavailable'
        fi

        echo
        echo '[Section 4: Runtime Logs]'
        for lfile in wrapper.log daemon.log certprep.log signer.log lifecycle.log si_wcp.log wcp-live.log wcp_receiver.log; do
            lp="$RAM_DIR/$lfile"
            echo "--- $lfile ---"
            if [ -r "$lp" ]; then
                if [ -s "$lp" ]; then
                    tail -n 200 "$lp" 2>&1 || cat "$lp" 2>&1 || :
                else
                    echo '(empty)'
                fi
            else
                echo '(absent)'
            fi
        done

        echo
        echo '[Section 5: System Forensics & Sanitized Sloginfo]'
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
            echo '--- sloginfo tail ---'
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
        else
            echo 'sloginfo=unavailable'
        fi
        echo 'MHI2_WCP_RAM_DUMP_END'
    } > "$dump_part"

    mv -f "$dump_part" "$dump_file" || {
        rm -f "$dump_part" 2>/dev/null || :
        echo 'MHI2 WCP ERROR: failed finalizing dump file.'
        return 1
    }
    sync >/dev/null 2>&1 || :
    echo "MHI2 WCP DUMP DONE: MHI2_WCP_DIAG/$dump_name"
    return 0
}

if [ "$action" = dump ]; then
    do_dump
    exit $?
fi

init_sd_log
acquire_lock || exit 1
trap 'release_lock' 0 1 2 15

hash_tool=$(find_sha1_tool)
if [ -z "$hash_tool" ] || [ ! -x "$hash_tool" ]; then
    log_msg 'MHI2 WCP ERROR: sha1sum unavailable (expected $sd/apps/sbin/sha1sum).'
    exit 1
fi

case "$action" in
    status) do_status ;;
    check) do_check ;;
    install) do_install ;;
    restore) do_restore ;;
esac
rc=$?
release_lock
exit "$rc"
