#include "wcp_wifi_cfg_core.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SQLITE_OK_CODE 0
#define SQLITE_ROW_CODE 100
#define SQLITE_BLOB_TYPE 4
#define SQLITE_OPEN_READONLY_FLAG 0x00000001
#define SQLITE_OPEN_NOMUTEX_FLAG 0x00008000

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

typedef int (*fn_sqlite3_open_v2)(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
typedef int (*fn_sqlite3_busy_timeout)(sqlite3 *db, int ms);
typedef int (*fn_sqlite3_prepare_v2)(sqlite3 *db, const char *zSql, int nByte,
                                     sqlite3_stmt **ppStmt, const char **pzTail);
typedef int (*fn_sqlite3_step)(sqlite3_stmt *stmt);
typedef int (*fn_sqlite3_column_type)(sqlite3_stmt *stmt, int iCol);
typedef int (*fn_sqlite3_column_bytes)(sqlite3_stmt *stmt, int iCol);
typedef const void *(*fn_sqlite3_column_blob)(sqlite3_stmt *stmt, int iCol);
typedef int (*fn_sqlite3_finalize)(sqlite3_stmt *stmt);
typedef int (*fn_sqlite3_close)(sqlite3 *db);

struct sqlite_api {
    fn_sqlite3_open_v2 open_v2;
    fn_sqlite3_busy_timeout busy_timeout;
    fn_sqlite3_prepare_v2 prepare_v2;
    fn_sqlite3_step step;
    fn_sqlite3_column_type column_type;
    fn_sqlite3_column_bytes column_bytes;
    fn_sqlite3_column_blob column_blob;
    fn_sqlite3_finalize finalize;
    fn_sqlite3_close close;
};

static int load_sqlite_api(const char *override_lib, void **out_handle, struct sqlite_api *api)
{
    const char *candidates[4];
    size_t n = 0u;
    if (override_lib != NULL && override_lib[0] != '\0') {
        candidates[n++] = override_lib;
    } else {
        candidates[n++] = "libsqlite3.so.1";
        candidates[n++] = "/mnt/app/armle/usr/lib/libsqlite3.so.1";
        candidates[n++] = "/usr/lib/libsqlite3.so.1";
    }

    void *handle = NULL;
    for (size_t i = 0u; i < n; ++i) {
        handle = dlopen(candidates[i], RTLD_LAZY);
        if (handle != NULL)
            break;
    }
    if (handle == NULL)
        return 1;

#define RESOLVE_SYM(field, symname) \
    do { \
        void *sym = dlsym(handle, (symname)); \
        if (sym == NULL) { \
            dlclose(handle); \
            return 2; \
        } \
        memcpy(&api->field, &sym, sizeof(sym)); \
    } while (0)

    RESOLVE_SYM(open_v2, "sqlite3_open_v2");
    RESOLVE_SYM(busy_timeout, "sqlite3_busy_timeout");
    RESOLVE_SYM(prepare_v2, "sqlite3_prepare_v2");
    RESOLVE_SYM(step, "sqlite3_step");
    RESOLVE_SYM(column_type, "sqlite3_column_type");
    RESOLVE_SYM(column_bytes, "sqlite3_column_bytes");
    RESOLVE_SYM(column_blob, "sqlite3_column_blob");
    RESOLVE_SYM(finalize, "sqlite3_finalize");
    RESOLVE_SYM(close, "sqlite3_close");
#undef RESOLVE_SYM

    *out_handle = handle;
    return 0;
}

static int read_small_file(const char *path, char *buf, size_t cap, size_t *out_len)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    size_t total = 0u;
    while (total + 1u < cap) {
        ssize_t r = read(fd, buf + total, cap - 1u - total);
        if (r < 0) {
            close(fd);
            wcp_wcfg_zero_mem(buf, cap);
            return 0;
        }
        if (r == 0)
            break;
        total += (size_t)r;
    }
    close(fd);
    buf[total] = '\0';
    *out_len = total;
    return total > 0u;
}

static void write_diag_file(const char *path, const char *line)
{
    if (path == NULL || path[0] == '\0' || line == NULL)
        return;
    size_t line_len = strlen(line);
    char tmp_path[512];
    int use_tmp = 0;
    if (strlen(path) + 5u < sizeof(tmp_path)) {
        snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
        use_tmp = 1;
    }
    const char *dst = use_tmp ? tmp_path : path;
    int fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return;
    size_t off = 0u;
    while (off < line_len) {
        ssize_t w = write(fd, line + off, line_len - off);
        if (w <= 0)
            break;
        off += (size_t)w;
    }
    (void)write(fd, "\n", 1u);
    close(fd);
    if (use_tmp) {
        if (rename(tmp_path, path) != 0)
            unlink(tmp_path);
    }
}

static int query_exact_row(sqlite3 *db, const struct sqlite_api *api,
                           struct wcp_sqlite_wlan_ap *out_ap)
{
    static const char sql[] =
        "SELECT d.value FROM \"persistence-data\" d "
        "JOIN \"persistence-partitions\" p ON p.id = d.partition "
        "WHERE p.name = 1062713629 AND d.key = 2 AND d.type = 2 LIMIT 1";
    sqlite3_stmt *stmt = NULL;
    if (api->prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK_CODE || stmt == NULL)
        return 0;

    int found = 0;
    if (api->step(stmt) == SQLITE_ROW_CODE) {
        int ctype = api->column_type(stmt, 0);
        int cbytes = api->column_bytes(stmt, 0);
        const void *blob = api->column_blob(stmt, 0);
        if (ctype == SQLITE_BLOB_TYPE && blob != NULL && cbytes >= 16 && cbytes <= 65536) {
            if (wcp_wcfg_parse_persistence_blob((const uint8_t *)blob, (size_t)cbytes, out_ap))
                found = 1;
        }
    }
    api->finalize(stmt);
    return found;
}

static int query_scan_rows(sqlite3 *db, const struct sqlite_api *api,
                           const char *live_ssid, size_t live_ssid_len,
                           int have_live_pmk, const uint8_t live_pmk[WCP_WCFG_PMK_LEN],
                           struct wcp_sqlite_wlan_ap *out_ap)
{
    static const char sql[] =
        "SELECT d.value FROM \"persistence-data\" d "
        "WHERE d.type = 2 AND length(d.value) >= 16 AND length(d.value) <= 65536";
    sqlite3_stmt *stmt = NULL;
    if (api->prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK_CODE || stmt == NULL)
        return 0;

    struct wcp_sqlite_wlan_ap best;
    struct wcp_sqlite_wlan_ap cand;
    wcp_wcfg_zero_mem(&best, sizeof(best));
    wcp_wcfg_zero_mem(&cand, sizeof(cand));
    int have_best = 0;
    int best_ssid_match = 0;

    while (api->step(stmt) == SQLITE_ROW_CODE) {
        int ctype = api->column_type(stmt, 0);
        int cbytes = api->column_bytes(stmt, 0);
        const void *blob = api->column_blob(stmt, 0);
        if (ctype != SQLITE_BLOB_TYPE || blob == NULL || cbytes < 16 || cbytes > 65536)
            continue;
        if (!wcp_wcfg_parse_persistence_blob((const uint8_t *)blob, (size_t)cbytes, &cand))
            continue;

        int sm = 0;
        int pm = 0;
        if (have_live_pmk && live_ssid_len > 0u) {
            if (wcp_wcfg_verify_psk(&cand, live_ssid, live_ssid_len, live_pmk, &sm, &pm)) {
                memcpy(out_ap, &cand, sizeof(*out_ap));
                have_best = 1;
                wcp_wcfg_zero_mem(&cand, sizeof(cand));
                break;
            }
        } else {
            sm = (live_ssid_len > 0u && cand.ssid_len == live_ssid_len &&
                  wcp_wcfg_ct_equal(cand.ssid, live_ssid, live_ssid_len));
        }

        if (!have_best || (sm && !best_ssid_match)) {
            memcpy(&best, &cand, sizeof(best));
            have_best = 1;
            best_ssid_match = sm;
        }
        wcp_wcfg_zero_mem(&cand, sizeof(cand));
        if (have_best && !have_live_pmk && best_ssid_match)
            break;
    }

    api->finalize(stmt);
    if (have_best && out_ap->pass_len == 0u)
        memcpy(out_ap, &best, sizeof(*out_ap));
    wcp_wcfg_zero_mem(&best, sizeof(best));
    wcp_wcfg_zero_mem(&cand, sizeof(cand));
    return have_best;
}

static int generate_uuid_v4_cli(void)
{
    uint8_t raw[16];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return 10;
    size_t total = 0u;
    unsigned tries = 0u;
    while (total < sizeof(raw) && tries < 64u) {
        ssize_t r = read(fd, raw + total, sizeof(raw) - total);
        if (r <= 0) {
            close(fd);
            wcp_wcfg_zero_mem(raw, sizeof(raw));
            return 10;
        }
        total += (size_t)r;
        ++tries;
    }
    close(fd);
    if (total != sizeof(raw)) {
        wcp_wcfg_zero_mem(raw, sizeof(raw));
        return 10;
    }
    char uuid[37];
    wcp_wcfg_format_uuid_v4(raw, uuid);
    wcp_wcfg_zero_mem(raw, sizeof(raw));
    printf("%s\n", uuid);
    fflush(stdout);
    wcp_wcfg_zero_mem(uuid, sizeof(uuid));
    return 0;
}

int main(int argc, char **argv)
{
    const char *db_path = "/mnt/persist/var/fw/persistence.sqlite";
    const char *uaputl_cfg_path = "/tmp/uaputl.cfg";
    const char *sqlite_lib = NULL;
    const char *diag_file = NULL;
    int mode_print_psk = 0;
    int mode_diag = 0;
    int mode_gen_uuid = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            db_path = argv[++i];
        } else if (strcmp(argv[i], "--uaputl-cfg") == 0 && i + 1 < argc) {
            uaputl_cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--sqlite-lib") == 0 && i + 1 < argc) {
            sqlite_lib = argv[++i];
        } else if (strcmp(argv[i], "--diag-file") == 0 && i + 1 < argc) {
            diag_file = argv[++i];
        } else if (strcmp(argv[i], "--print-psk") == 0) {
            mode_print_psk = 1;
        } else if (strcmp(argv[i], "--diag") == 0) {
            mode_diag = 1;
        } else if (strcmp(argv[i], "--gen-uuid") == 0) {
            mode_gen_uuid = 1;
        } else {
            return 9;
        }
    }
    if (mode_gen_uuid)
        return generate_uuid_v4_cli();
    if (!mode_print_psk && !mode_diag)
        mode_diag = 1;

    struct wcp_uaputl_cfg uap_cfg;
    struct wcp_sqlite_wlan_ap ap;
    wcp_wcfg_zero_mem(&uap_cfg, sizeof(uap_cfg));
    wcp_wcfg_zero_mem(&ap, sizeof(ap));

    char cfg_buf[4096];
    size_t cfg_len = 0u;
    if (read_small_file(uaputl_cfg_path, cfg_buf, sizeof(cfg_buf), &cfg_len))
        (void)wcp_wcfg_parse_uaputl_cfg(cfg_buf, cfg_len, &uap_cfg);
    wcp_wcfg_zero_mem(cfg_buf, sizeof(cfg_buf));

    const char *env_ssid = getenv("WCP_LIVE_SSID");
    int live_ssid_match = wcp_wcfg_match_live_ssid(&uap_cfg, env_ssid);

    char live_ssid[64];
    size_t live_ssid_len = 0u;
    wcp_wcfg_zero_mem(live_ssid, sizeof(live_ssid));
    if (uap_cfg.has_ssid) {
        memcpy(live_ssid, uap_cfg.ssid, uap_cfg.ssid_len + 1u);
        live_ssid_len = uap_cfg.ssid_len;
    } else if (env_ssid != NULL) {
        size_t elen = strlen(env_ssid);
        if (elen > 0u && elen <= WCP_WCFG_SSID_MAX) {
            memcpy(live_ssid, env_ssid, elen + 1u);
            live_ssid_len = elen;
        }
    }

    uint8_t live_pmk[WCP_WCFG_PMK_LEN];
    int have_live_pmk = 0;
    const char *pmk_src = "none";
    wcp_wcfg_zero_mem(live_pmk, sizeof(live_pmk));
    if (uap_cfg.has_pmk) {
        memcpy(live_pmk, uap_cfg.pmk, sizeof(live_pmk));
        have_live_pmk = 1;
        pmk_src = "cfg";
    } else {
        const char *env_pmk = getenv("WCP_LIVE_PMK");
        if (env_pmk != NULL && wcp_wcfg_parse_hex32(env_pmk, strlen(env_pmk), live_pmk)) {
            have_live_pmk = 1;
            pmk_src = "env";
        }
    }

    const char *status_str = "row_not_found";
    const char *row_src = "none";
    int rc = 4;
    int ssid_match = 0;
    int pmk_match = 0;

    void *sqlite_handle = NULL;
    struct sqlite_api sq;
    memset(&sq, 0, sizeof(sq));

    int load_rc = load_sqlite_api(sqlite_lib, &sqlite_handle, &sq);
    if (load_rc == 1) {
        status_str = "dlopen_fail";
        rc = 1;
    } else if (load_rc == 2) {
        status_str = "dlsym_fail";
        rc = 2;
    } else {
        sqlite3 *db = NULL;
        int open_rc = sq.open_v2(db_path, &db, SQLITE_OPEN_READONLY_FLAG | SQLITE_OPEN_NOMUTEX_FLAG, NULL);
        if (open_rc != SQLITE_OK_CODE || db == NULL) {
            if (db != NULL)
                sq.close(db);
            status_str = "db_open_fail";
            rc = 3;
        } else {
            sq.busy_timeout(db, 1500);
            int got_row = 0;
            if (query_exact_row(db, &sq, &ap)) {
                got_row = 1;
                row_src = "exact";
            } else if (query_scan_rows(db, &sq, live_ssid, live_ssid_len,
                                       have_live_pmk, live_pmk, &ap)) {
                got_row = 1;
                row_src = "scan";
            }
            sq.close(db);

            if (!got_row) {
                status_str = "row_not_found";
                rc = 4;
            } else if (!have_live_pmk || live_ssid_len == 0u) {
                if (live_ssid_len > 0u && ap.ssid_len == live_ssid_len &&
                    wcp_wcfg_ct_equal(ap.ssid, live_ssid, live_ssid_len)) {
                    ssid_match = 1;
                }
                status_str = "no_live_pmk";
                rc = 5;
            } else {
                int verified = wcp_wcfg_verify_psk(&ap, live_ssid, live_ssid_len,
                                                   live_pmk, &ssid_match, &pmk_match);
                if (verified) {
                    status_str = "ok";
                    rc = 0;
                } else if (!ssid_match) {
                    status_str = "ssid_mismatch";
                    rc = 7;
                } else if (!wcp_wcfg_valid_passphrase(ap.pass, ap.pass_len)) {
                    status_str = "pass_invalid";
                    rc = 6;
                } else {
                    status_str = "pmk_mismatch";
                    rc = 8;
                }
            }
        }
        dlclose(sqlite_handle);
    }

    int wlan_active = ap.has_wlan_active ? ap.wlan_active : -1;
    int ap_active = ap.has_ap_active ? ap.ap_active : -1;
    int ch = ap.has_channel ? ap.channel : (uap_cfg.has_channel ? uap_cfg.channel : -1);

    char diag_line[256];
    snprintf(diag_line, sizeof(diag_line),
             "status=%s wlan_active=%d ap_active=%d ch=%d ssid_match=%d live_ssid_match=%d psk_len=%u pmk_src=%s pmk_match=%d row_src=%s",
             status_str, wlan_active, ap_active, ch, ssid_match, live_ssid_match,
             (unsigned)ap.pass_len, pmk_src, pmk_match, row_src);

    if (diag_file != NULL)
        write_diag_file(diag_file, diag_line);

    if (mode_print_psk && rc == 0) {
        printf("%s\n", ap.pass);
        fflush(stdout);
    } else if (mode_diag && !mode_print_psk) {
        printf("%s\n", diag_line);
        fflush(stdout);
    }

    wcp_wcfg_zero_mem(&uap_cfg, sizeof(uap_cfg));
    wcp_wcfg_zero_mem(&ap, sizeof(ap));
    wcp_wcfg_zero_mem(live_ssid, sizeof(live_ssid));
    wcp_wcfg_zero_mem(live_pmk, sizeof(live_pmk));
    return rc;
}
