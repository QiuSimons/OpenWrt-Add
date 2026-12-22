// SPDX-License-Identifier: MIT
// SQLite helper for vc100-storage.
#include "sqlite3.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static sqlite3 *db;
static const char *output;

static char *readonly_uri(const char *path)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t length = strlen(path);
    char *uri;
    char *p;

    if (length > (SIZE_MAX - 14) / 3)
        return NULL;
    uri = sqlite3_malloc(length * 3 + 14);
    if (!uri)
        return NULL;
    memcpy(uri, "file:", 5);
    p = uri + 5;
    for (size_t i = 0; i < length; i++) {
        unsigned char c = (unsigned char)path[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || strchr("-._~/", c)) {
            *p++ = (char)c;
        } else {
            *p++ = '%';
            *p++ = hex[c >> 4];
            *p++ = hex[c & 15];
        }
    }
    memcpy(p, "?mode=ro", 8);
    p[8] = '\0';
    return uri;
}

static void cleanup(void)
{
    if (output) unlink(output);
}

static void fail(const char *reason)
{
    fprintf(stderr, "vc100-db: %s (sqlite %d)\n", reason, sqlite3_extended_errcode(db));
    exit(1);
}

static void exec_sql(const char *sql)
{
    if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK)
        fail("SQL operation failed");
}

static sqlite3_stmt *query(const char *sql)
{
    sqlite3_stmt *s;
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) != SQLITE_OK)
        fail("cannot prepare query");
    return s;
}

static int row(sqlite3_stmt *s)
{
    int rc = sqlite3_step(s);
    if (rc == SQLITE_ROW) return 1;
    if (rc != SQLITE_DONE || sqlite3_finalize(s) != SQLITE_OK)
        fail("query failed");
    return 0;
}

static const char *text(sqlite3_stmt *s, int i)
{
    const unsigned char *p = sqlite3_column_text(s, i);
    if (!p) fail("missing field");
    return (const char *)p;
}

static sqlite3_int64 number(const char *sql)
{
    sqlite3_stmt *s = query(sql);
    if (!row(s) || sqlite3_column_type(s, 0) != SQLITE_INTEGER)
        fail("missing integer");
    sqlite3_int64 n = sqlite3_column_int64(s, 0);
    if (row(s)) fail("multiple values");
    return n;
}

static int has_table(const char *name)
{
    sqlite3_stmt *s = query("SELECT 1 FROM src.sqlite_schema WHERE type='table' AND name=?1");
    sqlite3_bind_text(s, 1, name, -1, SQLITE_TRANSIENT);
    if (!row(s)) return 0;
    sqlite3_finalize(s);
    return 1;
}

static sqlite3_int64 validate(void)
{
    if (number("PRAGMA src.application_id") != 1094922544 ||
        number("PRAGMA src.user_version") < 1 ||
        !has_table("config_head") || !has_table("config_revision") ||
        number("SELECT count(*) FROM src.sqlite_schema WHERE type NOT IN ('table','index')") ||
        number("SELECT count(*) FROM src.sqlite_schema WHERE sql LIKE 'CREATE VIRTUAL TABLE%'"))
        fail("unsupported VC100 schema");
    if ((has_table("sample") && number("SELECT count(*) FROM pragma_table_info('sample','src') "
            "WHERE name IN ('tier','bucket','object','ts','v')") != 5) ||
        (has_table("event") && number("SELECT count(*) FROM pragma_table_info('event','src') "
            "WHERE name IN ('id','at','type','data')") != 4) ||
        (has_table("rrm_survey") && number("SELECT count(*) FROM pragma_table_info('rrm_survey','src') "
            "WHERE name IN ('id','started','finished','matrix')") != 4) ||
        (has_table("roam_scan") && number("SELECT count(*) FROM pragma_table_info('roam_scan','src') "
            "WHERE name IN ('client','ap','radio','at','rssi','connected')") != 6) ||
        (has_table("roam_log") && number("SELECT count(*) FROM pragma_table_info('roam_log','src') "
            "WHERE name IN ('id','at','until','count','client','kind','cause','result','ap',"
            "'radio','band','ssid','rssi','rssi_min','rssi_max','measured_by','compare_rssi',"
            "'to_ap','to_radio','to_band','to_rssi','gain','after_ms','detail')") != 24))
        fail("unrecognized history table");
    return number("SELECT revision FROM src.config_head JOIN src.config_revision "
                  "USING(revision) WHERE id=1 AND length(snapshot)>0");
}


static void verify(void)
{
    sqlite3_stmt *s = query("PRAGMA src.integrity_check");
    if (!row(s) || strcmp(text(s, 0), "ok") || row(s) || row(query("PRAGMA src.foreign_key_check")))
        fail("integrity check failed");
}

static int table_exists(const char *name)
{
    sqlite3_stmt *s = query("SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1");
    sqlite3_bind_text(s, 1, name, -1, SQLITE_STATIC);
    if (!row(s)) return 0;
    sqlite3_finalize(s);
    return 1;
}

static sqlite3_int64 file_bytes(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? st.st_size : 0;
}

static sqlite3_int64 database_bytes(const char *path)
{
    char *wal = sqlite3_mprintf("%s-wal", path);
    if (!wal) fail("out of memory");
    sqlite3_int64 bytes = file_bytes(path) + file_bytes(wal);
    sqlite3_free(wal);
    return bytes;
}

static void prune_history(sqlite3_int64 max_mb, const char *path)
{
    static const struct { const char *table, *column; } history[] = {
        {"sample", "ts"}, {"event", "at"}, {"rrm_survey", "started"},
        {"roam_scan", "at"}, {"roam_log", "at"}, {NULL, NULL}
    };
    sqlite3_int64 limit_bytes = max_mb * 1024 * 1024;
    sqlite3_int64 used = database_bytes(path);

    if (used > limit_bytes) {
      for (int pass = 0; used * 4 > limit_bytes * 3 && pass < 64; pass++) {
        int pass_changed = 0;
        exec_sql("BEGIN IMMEDIATE");
        for (int i = 0; history[i].table; i++) {
            const char *table = history[i].table;
            if (!table_exists(table)) continue;
            char *sql = sqlite3_mprintf(
                "DELETE FROM %w WHERE %w <= (SELECT %w FROM %w ORDER BY %w "
                "LIMIT 1 OFFSET (SELECT count(*)/10 FROM %w)) "
                "AND (SELECT count(*) FROM %w)>10",
                table, history[i].column, history[i].column, table, history[i].column, table, table);
            if (!sql) fail("out of memory");
            exec_sql(sql);
            if (sqlite3_changes(db)) pass_changed = 1;
            sqlite3_free(sql);
        }
        exec_sql("COMMIT");
        if (!pass_changed) break;
        exec_sql("VACUUM");
        used = database_bytes(path);
      }
    }
    if (used > limit_bytes) fail("business data alone exceeds database limit");
    printf("%lld %lld\n", (long long)used, (long long)limit_bytes);
}

static void schema(const char *kind, const char *prefix)
{
    sqlite3_stmt *s = query("SELECT sql FROM src.sqlite_schema WHERE type=?1 "
                            "AND name NOT GLOB 'sqlite_*' AND sql IS NOT NULL ORDER BY name");
    sqlite3_bind_text(s, 1, kind, -1, SQLITE_STATIC);
    while (row(s)) {
        const char *sql = text(s, 0), *tail;
        sqlite3_stmt *ddl;
        if ((strncmp(sql, prefix, strlen(prefix)) &&
             (strcmp(kind, "index") || strncmp(sql, "CREATE UNIQUE INDEX ", 20))) ||
            sqlite3_prepare_v2(db, sql, -1, &ddl, &tail) != SQLITE_OK || *tail || row(ddl))
            fail("unexpected schema definition");
    }
}

static void snapshot(void)
{
    schema("table", "CREATE TABLE ");
    sqlite3_stmt *s = query("SELECT name FROM src.sqlite_schema WHERE type='table' "
                            "AND name NOT GLOB 'sqlite_*' "
                            "AND name NOT IN ('sample','event','rrm_survey','roam_scan','roam_log')");
    while (row(s)) {
        const char *name = text(s, 0);
        char *sql = sqlite3_mprintf("INSERT INTO main.\"%w\" SELECT * FROM src.\"%w\"", name, name);
        if (!sql) fail("out of memory");
        exec_sql(sql);
        sqlite3_free(sql);
    }
    if (has_table("sqlite_sequence"))
        exec_sql("DELETE FROM main.sqlite_sequence; "
                 "INSERT INTO main.sqlite_sequence SELECT * FROM src.sqlite_sequence");
    schema("index", "CREATE INDEX ");
    char version[96];
    snprintf(version, sizeof version, "PRAGMA main.application_id=1094922544; "
             "PRAGMA main.user_version=%lld", (long long)number("PRAGMA src.user_version"));
    exec_sql(version);
}

// Dump save-trigger fields to a tmpfs file.
static void state(const char *path)
{
    const char *queries[] = {
        "PRAGMA src.user_version",
        "SELECT revision,snapshot FROM src.config_head JOIN src.config_revision USING(revision)",
        "SELECT id,name,scope,secret_hash,created_at FROM src.api_token ORDER BY id",
        "SELECT ap FROM src.ap_takeover ORDER BY ap",
        "SELECT model_id,hardware_id,firmware_id,descriptor FROM src.model_profile ORDER BY 1,2,3",
        "SELECT link,mld FROM src.client_link ORDER BY link",
        NULL
    };
    const char *optional[] = {NULL, NULL, "api_token", "ap_takeover", "model_profile", "client_link"};
    FILE *f = fopen(path, "wbx");
    if (!f) fail("cannot create state file");
    for (int i = 0; queries[i]; i++) {
        if (optional[i] && !has_table(optional[i])) continue;
        sqlite3_stmt *s = query(queries[i]);
        while (row(s)) {
            fputc(i, f);
            for (int j = 0; j < sqlite3_column_count(s); j++) {
                const void *p = sqlite3_column_blob(s, j);
                int n = sqlite3_column_bytes(s, j);
                if (!p && sqlite3_errcode(db) == SQLITE_NOMEM) fail("out of memory");
                fwrite(&n, sizeof n, 1, f);
                if (n) fwrite(p, 1, n, f);
            }
        }
    }
    if (ferror(f) || fclose(f)) fail("state write failed");
}

int main(int argc, char **argv)
{
    umask(0077);
    int save = argc == 4 && !strcmp(argv[1], "snapshot");
    int probe = argc == 4 && !strcmp(argv[1], "state");
    int prune = argc == 4 && !strcmp(argv[1], "prune");
    int check = argc == 3 && !strcmp(argv[1], "verify");
    if ((!save && !probe && !prune && !check) || argv[2][0] != '/')
        return 2;
    if (prune && (strspn(argv[3], "0123456789") != strlen(argv[3]) ||
                  strtol(argv[3], NULL, 10) < 16 || strtol(argv[3], NULL, 10) > 2048))
        return 2;
    if (save) {
        int fd = open(argv[3], O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0) return 1;
        close(fd);
        output = argv[3];
        atexit(cleanup);
    }
    if (sqlite3_open_v2(save ? output : prune ? argv[2] : ":memory:", &db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI, NULL) != SQLITE_OK)
        fail("cannot open destination");
    sqlite3_busy_timeout(db, 2000);
    exec_sql("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;");
    if (prune) {
        if (number("PRAGMA application_id") != 1094922544)
            fail("not a VC100 database");
        prune_history(strtoll(argv[3], NULL, 10), argv[2]);
        sqlite3_close(db);
        return 0;
    }
    char *uri = readonly_uri(argv[2]);
    sqlite3_stmt *attach = query("ATTACH DATABASE ?1 AS src");
    if (!uri || sqlite3_bind_text(attach, 1, uri, -1, sqlite3_free) != SQLITE_OK ||
        row(attach) || sqlite3_db_readonly(db, "src") != 1)
        fail("cannot open read-only source");
    exec_sql("BEGIN");
    sqlite3_int64 revision = validate();
    if (save) snapshot();
    if (probe) state(argv[3]);
    if (check) verify();
    exec_sql("COMMIT");
    if (sqlite3_close(db) != SQLITE_OK) return 1;
    output = NULL;
    printf("%lld\n", (long long)revision);
    return 0;
}
