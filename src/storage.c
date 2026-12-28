#include "relay.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static sqlite3 *db;

bool execute(const char *sql) {
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (rc != SQLITE_OK) log_event(ERROR, "sqlite_exec", "rc", rc);
    return rc == SQLITE_OK;
}

bool db_open(void) {
    if (sqlite3_open_v2(config.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                        SQLITE_OPEN_NOMUTEX, NULL) != SQLITE_OK) return false;
    sqlite3_stmt *st = query("PRAGMA journal_mode=WAL", "");
    bool wal = step(st) == SQLITE_ROW && (!strcmp(text(st, 0), "wal") ||
                                         !strcmp(config.path, ":memory:"));
    sqlite3_finalize(st);
    return wal && execute(
        "PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;"
        "CREATE TABLE IF NOT EXISTS devices("
        "id TEXT PRIMARY KEY,app_id TEXT NOT NULL,name TEXT NOT NULL,public_key_b64 TEXT NOT NULL,"
        "token_hash BLOB UNIQUE NOT NULL,group_id TEXT NOT NULL,created_at INTEGER NOT NULL);"
        "CREATE INDEX IF NOT EXISTS groups_idx ON devices(app_id,group_id);"
        "CREATE TABLE IF NOT EXISTS pairing_codes("
        "code TEXT NOT NULL,app_id TEXT NOT NULL,device_id TEXT NOT NULL REFERENCES devices(id),"
        "expires_at INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,used INTEGER NOT NULL DEFAULT 0,"
        "PRIMARY KEY(app_id,code));"
        "CREATE INDEX IF NOT EXISTS code_exp ON pairing_codes(expires_at);"
        "CREATE TABLE IF NOT EXISTS pairing_failures("
        "device_id TEXT PRIMARY KEY REFERENCES devices(id),attempts INTEGER NOT NULL,expires_at INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS messages("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,app_id TEXT NOT NULL,sender_id TEXT NOT NULL REFERENCES devices(id),"
        "recipient_id TEXT NOT NULL REFERENCES devices(id),topic TEXT,envelope_json TEXT NOT NULL,"
        "created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL);"
        "CREATE INDEX IF NOT EXISTS inbox ON messages(recipient_id,id);"
        "CREATE INDEX IF NOT EXISTS msg_exp ON messages(expires_at);"
        "CREATE TABLE IF NOT EXISTS subscriptions(device_id TEXT NOT NULL REFERENCES devices(id),"
        "topic TEXT NOT NULL,PRIMARY KEY(device_id,topic));"
        "CREATE INDEX IF NOT EXISTS topics ON subscriptions(topic,device_id); COMMIT;");
}

void db_close(void) {
    if (sqlite3_close(db) != SQLITE_OK) log_event(ERROR, "sqlite_busy", "rc", SQLITE_BUSY);
    db = NULL;
}

/* s: NUL-terminated text or NULL, i: Id, h: SHA-256, e: raw JSON slice.
 * Bindings borrow storage only until the caller finalizes the statement. */
sqlite3_stmt *query(const char *sql, const char *types, ...) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    va_list ap;
    va_start(ap, types);
    for (int i = 1; rc == SQLITE_OK && *types; i++, types++) {
        switch (*types) {
        case 's': rc = sqlite3_bind_text(st, i, va_arg(ap, const char *), -1, SQLITE_STATIC); break;
        case 'i': rc = sqlite3_bind_int64(st, i, va_arg(ap, Id)); break;
        case 'h': rc = sqlite3_bind_blob(st, i, va_arg(ap, unsigned char *), 32, SQLITE_STATIC); break;
        case 'e': {
            Node *n = va_arg(ap, Node *);
            rc = sqlite3_bind_text(st, i, n->raw, (int)n->len, SQLITE_STATIC);
            break;
        }
        default: rc = SQLITE_MISUSE;
        }
    }
    va_end(ap);
    if (rc != SQLITE_OK) {
        log_event(ERROR, "sqlite_prepare", "rc", rc);
        sqlite3_finalize(st);
        return NULL;
    }
    return st;
}

int step(sqlite3_stmt *st) {
    if (!st) return SQLITE_ERROR;
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) log_event(ERROR, "sqlite_step", "rc", rc);
    return rc;
}

bool change(sqlite3_stmt *st) {
    bool ok = step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

const char *text(sqlite3_stmt *st, int col) {
    return (const char *)sqlite3_column_text(st, col);
}

void cleanup(void) {
    Id now = time(NULL);
    change(query("DELETE FROM messages WHERE expires_at<=?", "i", now));
    change(query("DELETE FROM pairing_codes WHERE expires_at<=?", "i", now));
    change(query("DELETE FROM pairing_failures WHERE expires_at<=?", "i", now));
}

static bool random_hex(char *s, int bytes) {
    unsigned char data[32];
    if (RAND_bytes(data, bytes) != 1) return false;
    const char *hex = "0123456789abcdef";
    for (int i = 0; i < bytes; i++) {
        *s++ = hex[data[i] >> 4];
        *s++ = hex[data[i] & 15];
    }
    *s = 0;
    OPENSSL_cleanse(data, sizeof(data));
    return true;
}

static bool digest(const char *token, unsigned char hash[32]) {
    return EVP_Digest(token, 64, hash, NULL, EVP_sha256(), NULL) == 1;
}

bool authenticate(const char *token, Device *user) {
    unsigned char hash[32];
    if (!token || strlen(token) != 64 || !digest(token, hash)) return false;
    sqlite3_stmt *st = query("SELECT id,app_id,group_id,token_hash FROM devices WHERE token_hash=?", "h", hash);
    bool ok = step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 3) == 32 &&
              CRYPTO_memcmp(hash, sqlite3_column_blob(st, 3), 32) == 0;
    if (ok) {
        ok = sqlite3_column_bytes(st, 0) == ID_LEN && sqlite3_column_bytes(st, 1) <= APP_MAX &&
             sqlite3_column_bytes(st, 2) == ID_LEN;
        if (ok) {
            strcpy(user->id, text(st, 0));
            strcpy(user->app, text(st, 1));
            strcpy(user->group, text(st, 2));
        }
    }
    sqlite3_finalize(st);
    return ok;
}

static bool label(const char *s, size_t max) {
    if (!s || !*s || strlen(s) > max) return false;
    bool nonblank = false;
    for (; *s; ++s) {
        if ((unsigned char)*s < 32 || *s == 127) return false;
        if (*s != ' ') nonblank = true;
    }
    return nonblank;
}

int registration(Node *body, Buf *out) {
    const char *app = string(body, "app_id"), *name = string(body, "name");
    const char *key = string(body, "public_key");
    if (!label(app, APP_MAX) || strchr(app, '|') || !label(name, 256) || !base64(key, 32)) return 400;
    char id[ID_LEN+1], group[ID_LEN+1], token[65];
    unsigned char hash[32];
    if (!random_hex(id, 16) || !random_hex(group, 16) || !random_hex(token, 32) || !digest(token, hash)) return 500;
    printbuf(out, "{\"device_id\":\"%s\",\"group_id\":\"%s\",\"token\":\"%s\",\"app_id\":", id, group, token);
    OPENSSL_cleanse(token, sizeof(token));
    quote(out, app);
    put(out, ",\"name\":");
    quote(out, name);
    put(out, "}");
    return !out->failed && change(query("INSERT INTO devices(id,app_id,name,public_key_b64,token_hash,group_id,created_at)"
        " VALUES(?,?,?,?,?,?,?)", "sssshsi", id, app, name, key, hash, group, (Id)time(NULL))) ? 201 : 500;
}

int devices(const Device *user, bool peers, Buf *out) {
    sqlite3_stmt *st = peers ? query("SELECT id,name,public_key_b64,created_at FROM devices "
        "WHERE app_id=? AND group_id=? AND id<>? ORDER BY id", "sss", user->app, user->group, user->id)
        : query("SELECT id,name,public_key_b64,created_at FROM devices WHERE app_id=? AND id=?", "ss", user->app, user->id);
    if (peers) put(out, "{\"peers\":[");
    int rc, count = 0;
    while ((rc = step(st)) == SQLITE_ROW) {
        if (count++) put(out, ",");
        printbuf(out, "{\"device_id\":\"%s\",\"group_id\":\"%s\",\"created_at\":%lld,\"app_id\":",
                 text(st, 0), user->group, sqlite3_column_int64(st, 3));
        quote(out, user->app);
        put(out, ",\"name\":");
        quote(out, text(st, 1));
        put(out, ",\"public_key\":");
        quote(out, text(st, 2));
        put(out, "}");
        if (out->failed) break;
    }
    sqlite3_finalize(st);
    if (peers) put(out, "]}");
    return rc == SQLITE_DONE && (peers || count) ? 200 : 500;
}

enum { PAIRING_SECONDS = 600 };

int pairing_code(const Device *user, Buf *out) {
    Id expires = time(NULL) + PAIRING_SECONDS;
    for (int i = 0; i < 32; i++) {
        uint32_t num;
        if (RAND_bytes((unsigned char *)&num, sizeof(num)) != 1) return 500;
        if (num >= 4294000000u) continue;
        char code[7];
        snprintf(code, sizeof(code), "%06u", num % 1000000);
        if (!change(query("INSERT OR IGNORE INTO pairing_codes(code,app_id,device_id,expires_at) VALUES(?,?,?,?)",
                          "sssi", code, user->app, user->id, expires))) return 500;
        if (sqlite3_changes(db)) {
            printbuf(out, "{\"code\":\"%s\",\"expires_at\":%lld}", code, expires);
            return 200;
        }
    }
    return 503;
}

static int finish(int status) {
    if (status < 500 && execute("COMMIT")) return status;
    execute("ROLLBACK");
    return 500;
}

int redeem(const Device *user, const char *code, Buf *out) {
    int64_t number;
    if (strlen(code) != 6 || !decimal(code, &number)) return 400;
    if (!execute("BEGIN IMMEDIATE")) return 500;
    /* Unknown codes have no issuer to charge. Limit only the redeeming device. */
    Id now = time(NULL);
    sqlite3_stmt *st = query("SELECT attempts FROM pairing_failures WHERE device_id=? AND expires_at>?",
                             "si", user->id, now);
    int rc = step(st);
    int failures = rc == SQLITE_ROW ? sqlite3_column_int(st, 0) : 0;
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) return finish(500);
    if (failures >= 5) return finish(404);

    st = query("SELECT d.group_id FROM pairing_codes p JOIN devices d "
        "ON p.device_id=d.id AND d.app_id=p.app_id WHERE p.app_id=? AND p.code=? "
        "AND p.expires_at>? AND p.used=0 AND p.attempts<5", "ssi", user->app, code, now);
    rc = step(st);
    char group[ID_LEN+1];
    if (rc == SQLITE_ROW && sqlite3_column_bytes(st, 0) == ID_LEN) strcpy(group, text(st, 0));
    else if (rc == SQLITE_ROW) rc = SQLITE_ERROR;
    sqlite3_finalize(st);
    if (rc == SQLITE_DONE) {
        bool ok = change(query("INSERT OR REPLACE INTO pairing_failures(device_id,attempts,expires_at) VALUES(?,?,?)",
                               "sii", user->id, (Id)failures + 1, now + PAIRING_SECONDS));
        return finish(ok ? 404 : 500);
    }
    if (rc != SQLITE_ROW) return finish(500);
    if (!strcmp(group, user->group)) {
        bool ok = change(query("UPDATE pairing_codes SET attempts=attempts+1,used=(attempts+1>=5) "
                               "WHERE app_id=? AND code=?", "ss", user->app, code));
        return finish(ok ? 400 : 500);
    }
    if (failures && !change(query("DELETE FROM pairing_failures WHERE device_id=?", "s", user->id))) return finish(500);
    if (!change(query("UPDATE devices SET group_id=? WHERE id=? AND app_id=?", "sss", group, user->id, user->app)) ||
        !change(query("UPDATE pairing_codes SET used=1 WHERE app_id=? AND code=?", "ss", user->app, code))) return finish(500);
    printbuf(out, "{\"group_id\":\"%s\"}", group);
    return finish(200);
}

int subscriptions(const Device *user, const char *topic, bool remove, Buf *out) {
    if (topic) {
        if (!label(topic, 256) || strchr(topic, '|')) return 400;
        const char *sql = remove ? "DELETE FROM subscriptions WHERE device_id=? AND topic=?"
                                 : "INSERT OR IGNORE INTO subscriptions(device_id,topic) VALUES(?,?)";
        if (!change(query(sql, "ss", user->id, topic))) return 500;
        put(out, "{\"ok\":true}");
        return 200;
    }
    sqlite3_stmt *st = query("SELECT topic FROM subscriptions WHERE device_id=? ORDER BY topic", "s", user->id);
    put(out, "{\"topics\":[");
    int rc;
    bool comma = false;
    while ((rc = step(st)) == SQLITE_ROW) {
        if (comma) put(out, ",");
        comma = true;
        quote(out, text(st, 0));
        if (out->failed) break;
    }
    sqlite3_finalize(st);
    put(out, "]}");
    return rc == SQLITE_DONE ? 200 : 500;
}

static bool valid_envelope(const Device *user, Node *env) {
    Node *v = field(env, "v"), *ts = field(env, "ts");
    const char *sender = string(env, "sender");
    if (!v || v->len != 1 || *v->raw != '1' || !base64(string(env, "nonce"), 12) ||
        !base64(string(env, "ciphertext"), 0)) return false;
    if (field(env, "sender") && (!sender || strcmp(sender, user->id))) return false;
    if (field(env, "msg_id") && !base64(string(env, "msg_id"), 16)) return false;
    if (ts) {
        char buf[21] = {0};
        int64_t seconds;
        if (ts->type != 'n' || ts->len >= sizeof(buf)) return false;
        memcpy(buf, ts->raw, ts->len);
        if (!decimal(buf, &seconds)) return false;
    }
    return true;
}

static void message(Buf *b, Id id, const char *from, const char *to, const char *topic,
                    const char *raw, size_t len, Id created, Id expires) {
    printbuf(b, "{\"id\":%lld,\"sender_id\":\"%s\",\"recipient_id\":\"%s\",\"topic\":", id, from, to);
    quote(b, topic);
    printbuf(b, ",\"created_at\":%lld,\"expires_at\":%lld,\"envelope\":", created, expires);
    append(b, raw, len);
    put(b, "}");
}

typedef struct {
    char to[ID_LEN+1];
    Node *env;
    Id id;
} Delivery;

static int by_recipient(const void *a, const void *b) {
    return strcmp(((const Delivery *)a)->to, ((const Delivery *)b)->to);
}

/* Only topic delivery can cross a group boundary. Each explicit target must
 * satisfy the same predicate as automatic fan-out. */
static sqlite3_stmt *targets(const Device *u, const char *topic, const char *to, bool direct) {
    if (topic) return query("SELECT d.id FROM devices d JOIN subscriptions s ON d.id=s.device_id "
        "WHERE d.app_id=? AND s.topic=? AND d.id<>? AND (?4 IS NULL OR d.id=?4)",
        "ssss", u->app, topic, u->id, to);
    if (direct) return query("SELECT id FROM devices WHERE app_id=? AND group_id=? AND id=?",
                            "sss", u->app, u->group, to);
    return query("SELECT id FROM devices WHERE app_id=? AND group_id=? AND id<>? AND (?4 IS NULL OR id=?4)",
                 "ssss", u->app, u->group, u->id, to);
}

static int collect(const Device *u, Node *body, const char *topic, Delivery *list, int *count) {
    const char *direct = string(body, "to_device_id");
    Node *items = field(body, "envelopes"), *env = field(body, "envelope");
    Node *broadcast = field(body, "broadcast");
    if (!!field(body, "to_device_id") + !!field(body, "topic") + !!broadcast != 1 ||
        (field(body, "to_device_id") && (!direct || strlen(direct) != ID_LEN)) ||
        (field(body, "topic") && (!label(topic, 256) || strchr(topic, '|'))) ||
        (broadcast && broadcast->type != 't') || !!items == !!env) return 400;
    if (items && (direct || items->type != '[' || !items->child)) return 400;
    Node *item = items ? items->child : NULL;
    do {
        const char *to = direct;
        if (item) {
            to = string(item, "to");
            env = field(item, "envelope");
            if (!to || strlen(to) != ID_LEN || !item->child->next || item->child->next->next) return 400;
        }
        if (!valid_envelope(u, env)) return 400;
        sqlite3_stmt *st = targets(u, topic, to, direct != NULL);
        int rc, before = *count;
        while ((rc = step(st)) == SQLITE_ROW) {
            if (*count >= PAGE_MAX || sqlite3_column_bytes(st, 0) != ID_LEN) {
                sqlite3_finalize(st);
                return 413;
            }
            Delivery *d = &list[(*count)++];
            strcpy(d->to, text(st, 0));
            d->env = env;
        }
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return 500;
        if (to && before == *count) return 404;
        if (item) item = item->next;
    } while (item);
    if (items) {
        qsort(list, (size_t)*count, sizeof(*list), by_recipient);
        for (int i = 1; i < *count; i++) if (!strcmp(list[i-1].to, list[i].to)) return 400;
    }
    return 200;
}

int enqueue(const Device *u, Node *body, Buf *out) {
    for (Node *p = body->child; p; p = p->next)
        if (strcmp(p->key, "envelope") && strcmp(p->key, "envelopes") && strcmp(p->key, "to_device_id") &&
            strcmp(p->key, "topic") && strcmp(p->key, "broadcast")) return 400;
    Delivery list[PAGE_MAX];
    int count = 0;
    const char *topic = string(body, "topic");
    if (!execute("BEGIN IMMEDIATE")) return 500;
    int status = collect(u, body, topic, list, &count);
    if (status != 200) return finish(status);
    Id created = time(NULL), expires = created + (Id)config.ttl * 86400;
    printbuf(out, "{\"queued\":%d,\"message_ids\":[", count);
    for (int i = 0; i < count; ++i) {
        Delivery *d = &list[i];
        if (!change(query("INSERT INTO messages(app_id,sender_id,recipient_id,topic,envelope_json,created_at,expires_at)"
            " VALUES(?,?,?,?,?,?,?)", "sssseii", u->app, u->id, d->to, topic, d->env, created, expires))) return finish(500);
        d->id = sqlite3_last_insert_rowid(db);
        printbuf(out, "%s%lld", i ? "," : "", d->id);
    }
    put(out, "]}");
    if (finish(out->failed ? 500 : 200) != 200) return 500;
    for (int i = 0; i < count; ++i) {
        Delivery *d = &list[i];
        for (int j = 0; j < config.connections; j++) {
            Conn *c = clients + j;
            if (!c->ws || c->closing || strcmp(c->device.id, d->to)) continue;
            Buf b = {0};
            put(&b, "{\"type\":\"message\",\"message\":");
            message(&b, d->id, u->id, d->to, topic, d->env->raw, d->env->len, created, expires);
            put(&b, "}");
            push(u->app, d->to, &b);
            release(&b);
            break;
        }
    }
    return 200;
}

int pull(const Device *u, Id since, int limit, Buf *out) {
    sqlite3_stmt *st = query("SELECT id,sender_id,topic,envelope_json,created_at,expires_at FROM messages "
        "WHERE app_id=? AND recipient_id=? AND id>? AND expires_at>? ORDER BY id LIMIT ?",
        "ssiii", u->app, u->id, since, (Id)time(NULL), (Id)limit);
    put(out, "{\"messages\":[");
    int rc, count = 0;
    while ((rc = step(st)) == SQLITE_ROW) {
        size_t n = (size_t)sqlite3_column_bytes(st, 3);
        if (count && out->len + n > config.max_bytes + HEADER_MAX) break;
        if (count++) put(out, ",");
        since = sqlite3_column_int64(st, 0);
        message(out, since, text(st, 1), u->id, text(st, 2), text(st, 3), n,
                sqlite3_column_int64(st, 4), sqlite3_column_int64(st, 5));
        if (out->failed) break;
    }
    sqlite3_finalize(st);
    printbuf(out, "],\"next_cursor\":%lld}", since);
    return rc == SQLITE_DONE || rc == SQLITE_ROW ? 200 : 500;
}

int ack(const Device *user, Id id, Buf *out) {
    if (!change(query("DELETE FROM messages WHERE app_id=? AND recipient_id=? AND id=?", "ssi",
                      user->app, user->id, id))) return 500;
    put(out, "{\"ok\":true}");
    return 200;
}
