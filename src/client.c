#include <inttypes.h>
#include "client.h"

static bool hex_id(const char *s, size_t n) {
    return s && strlen(s) == n && strspn(s, "0123456789abcdef") == n;
}

static bool matches(Node *obj, const char *key, const char *value) {
    const char *s = string(obj, key);
    return s && !strcmp(s, value);
}

int relay_client_create(const char *base_url, const char *app_id, const char *name,
                        const char *key_path, relay_client **out, relay_error err) {
    if (out) *out = NULL;
    if (!out || !relay_label(app_id, APP_MAX, false) || !relay_label(name, 256, true))
        return relay_fail(err, RELAY_INVALID, "invalid client configuration");
    relay_client *c = calloc(1, sizeof(*c));
    if (!c) return relay_fail(err, RELAY_MEMORY, "out of memory");
    int rc = relay_url(c, base_url, err);
    if (!rc) rc = relay_load_or_create(key_path, &c->key, err);
    if (rc) {
        free(c);
        return rc;
    }
    strcpy(c->app, app_id);
    strcpy(c->name, name);
    *out = c;
    return RELAY_OK;
}

void relay_client_destroy(relay_client *c) {
    if (!c) return;
    relay_key_free(c->key);
    OPENSSL_cleanse(c, sizeof(*c));
    free(c);
}

const char *relay_device_id(const relay_client *c) { return c && *c->id ? c->id : NULL; }

int relay_register(relay_client *c, relay_error err) {
    if (!c || *c->id) return relay_fail(err, RELAY_INVALID, "expected unregistered client");
    char pub[45];
    int rc = relay_key_public(c->key, pub, err);
    if (rc) return rc;
    Buf body = {0};
    put(&body, "{\"app_id\":");
    quote(&body, c->app);
    put(&body, ",\"name\":");
    quote(&body, c->name);
    printbuf(&body, ",\"public_key\":\"%s\"}", pub);
    Reply r = {0};
    rc = relay_request(c, "/v1/devices", &body, &r, err);
    release(&body);
    if (!rc) {
        const char *id = string(r.root, "device_id"), *token = string(r.root, "token");
        if (!hex_id(id, ID_LEN) || !hex_id(token, 64) || !matches(r.root, "app_id", c->app) ||
            !matches(r.root, "name", c->name)) rc = relay_fail(err, RELAY_PROTOCOL, "invalid registration");
        else {
            strcpy(c->id, id);
            strcpy(c->token, token);
        }
    }
    relay_reply_free(&r);
    return rc;
}

static const Buf empty_object = {.data = "{}", .len = 2};

static bool valid_code(const char *s) {
    return s && strlen(s) == 6 && strspn(s, "0123456789") == 6;
}

int relay_pair_create(relay_client *c, char code[7], relay_error err) {
    if (!code) return relay_fail(err, RELAY_INVALID, "missing code output");
    Reply r = {0};
    int rc = relay_request(c, "/v1/pairing-codes", &empty_object, &r, err);
    if (!rc) {
        const char *s = string(r.root, "code");
        if (!valid_code(s)) rc = relay_fail(err, RELAY_PROTOCOL, "invalid pairing code response");
        else strcpy(code, s);
    }
    relay_reply_free(&r);
    return rc;
}

int relay_pair_redeem(relay_client *c, const char *code, relay_error err) {
    if (!valid_code(code)) return relay_fail(err, RELAY_INVALID, "expected six pairing digits");
    char path[64];
    snprintf(path, sizeof(path), "/v1/pairing-codes/%s/redeem", code);
    Reply r = {0};
    int rc = relay_request(c, path, &empty_object, &r, err);
    if (!rc && !hex_id(string(r.root, "group_id"), ID_LEN))
        rc = relay_fail(err, RELAY_PROTOCOL, "missing pairing group");
    relay_reply_free(&r);
    return rc;
}

static const relay_peer *find_peer(const relay_peer *peers, size_t n, const char *id) {
    for (size_t i = 0; i < n; i++) if (!strcmp(id, peers[i].device_id)) return peers+i;
    return NULL;
}

int relay_peers(relay_client *c, relay_peer **out, size_t *count, relay_error err) {
    if (!out || !count) return relay_fail(err, RELAY_INVALID, "missing peers output");
    *out = NULL;
    *count = 0;
    Reply r = {0};
    int rc = relay_request(c, "/v1/peers", NULL, &r, err);
    if (rc) goto done;
    Node *list = field(r.root, "peers");
    if (!list || list->type != '[') {
        rc = relay_fail(err, RELAY_PROTOCOL, "missing peers list");
        goto done;
    }
    size_t n = 0;
    for (Node *p = list->child; p; p = p->next) n++;
    if (!n) goto done;
    relay_peer *peers = calloc(n, sizeof(*peers));
    if (!peers) {
        rc = relay_fail(err, RELAY_MEMORY, "out of memory");
        goto done;
    }
    size_t i = 0;
    for (Node *p = list->child; p; p = p->next, i++) {
        const char *id = string(p, "device_id"), *name = string(p, "name"), *key = string(p, "public_key");
        if (!hex_id(id, ID_LEN) || !strcmp(c->id, id) || !matches(p, "app_id", c->app) ||
            !relay_label(name, 256, true) || !base64(key, 32) || find_peer(peers, i, id)) {
            free(peers);
            rc = relay_fail(err, RELAY_PROTOCOL, "invalid peer entry");
            goto done;
        }
        strcpy(peers[i].device_id, id);
        strcpy(peers[i].name, name);
        strcpy(peers[i].public_key, key);
    }
    *out = peers;
    *count = n;
done:
    relay_reply_free(&r);
    return rc;
}

static int post_ok(relay_client *c, const char *path, const Buf *body, relay_error err) {
    Reply r = {0};
    int rc = relay_request(c, path, body, &r, err);
    Node *ok = field(r.root, "ok");
    if (!rc && (!ok || ok->type != 't')) rc = relay_fail(err, RELAY_PROTOCOL, "expected ok response");
    relay_reply_free(&r);
    return rc;
}

int relay_ack(relay_client *c, int64_t id, relay_error err) {
    if (id <= 0) return relay_fail(err, RELAY_INVALID, "invalid message id");
    char path[64];
    snprintf(path, sizeof(path), "/v1/messages/%" PRId64 "/ack", id);
    return post_ok(c, path, &empty_object, err);
}

static int subscription(relay_client *c, const char *topic, bool remove, relay_error err) {
    if (!relay_label(topic, 256, false)) return relay_fail(err, RELAY_INVALID, "invalid topic");
    Buf body = {0};
    put(&body, "{\"topic\":");
    quote(&body, topic);
    put(&body, "}");
    int rc = post_ok(c, remove ? "/v1/subscriptions/unsubscribe" : "/v1/subscriptions", &body, err);
    release(&body);
    return rc;
}

int relay_subscribe(relay_client *c, const char *topic, relay_error err) {
    return subscription(c, topic, false, err);
}

int relay_unsubscribe(relay_client *c, const char *topic, relay_error err) {
    return subscription(c, topic, true, err);
}

static bool valid_route(relay_route route) {
    if (route.kind == RELAY_BROADCAST) return !route.count && !route.topic;
    if (!route.ids || !route.count || route.count > PAGE_MAX) return false;
    for (size_t i = 0; i < route.count; i++) {
        if (!hex_id(route.ids[i], ID_LEN)) return false;
        for (size_t j = 0; j < i; j++) if (!strcmp(route.ids[i], route.ids[j])) return false;
    }
    if (route.kind == RELAY_DIRECT) return route.count == 1 && !route.topic;
    return route.kind == RELAY_TOPIC && relay_label(route.topic, 256, false);
}

static bool queued(Node *root, size_t count) {
    int64_t n;
    Node *ids = field(root, "message_ids");
    if (!relay_number(field(root, "queued"), &n) || n != (int64_t)count || !ids || ids->type != '[')
        return false;
    for (Node *p = ids->child; p; p = p->next) {
        if (!count || !relay_number(p, &n) || !n) return false;
        count--;
    }
    return !count;
}

int relay_send_bytes(relay_client *c, relay_route route, const void *data, size_t len, relay_error err) {
    if (!valid_route(route) || (!data && len) || len > RELAY_BODY_MAX)
        return relay_fail(err, RELAY_INVALID, "invalid send arguments");
    relay_peer *peers;
    size_t n;
    int rc = relay_peers(c, &peers, &n, err);
    if (rc) return rc;
    bool direct = route.kind == RELAY_DIRECT, broadcast = route.kind == RELAY_BROADCAST;
    size_t count = broadcast ? n : route.count;
    Buf body = {0};
    if (!count || count > PAGE_MAX) {
        rc = relay_fail(err, RELAY_NO_PEER, "expected 1..1000 recipients");
        goto done;
    }
    if (direct) printbuf(&body, "{\"to_device_id\":\"%s\",\"envelope\":", route.ids[0]);
    else if (broadcast) put(&body, "{\"broadcast\":true,\"envelopes\":[");
    else {
        put(&body, "{\"topic\":");
        quote(&body, route.topic);
        put(&body, ",\"envelopes\":[");
    }
    for (size_t i = 0; i < count; i++) {
        const relay_peer *p = broadcast ? peers+i : find_peer(peers, n, route.ids[i]);
        if (!p) {
            rc = relay_fail(err, RELAY_NO_PEER, "recipient not found in peers");
            goto done;
        }
        if (body.len + 4*((len+18)/3) > RELAY_BODY_MAX) {
            rc = relay_fail(err, RELAY_INVALID, "sealed request exceeds 64 MiB");
            goto done;
        }
        char *env;
        rc = relay_seal(c->key, data, len, p->public_key, c->app, c->id, p->device_id, route.topic, &env, err);
        if (rc) goto done;
        if (!direct) printbuf(&body, "%s{\"to\":\"%s\",\"envelope\":", i ? "," : "", p->device_id);
        put(&body, env);
        free(env);
        if (!direct) put(&body, "}");
        if (body.failed) {
            rc = relay_fail(err, RELAY_MEMORY, "out of memory");
            goto done;
        }
    }
    put(&body, direct ? "}" : "]}");
    Reply r = {0};
    rc = relay_request(c, "/v1/messages", &body, &r, err);
    if (!rc && !queued(r.root, count)) rc = relay_fail(err, RELAY_PROTOCOL, "unexpected queue result");
    relay_reply_free(&r);
done:
    free(peers);
    release(&body);
    return rc;
}

int relay_send_text(relay_client *c, relay_route route, const char *text, relay_error err) {
    if (!text) return relay_fail(err, RELAY_INVALID, "missing text");
    return relay_send_bytes(c, route, text, strlen(text), err);
}

int relay_pull(relay_client *c, int64_t *cursor, int limit, bool auto_ack,
               relay_receive receive, void *context, relay_error err) {
    if (!cursor || *cursor < 0 || limit < 1 || limit > PAGE_MAX || !receive)
        return relay_fail(err, RELAY_INVALID, "invalid pull arguments");
    char path[96];
    snprintf(path, sizeof(path), "/v1/messages?since=%" PRId64 "&limit=%d", *cursor, limit);
    Reply r = {0};
    relay_peer *peers = NULL;
    size_t count = 0;
    int rc = relay_request(c, path, NULL, &r, err);
    if (rc) goto done;
    Node *list = field(r.root, "messages");
    int64_t next, last = *cursor;
    if (!list || list->type != '[' || !relay_number(field(r.root, "next_cursor"), &next)) goto invalid;
    for (Node *p = list->child; p; p = p->next) {
        int64_t id;
        if (--limit < 0 || !relay_number(field(p, "id"), &id) || id <= last) goto invalid;
        last = id;
    }
    if (last != next) goto invalid;
    if (!list->child) goto done;
    rc = relay_peers(c, &peers, &count, err);
    if (rc) goto done;
    for (Node *p = list->child; p; p = p->next) {
        int64_t id;
        const char *from = string(p, "sender_id"), *topic = string(p, "topic");
        Node *env = field(p, "envelope"), *t = field(p, "topic");
        if (!relay_number(field(p, "id"), &id) || !hex_id(from, ID_LEN) || !matches(env, "sender", from) ||
            !matches(p, "recipient_id", c->id) || !t || (t->type != '0' && !relay_label(topic, 256, false)))
            goto invalid;
        const relay_peer *peer = find_peer(peers, count, from);
        if (!peer) {
            rc = relay_fail(err, RELAY_NO_PEER, "sender not found in peers");
            goto done;
        }
        unsigned char msg_id[16], *data;
        size_t len;
        rc = relay_decode(c->key, env, peer->public_key, c->app, c->id, topic, &data, &len, msg_id, err);
        if (rc) goto done;
        int rejected = receive(id, from, topic, data, len, context);
        OPENSSL_cleanse(data, len);
        free(data);
        if (rejected) {
            rc = relay_fail(err, RELAY_CALLBACK, "message rejected by callback");
            goto done;
        }
        relay_remember(msg_id);
        *cursor = id;
        if (auto_ack && (rc = relay_ack(c, id, err))) goto done;
    }
    goto done;
invalid:
    rc = relay_fail(err, RELAY_PROTOCOL, "invalid messages response or routing metadata");
done:
    free(peers);
    relay_reply_free(&r);
    return rc;
}
