#include "relay.h"
#include <string.h>
#include <strings.h>

typedef struct {
    int status;
    const char *code, *reason;
} Status;

static const Status statuses[] = {
    {200,"ok","OK"}, {201,"created","Created"},
    {400,"bad_request","Bad Request"}, {401,"unauthorized","Unauthorized"},
    {404,"not_found","Not Found"}, {405,"method_not_allowed","Method Not Allowed"},
    {408,"request_timeout","Request Timeout"}, {413,"too_large","Payload Too Large"},
    {429,"rate_limited","Too Many Requests"}, {503,"unavailable","Service Unavailable"},
    {500,"internal_error","Internal Server Error"}
};

static const Status *lookup(int status) {
    for (size_t i = 0; i < COUNT(statuses); i++)
        if (statuses[i].status == status) return &statuses[i];
    return &statuses[COUNT(statuses)-1];
}

void respond(Conn *c, int status, const char *body) {
    const Status *info = lookup(status);
    printbuf(&c->output, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: %zu\r\n%s\r\n",
        status, info->reason, strlen(body), status == 401 ? "WWW-Authenticate: Bearer\r\n" : "");
    put(&c->output, body);
    c->closing = true;
    c->write_deadline = now_ms() + config.timeout * 1000;
    log_event(status >= 500 ? ERROR : INFO, "http", "status", status);
}

void fail(Conn *c, int status) {
    const Status *info = lookup(status);
    Buf b = {0};
    printbuf(&b, "{\"error\":{\"code\":\"%s\",\"message\":\"%s\"}}", info->code, info->reason);
    if (b.failed) c->output.failed = true;
    else respond(c, status, b.data);
    release(&b);
}

enum Route { HEALTH, READY, VERSION, REGISTER, ME, PEERS, CODE, REDEEM, MESSAGES,
             ACK, SUBS, UNSUB, WS, UNKNOWN };

static enum Route route(char *path, char **param) {
    static const struct { const char *path; enum Route route; } routes[] = {
        {"/healthz", HEALTH}, {"/readyz", READY}, {"/version", VERSION},
        {"/v1/devices", REGISTER}, {"/v1/devices/me", ME}, {"/v1/peers", PEERS},
        {"/v1/pairing-codes", CODE}, {"/v1/messages", MESSAGES},
        {"/v1/subscriptions", SUBS}, {"/v1/subscriptions/unsubscribe", UNSUB}, {"/v1/ws", WS}
    };
    for (size_t i = 0; i < COUNT(routes); ++i)
        if (!strcmp(path, routes[i].path)) return routes[i].route;
    const char *codes = "/v1/pairing-codes/", *messages = "/v1/messages/";
    bool code = !strncmp(path, codes, strlen(codes));
    if (!code && strncmp(path, messages, strlen(messages))) return UNKNOWN;
    *param = path + strlen(code ? codes : messages);
    char *suffix = strchr(*param, '/');
    if (!suffix || strcmp(suffix, code ? "/redeem" : "/ack")) return UNKNOWN;
    *suffix = 0;
    return code ? REDEEM : ACK;
}

static int get_messages(const Device *u, char *q, Buf *out) {
    int64_t since = 0, limit = 100;
    bool have_since = false, have_limit = false;
    while (q && *q) {
        char *end = strchr(q, '&');
        if (end) *end++ = 0;
        if (!strncmp(q, "since=", 6) && !have_since) {
            if (!decimal(q+6, &since)) return 400;
            have_since = true;
        } else if (!strncmp(q, "limit=", 6) && !have_limit) {
            if (!decimal(q+6, &limit) || !limit || limit > PAGE_MAX) return 400;
            have_limit = true;
        } else return 400;
        q = end;
    }
    return pull(u, since, (int)limit, out);
}

static int dispatch(enum Route r, const Device *u, const char *param, char *q, bool post,
                    Node *body, Buf *out) {
    int64_t id;
    const char *topic;
    switch (r) {
    case HEALTH: put(out, "{\"status\":\"ok\"}"); return 200;
    case READY:
        if (!execute("SELECT id FROM devices LIMIT 1")) return 503;
        put(out, "{\"status\":\"ok\"}"); return 200;
    case VERSION: put(out, "{\"name\":\"relayd\",\"version\":\"1.0.0\"}"); return 200;
    case REGISTER: return registration(body, out);
    case ME: case PEERS: return devices(u, r == PEERS, out);
    case CODE: return pairing_code(u, out);
    case REDEEM: return redeem(u, param, out);
    case MESSAGES: return post ? enqueue(u, body, out) : get_messages(u, q, out);
    case ACK: return decimal(param, &id) && id ? ack(u, id, out) : 400;
    case SUBS: case UNSUB:
        topic = string(body, "topic");
        if (post && !topic) return 400;
        return subscriptions(u, topic, r == UNSUB, out);
    default: return 404;
    }
}

void handle(Conn *c, Request *req) {
    char *param = NULL;
    enum Route r = route(req->path, &param);
    if (r == UNKNOWN) { fail(c, 404); return; }
    bool post = !strcmp(req->method, "POST"), get = !strcmp(req->method, "GET");
    bool can_post = r == REGISTER || r == CODE || r == REDEEM || r == MESSAGES ||
                    r == ACK || r == SUBS || r == UNSUB;
    if ((!post && !get) || (post && !can_post) || (get && can_post && r != MESSAGES && r != SUBS)) {
        fail(c, 405); return;
    }
    if (r > REGISTER) {
        const char *token = NULL;
        if (req->auth && !strncasecmp(req->auth, "Bearer ", 7)) token = req->auth+7;
        else if (!req->auth && r == WS && req->query && !strncmp(req->query, "token=", 6)) token = req->query+6;
        if (!authenticate(token, &c->device)) { fail(c, 401); return; }
        if (!allow_request(c->device.id)) { fail(c, 429); return; }
    }
    if (get && req->length) { fail(c, 400); return; }
    if (r == WS) { upgrade(c, req); return; }
    Json json = {0};
    Node *body = NULL;
    if (req->length) {
        body = parse_json(&json, req->body, req->length);
        if (!body || body->type != '{' || json.plaintext) {
            free_json(&json);
            fail(c, 400); return;
        }
    } else if (post && (r == REGISTER || r == MESSAGES || r == SUBS || r == UNSUB)) {
        fail(c, 400); return;
    }
    Buf out = {0};
    int status = dispatch(r, &c->device, param, req->query, post, body, &out);
    if (out.failed || (status < 400 && !out.len)) status = 500;
    if (status >= 400) fail(c, status);
    else respond(c, status, out.data);
    release(&out);
    free_json(&json);
}
