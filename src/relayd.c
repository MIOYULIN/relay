#include "relay.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

Config config;
Conn *clients;
static volatile sig_atomic_t stopping;
static const char *const levels[] = {"debug", "info", "warn", "error"};

int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void log_event(int level, const char *event, const char *key, int value) {
    if (level < config.level) return;
    fprintf(stderr, "{\"time\":%lld,\"level\":\"%s\",\"event\":\"%s\",\"%s\":%d}\n",
            (long long)time(NULL), levels[level], event, key, value);
}

static const char *env(const char *name, const char *fallback) {
    const char *s = getenv(name);
    return s ? s : fallback;
}

static bool invalid(const char *name) {
    log_event(ERROR, "invalid_config", name, 1);
    return false;
}

static bool configure(void) {
    int bytes;
    const struct { const char *name, *fallback; int max, *dst; } settings[] = {
        {"PORT", "3000", 65535, &config.port},
        {"MESSAGE_TTL_DAYS", "7", INT_MAX, &config.ttl},
        {"MAX_MESSAGE_BYTES", "4194304", 64 * 1024 * 1024, &bytes},
        {"RATE_LIMIT_PER_MINUTE", "600", INT_MAX, &config.rate},
        {"MAX_CONNECTIONS", "1024", 65536, &config.connections},
        {"REQUEST_TIMEOUT_SECONDS", "30", 86400, &config.timeout}
    };
    for (size_t i = 0; i < COUNT(settings); i++) {
        int64_t n;
        if (!decimal(env(settings[i].name, settings[i].fallback), &n) || n < 1 || n > settings[i].max)
            return invalid(settings[i].name);
        *settings[i].dst = (int)n;
    }
    config.max_bytes = (size_t)bytes;
    config.path = env("DATABASE_PATH", "relay.sqlite");
    if (!*config.path) return invalid("DATABASE_PATH");
    config.bind_addr = env("BIND_ADDR", "0.0.0.0");
    struct in6_addr addr;
    if (inet_pton(AF_INET, config.bind_addr, &addr) != 1 &&
        inet_pton(AF_INET6, config.bind_addr, &addr) != 1) return invalid("BIND_ADDR");
    const char *level = env("LOG_LEVEL", "info");
    for (size_t i = 0; i < COUNT(levels); i++) {
        if (!strcmp(level, levels[i])) {
            config.level = (int)i;
            return true;
        }
    }
    return invalid("LOG_LEVEL");
}

/* IP literals and authenticated device IDs have disjoint formats. Never store tokens.
 * Reuse expired slots only after checking for a live entry further along the probe. */
bool allow_request(const char *key) {
    typedef struct { char key[INET6_ADDRSTRLEN]; int count; int64_t expires; } Bucket;
    static Bucket buckets[65536];
    Bucket *available = NULL;
    uint32_t hash = 2166136261u;
    for (const char *p = key; *p; p++) hash = (hash ^ (unsigned char)*p) * 16777619u;
    int64_t now = now_ms();
    for (unsigned i = 0; i < 64; i++) {
        Bucket *b = &buckets[(hash + i) % COUNT(buckets)];
        if (b->expires <= now) {
            if (!available) available = b;
            if (!b->expires) break;
        } else if (!strcmp(b->key, key)) {
            if (b->count >= config.rate) return false;
            b->count++;
            return true;
        }
    }
    if (!available || strlen(key) >= sizeof(available->key)) return false;
    strcpy(available->key, key);
    available->count = 1;
    available->expires = now + 60000;
    return true;
}

static bool token(const char *s) {
    if (!*s) return false;
    for (; *s; s++)
        if (!isalnum((unsigned char)*s) && !strchr("!#$%&'*+-.^_`|~", *s)) return false;
    return true;
}

static char *trim(char *s) {
    s += strspn(s, " \t");
    char *end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
    return s;
}

static int parse_headers(char *line, Request *r, bool *expect) {
    char *next = strstr(line, "\r\n");
    if (!next) return 400;
    *next = 0;
    r->method = line;
    r->path = strchr(line, ' ');
    if (!r->path) return 400;
    *r->path++ = 0;
    char *version = strchr(r->path, ' ');
    if (!version || !token(r->method) || *r->path != '/') return 400;
    *version++ = 0;
    bool http11 = !strcmp(version, "HTTP/1.1");
    if (!http11 && strcmp(version, "HTTP/1.0")) return 400;
    for (char *p = r->path; *p; p++)
        if ((unsigned char)*p <= 32 || *p == 127 || *p == '#') return 400;
    r->query = strchr(r->path, '?');
    if (r->query) *r->query++ = 0;

    bool host = false, length = false, upgrade_seen = false;
    for (line = next + 2; strcmp(line, "\r\n"); line = next + 2) {
        next = strstr(line, "\r\n");
        if (!next) return 400;
        *next = 0;
        char *value = strchr(line, ':');
        if (!value) return 400;
        *value++ = 0;
        if (!token(line)) return 400;
        value = trim(value);
        for (char *p = value; *p; p++)
            if (((unsigned char)*p < 32 && *p != '\t') || *p == 127) return 400;
        if (!strcasecmp(line, "Host")) {
            if (host || !*value || strpbrk(value, " \t,")) return 400;
            host = true;
        } else if (!strcasecmp(line, "Content-Length")) {
            int64_t n;
            if (length || !decimal(value, &n)) return 400;
            if ((uint64_t)n > config.max_bytes) return 413;
            r->length = (size_t)n;
            length = true;
        } else if (!strcasecmp(line, "Transfer-Encoding")) {
            return 400;
        } else if (!strcasecmp(line, "Expect")) {
            if (*expect || strcasecmp(value, "100-continue")) return 400;
            *expect = true;
        } else if (!strcasecmp(line, "Authorization")) {
            if (r->auth) return 400;
            r->auth = value;
        } else if (!strcasecmp(line, "Upgrade")) {
            if (upgrade_seen) return 400;
            upgrade_seen = true;
            r->upgrade = http11 && !strcasecmp(value, "websocket");
        } else if (!strcasecmp(line, "Connection")) {
            char *save;
            for (char *v = strtok_r(value, ",", &save); v; v = strtok_r(NULL, ",", &save))
                if (!strcasecmp(trim(v), "upgrade")) r->connection_upgrade = true;
        } else if (!strcasecmp(line, "Sec-WebSocket-Key")) {
            if (r->ws_key) return 400;
            r->ws_key = value;
        } else if (!strcasecmp(line, "Sec-WebSocket-Version")) {
            if (r->ws_version) return 400;
            r->ws_version = value;
        }
    }
    return http11 && !host ? 400 : 0;
}

static void http_read(Conn *c, size_t previous) {
    Buf *b = &c->input;
    bool first = !c->header_len;
    if (first) {
        size_t i = previous > 3 ? previous - 3 : 0;
        for (; i + 4 <= b->len; i++) {
            if (!memcmp(b->data + i, "\r\n\r\n", 4)) {
                c->header_len = i + 4;
                break;
            }
        }
        if (!c->header_len && b->len < HEADER_MAX) return;
        if (!allow_request(c->ip)) { fail(c, 429); return; }
        if (!c->header_len || c->header_len > HEADER_MAX) { fail(c, 413); return; }
        if (memchr(b->data, 0, c->header_len)) { fail(c, 400); return; }
    } else if (b->len < c->header_len + c->body_len) return;

    /* Parsing mutates the header. Reparse once on body completion rather than
     * retaining pointers into a growing input buffer across poll iterations. */
    char header[HEADER_MAX + 1];
    memcpy(header, b->data, c->header_len);
    header[c->header_len] = 0;
    Request req = {0};
    bool expect = false;
    int status = parse_headers(header, &req, &expect);
    if (status) { fail(c, status); return; }
    c->body_len = req.length;
    size_t total = c->header_len + req.length;
    if (b->len < total) {
        if (expect) {
            put(&c->output, "HTTP/1.1 100 Continue\r\n\r\n");
            c->write_deadline = c->deadline;
        }
        return;
    }
    req.body = b->data + c->header_len;
    handle(c, &req);
    if (c->ws && b->len > total) {
        b->len -= total;
        memmove(b->data, b->data + total, b->len);
        ws_read(c);
    } else release(b);
}

static bool nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static int listen_socket(void) {
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = htons(config.port)};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_port = htons(config.port)};
    bool ipv4 = inet_pton(AF_INET, config.bind_addr, &v4.sin_addr) == 1;
    if (!ipv4) inet_pton(AF_INET6, config.bind_addr, &v6.sin6_addr);
    struct sockaddr *addr = ipv4 ? (struct sockaddr *)&v4 : (struct sockaddr *)&v6;
    int fd = socket(addr->sa_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int on = 1;
    if (!nonblocking(fd) || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0 ||
        bind(fd, addr, ipv4 ? sizeof(v4) : sizeof(v6)) < 0 || listen(fd, SOMAXCONN) < 0) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    return fd;
}

static bool retryable(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static bool accept_clients(int listener) {
    int accepted = 0;
    for (int i = 0; i < config.connections && accepted < 32 && !stopping; i++) {
        Conn *c = &clients[i];
        if (c->fd >= 0) continue;
        struct sockaddr_storage peer;
        socklen_t size = sizeof(peer);
        int fd = accept(listener, (struct sockaddr *)&peer, &size);
        if (fd < 0) {
            if (retryable()) return true;
            log_event(WARN, "accept", "errno", errno);
            return false;
        }
        accepted++;
        const void *src = peer.ss_family == AF_INET ?
            (const void *)&((struct sockaddr_in *)&peer)->sin_addr :
            (const void *)&((struct sockaddr_in6 *)&peer)->sin6_addr;
        if (!nonblocking(fd) || !inet_ntop(peer.ss_family, src, c->ip, sizeof(c->ip))) {
            close(fd);
            continue;
        }
        c->fd = fd;
        c->deadline = now_ms() + config.timeout * 1000;
    }
    return true;
}

static void disconnect(Conn *c) {
    close(c->fd);
    release(&c->input);
    release(&c->output);
    release(&c->fragments);
    *c = (Conn){.fd = -1};
}

static void read_client(Conn *c) {
    char data[16384];
    ssize_t n = recv(c->fd, data, sizeof(data), 0);
    if (n < 0 && retryable()) return;
    if (n <= 0) {
        if (!n && !c->ws && c->input.len) fail(c, 400);
        else disconnect(c);
        return;
    }
    size_t previous = c->input.len;
    append(&c->input, data, (size_t)n);
    if (c->input.failed) { disconnect(c); return; }
    if (c->ws) ws_read(c);
    else http_read(c, previous);
}

static void write_client(Conn *c) {
    Buf *b = &c->output;
    ssize_t n = write(c->fd, b->data + c->sent, b->len - c->sent);
    if (n < 0 && retryable()) return;
    if (n <= 0) { disconnect(c); return; }
    c->sent += (size_t)n;
    if (c->sent == b->len) {
        release(b);
        c->sent = 0;
        c->write_deadline = 0;
        if (c->closing) {
            /* An early HTTP error can leave request bytes queued. Drain a bounded
             * amount so close does not reset the connection before the reply. */
            if (!c->ws && c->input.len) {
                char discard[16384];
                for (int i = 0; i < 4; i++)
                    if (recv(c->fd, discard, sizeof(discard), 0) <= 0) break;
            }
            disconnect(c);
        }
    }
}

static void check_client(Conn *c, int64_t now, bool draining) {
    if (!c->closing) {
        if (draining && c->ws) ws_close(c, 1001);
        else if (draining && !c->input.len) { disconnect(c); return; }
        else if (now >= c->deadline) {
            if (!c->ws) fail(c, 408);
            else if (c->pinged) ws_close(c, 1001);
            else ws_ping(c);
        }
    }
    if (c->output.failed || (c->output.len && now >= c->write_deadline)) disconnect(c);
}

static int serve(int listener, struct pollfd *fds) {
    int64_t next_cleanup = now_ms(), shutdown_at = 0, accept_after = 0;
    int result = EXIT_SUCCESS;
    for (;;) {
        int64_t now = now_ms();
        if (stopping && listener >= 0) {
            close(listener);
            listener = -1;
            shutdown_at = now + 5000;
            log_event(INFO, "shutdown", "signal", stopping);
        }
        if (shutdown_at && now >= shutdown_at) break;
        if (!shutdown_at && now >= next_cleanup) {
            cleanup();
            next_cleanup = now + 3600000;
        }
        int active = 0;
        /* Bound signal latency even if a signal arrives just before poll(). */
        int64_t wake = now + 250;
        if (shutdown_at && shutdown_at < wake) wake = shutdown_at;
        for (int i = 0; i < config.connections; i++) {
            Conn *c = &clients[i];
            struct pollfd *p = &fds[i+1];
            if (c->fd >= 0) check_client(c, now, shutdown_at != 0);
            p->fd = c->fd;
            if (c->fd < 0) continue;
            active++;
            p->events = c->closing ? 0 : POLLIN;
            if (!c->closing && c->deadline < wake) wake = c->deadline;
            if (c->output.len) {
                p->events |= POLLOUT;
                if (c->write_deadline < wake) wake = c->write_deadline;
            }
        }
        if (shutdown_at && !active) break;
        fds[0].fd = active < config.connections && now >= accept_after ? listener : -1;
        fds[0].events = POLLIN;
        int rc = poll(fds, config.connections + 1, (int)(wake - now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            log_event(ERROR, "poll", "errno", rc < 0 ? errno : EIO);
            result = EXIT_FAILURE;
            break;
        }
        if (!rc) continue;
        for (int i = 0; i < config.connections; i++) {
            short events = fds[i+1].revents;
            if (!events) continue;
            Conn *c = &clients[i];
            if (events & (POLLERR | POLLNVAL | POLLHUP)) { disconnect(c); continue; }
            if (events & POLLIN) read_client(c);
            if (c->fd >= 0 && !c->output.failed && (events & POLLOUT)) write_client(c);
        }
        /* A full descriptor table leaves the listener readable on every poll. */
        if ((fds[0].revents & POLLIN) && !accept_clients(listener)) accept_after = now_ms() + 1000;
    }
    if (listener >= 0) close(listener);
    for (int i = 0; i < config.connections; i++)
        if (clients[i].fd >= 0) disconnect(&clients[i]);
    return result;
}

static void stop(int sig) {
    stopping = sig;
}

int main(void) {
    if (!configure()) return EXIT_FAILURE;
    struct sigaction action = {.sa_handler = stop};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) || sigaction(SIGINT, &action, NULL) ||
        signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        log_event(ERROR, "signal_setup", "errno", errno);
        return EXIT_FAILURE;
    }
    int result = EXIT_FAILURE;
    clients = calloc(config.connections, sizeof(*clients));
    struct pollfd *fds = calloc(config.connections + 1, sizeof(*fds));
    if (!clients || !fds) log_event(ERROR, "allocation", "errno", ENOMEM);
    else if (!db_open()) log_event(ERROR, "db_open", "failed", 1);
    else {
        for (int i = 0; i < config.connections; i++) clients[i].fd = -1;
        int listener = listen_socket();
        if (listener < 0) log_event(ERROR, "listen", "errno", errno);
        else {
            log_event(INFO, "listening", "port", config.port);
            result = serve(listener, fds);
        }
    }
    db_close();
    free(fds);
    free(clients);
    return result;
}
