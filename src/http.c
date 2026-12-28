#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include "client.h"

int relay_url(relay_client *c, const char *url, relay_error err) {
    if (!url || strncasecmp(url, "http://", 7))
        return relay_fail(err, RELAY_UNSUPPORTED, "only http:// is supported; no TLS");
    url += 7;
    size_t n = strlen(url);
    if (n && url[n-1] == '/') n--;
    if (!n || n >= sizeof(c->authority)) goto invalid;
    memcpy(c->authority, url, n);
    c->authority[n] = 0;
    const char *host = c->authority, *port = NULL;
    bool ipv6 = *host == '[';
    if (ipv6) {
        const char *end = strchr(++host, ']');
        if (!end || (end[1] && end[1] != ':')) goto invalid;
        n = (size_t)(end - host);
        if (end[1]) port = end+2;
    } else {
        n = strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_");
        if (host[n] && host[n] != ':') goto invalid;
        if (host[n]) port = host+n+1;
    }
    if (!n || n >= sizeof(c->host)) goto invalid;
    memcpy(c->host, host, n);
    c->host[n] = 0;
    struct in6_addr addr;
    if (ipv6 && inet_pton(AF_INET6, c->host, &addr) != 1) goto invalid;
    int64_t number;
    if (port && (strlen(port) > 5 || !decimal(port, &number) || !number || number > 65535)) goto invalid;
    strcpy(c->port, port ? port : "80");
    return RELAY_OK;
invalid:
    return relay_fail(err, RELAY_INVALID, "expected http://host[:port]");
}

static int64_t millis(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec*1000 + t.tv_nsec/1000000;
}

static bool ready(int fd, short events, int64_t deadline) {
    struct pollfd p = {.fd = fd, .events = events};
    for (;;) {
        int64_t left = deadline - millis();
        if (left <= 0) return false;
        int rc = poll(&p, 1, (int)left);
        if (rc >= 0 || errno != EINTR) return rc > 0;
    }
}

static int dial(const relay_client *c, int64_t deadline) {
    struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV}, *list;
    if (getaddrinfo(c->host, c->port, &hints, &list)) return -1;
    int fd = -1;
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        int status;
        socklen_t len = sizeof(status);
        if (!fcntl(fd, F_SETFD, FD_CLOEXEC) && !fcntl(fd, F_SETFL, O_NONBLOCK) &&
            (!connect(fd, a->ai_addr, a->ai_addrlen) || errno == EINPROGRESS) &&
            ready(fd, POLLOUT, deadline) && !getsockopt(fd, SOL_SOCKET, SO_ERROR, &status, &len) && !status)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

static bool send_buf(int fd, const Buf *b, int64_t deadline) {
    size_t sent = 0;
    while (sent < b->len) {
        if (!ready(fd, POLLOUT, deadline)) return false;
        ssize_t n = send(fd, b->data+sent, b->len-sent, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

/* relayd always supplies exactly one Content-Length and closes the socket. */
static bool headers(char *s, int *status, size_t *length) {
    char *line = strstr(s, "\r\n");
    if (!line || line-s < 12 || (strncmp(s, "HTTP/1.1 ", 9) && strncmp(s, "HTTP/1.0 ", 9)) ||
        strspn(s+9, "0123456789") != 3 || (s[12] != ' ' && s[12] != '\r')) return false;
    *status = atoi(s+9);
    int64_t bytes = -1;
    for (line += 2; *line != '\r';) {
        char *end = strstr(line, "\r\n");
        if (!end) return false;
        *end = 0;
        char *colon = strchr(line, ':');
        if (!colon || colon == line || (size_t)(colon-line) != strcspn(line, " \t:")) return false;
        *colon++ = 0;
        if (!strcasecmp(line, "Transfer-Encoding")) return false;
        if (!strcasecmp(line, "Content-Length")) {
            colon += strspn(colon, " \t");
            if (bytes >= 0 || !decimal(colon, &bytes)) return false;
        }
        line = end+2;
    }
    if (bytes < 0 || bytes > RELAY_BODY_MAX + 2*HEADER_MAX) return false;
    *length = (size_t)bytes;
    return true;
}

static int read_reply(int fd, int64_t deadline, Reply *r, relay_error err) {
    Buf *b = &r->wire;
    size_t offset = 0, length = 0;
    int status = 0;
    while (!offset || b->len < offset+length) {
        char chunk[16384];
        if (!ready(fd, POLLIN, deadline)) return relay_fail(err, RELAY_IO, "HTTP read timeout");
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return relay_fail(err, RELAY_IO, "incomplete HTTP response");
        append(b, chunk, (size_t)n);
        if (b->failed) return relay_fail(err, RELAY_MEMORY, "out of memory");
        if (!offset) {
            char *end = strstr(b->data, "\r\n\r\n");
            if (!end && b->len < HEADER_MAX) continue;
            if (!end || (offset = (size_t)(end-b->data)+4) > HEADER_MAX ||
                !headers(b->data, &status, &length))
                return relay_fail(err, RELAY_PROTOCOL, "invalid or unsupported HTTP headers");
        }
    }
    if (b->len != offset+length) return relay_fail(err, RELAY_PROTOCOL, "HTTP length mismatch");
    r->root = parse_json(&r->json, b->data+offset, length);
    if (status != 200 && status != 201) {
        Node *error = field(r->root, "error");
        const char *code = string(error, "code"), *message = string(error, "message");
        if (err) snprintf(err, sizeof(relay_error), "HTTP %d %s: %s", status,
                          code ? code : "error", message ? message : "request rejected");
        return RELAY_HTTP;
    }
    if (!r->root || r->root->type != '{' || r->json.plaintext)
        return relay_fail(err, RELAY_PROTOCOL, "invalid relay JSON response");
    return RELAY_OK;
}

void relay_reply_free(Reply *r) {
    if (r->json.strings && r->root) OPENSSL_cleanse(r->json.strings, r->root->len);
    free_json(&r->json);
    if (r->wire.data) OPENSSL_cleanse(r->wire.data, r->wire.len);
    release(&r->wire);
}

int relay_request(relay_client *c, const char *path, const Buf *body, Reply *r, relay_error err) {
    bool registration = !strcmp(path, "/v1/devices");
    if (!c || (!registration && !*c->token)) return relay_fail(err, RELAY_INVALID, "register first");
    if (body && body->failed) return relay_fail(err, RELAY_MEMORY, "out of memory");
    if (body && body->len > RELAY_BODY_MAX) return relay_fail(err, RELAY_INVALID, "request exceeds 64 MiB");
    Buf h = {0};
    printbuf(&h, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nContent-Type: application/json\r\n"
             "Content-Length: %zu\r\n", body ? "POST" : "GET", path, c->authority, body ? body->len : 0);
    if (!registration) printbuf(&h, "Authorization: Bearer %s\r\n", c->token);
    put(&h, "\r\n");
    int64_t deadline = millis()+30000;
    int fd = h.failed ? -1 : dial(c, deadline);
    int rc;
    if (h.failed) rc = relay_fail(err, RELAY_MEMORY, "out of memory");
    else if (fd < 0) rc = relay_fail(err, RELAY_IO, "cannot connect to relay");
    else if (!send_buf(fd, &h, deadline) || (body && !send_buf(fd, body, deadline)))
        rc = relay_fail(err, RELAY_IO, "HTTP send failed");
    else rc = read_reply(fd, deadline, r, err);
    if (fd >= 0) close(fd);
    if (h.data) OPENSSL_cleanse(h.data, h.len);
    release(&h);
    return rc;
}
