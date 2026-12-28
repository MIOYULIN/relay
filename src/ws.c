#include "relay.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

void upgrade(Conn *c, const Request *req) {
    if (!req->upgrade || !req->connection_upgrade || !req->ws_version ||
        strcmp(req->ws_version, "13") || !base64(req->ws_key, 16)) {
        fail(c, 400); return;
    }
    char key[64];
    int n = snprintf(key, sizeof(key), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", req->ws_key);
    unsigned char digest[20], accept[29];
    if (n != 60 || EVP_Digest(key, (size_t)n, digest, NULL, EVP_sha1(), NULL) != 1 ||
        EVP_EncodeBlock(accept, digest, 20) != 28) { fail(c, 500); return; }
    printbuf(&c->output, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept);
    c->ws = true;
    c->deadline = c->write_deadline = now_ms() + config.timeout * 1000;
    log_event(INFO, "http", "status", 101);
}

static void frame(Conn *c, unsigned op, const void *data, size_t n) {
    if (c->closing) return;
    Buf *b = &c->output;
    if (c->sent) {
        b->len -= c->sent;
        memmove(b->data, b->data + c->sent, b->len);
        c->sent = 0;
    }
    if (b->len + n > config.max_bytes * 2 + HEADER_MAX) {
        b->failed = true;
        return;
    }
    if (!b->len) c->write_deadline = now_ms() + config.timeout * 1000;
    unsigned char head[10] = {128 | op, 0};
    int ext = n < 126 ? 0 : n <= 65535 ? 2 : 8;
    head[1] = ext == 0 ? n : ext == 2 ? 126 : 127;
    for (int i = 0; i < ext; i++) head[1+ext-i] = (uint64_t)n >> (8*i);
    append(b, head, 2+ext);
    append(b, data, n);
    if (op == 8) c->closing = true;
}

void ws_ping(Conn *c) {
    frame(c, 9, NULL, 0);
    c->pinged = true;
    c->deadline = now_ms() + config.timeout * 1000;
}

void ws_close(Conn *c, unsigned code) {
    unsigned char reason[] = {code >> 8, code & 255};
    frame(c, 8, reason, 2);
}

void push(const char *app, const char *recipient, const Buf *message) {
    for (int i = 0; i < config.connections; i++) {
        Conn *c = clients + i;
        if (!c->ws || c->closing || strcmp(c->device.app, app) || strcmp(c->device.id, recipient)) continue;
        if (message->failed) ws_close(c, 1011);
        else frame(c, 1, message->data, message->len);
    }
}

static void consume(Conn *c, unsigned op, bool fin, unsigned char *data, size_t n) {
    c->deadline = now_ms() + config.timeout * 1000;
    c->pinged = false;
    switch (op) {
    case 8:
        if (n == 1) { ws_close(c, 1002); return; }
        if (n >= 2) {
            unsigned code = data[0]*256 + data[1];
            if (code < 1000 || code >= 5000 || (code > 1014 && code < 3000) ||
                code == 1004 || code == 1005 || code == 1006) { ws_close(c, 1002); return; }
            if (!utf8((char *)data+2, n-2)) { ws_close(c, 1007); return; }
        }
        frame(c, 8, data, n);
        return;
    case 9: frame(c, 10, data, n); return;
    case 10: return;
    default: break;
    }
    /* This endpoint is push-only. Validate but never enqueue client data. */
    if (op) c->fragment_type = op;
    append(&c->fragments, data, n);
    if (c->fragments.failed) { ws_close(c, 1011); return; }
    if (fin) {
        if (c->fragment_type == 1 && !utf8(c->fragments.data, c->fragments.len)) ws_close(c, 1007);
        release(&c->fragments);
        c->fragment_type = 0;
    }
}

void ws_read(Conn *c) {
    Buf *b = &c->input;
    size_t offset = 0;
    while (!c->closing && !c->output.failed && b->len-offset >= 2) {
        unsigned char *p = (unsigned char *)b->data + offset;
        size_t left = b->len-offset;
        unsigned op = p[0] & 15;
        bool fin = p[0] & 128;
        uint64_t n = p[1] & 127;
        if ((p[0] & 112) || !(p[1] & 128) || (op > 2 && op < 8) || op > 10 ||
            (op >= 8 && (!fin || n > 125)) || (op < 8 && (!!op == !!c->fragment_type))) {
            ws_close(c, 1002); return;
        }
        size_t ext = n == 126 ? 2 : n == 127 ? 8 : 0;
        if (left < 2+ext) break;
        if (ext) {
            n = 0;
            for (size_t i = 0; i < ext; i++) n = (n << 8) | p[2+i];
            if (n < 126 || (ext == 8 && (n <= 65535 || n > INT64_MAX))) {
                ws_close(c, 1002); return;
            }
        }
        if (op < 8 && n > config.max_bytes - c->fragments.len) { ws_close(c, 1009); return; }
        if (left < 6+ext+n) break;
        unsigned char *mask = p + 2+ext, *data = mask+4;
        for (size_t i = 0; i < n; i++) data[i] ^= mask[i%4];
        consume(c, op, fin, data, (size_t)n);
        offset += 6+ext+(size_t)n;
    }
    if (offset) {
        b->len -= offset;
        if (!b->len) release(b);
        else memmove(b->data, b->data+offset, b->len);
    }
}
