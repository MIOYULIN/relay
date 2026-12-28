#include "relay.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* All connection buffers share a budget, including slow WebSocket readers. */
#define BUFFER_BUDGET (512u * 1024 * 1024)
static size_t allocated;

void release(Buf *b) {
    allocated -= b->cap;
    free(b->data);
    *b = (Buf){0};
}

static bool reserve(Buf *b, size_t n) {
    if (b->failed || n >= BUFFER_BUDGET - b->len) return !(b->failed = true);
    size_t need = b->len + n + 1;
    if (need <= b->cap) return true;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < need) cap *= 2;
    char *p = cap - b->cap <= BUFFER_BUDGET - allocated ? realloc(b->data, cap) : NULL;
    if (!p) {
        b->failed = true;
        return false;
    }
    allocated += cap - b->cap;
    b->data = p;
    b->cap = cap;
    return true;
}

void append(Buf *b, const void *data, size_t len) {
    if (!reserve(b, len)) return;
    if (len) memcpy(b->data + b->len, data, len);
    b->len += len;
    b->data[b->len] = 0;
}

void put(Buf *b, const char *s) { append(b, s, strlen(s)); }

void printbuf(Buf *b, const char *fmt, ...) {
    va_list ap, tmp;
    va_start(ap, fmt);
    va_copy(tmp, ap);
    int n = vsnprintf(NULL, 0, fmt, tmp);
    va_end(tmp);
    if (n < 0) b->failed = true;
    else if (reserve(b, (size_t)n)) {
        vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap);
        b->len += (size_t)n;
    }
    va_end(ap);
}

void quote(Buf *b, const char *s) {
    if (!s) { put(b, "null"); return; }
    put(b, "\"");
    for (; *s; ++s) {
        if (*s == '\\' || *s == '"') put(b, "\\");
        if ((unsigned char)*s < 32) printbuf(b, "\\u%04x", (unsigned char)*s);
        else append(b, s, 1);
    }
    put(b, "\"");
}

bool decimal(const char *s, int64_t *out) {
    if (!s || !*s) return false;
    int64_t n = 0;
    while (*s) {
        int d = *s++ - '0';
        if (d < 0 || d > 9 || n > (INT64_MAX - d) / 10) return false;
        n = n * 10 + d;
    }
    *out = n;
    return true;
}

bool base64(const char *s, size_t exact) {
    if (!s) return false;
    size_t n = strlen(s);
    if (!n || n % 4) return false;
    size_t pad = (s[n-1] == '=') + (s[n-2] == '=');
    int last = 0;
    for (size_t i = 0; i < n - pad; i++) {
        unsigned char ch = s[i];
        if (ch >= 'A' && ch <= 'Z') last = ch - 'A';
        else if (ch >= 'a' && ch <= 'z') last = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9') last = ch - '0' + 52;
        else if (ch == '+' || ch == '/') last = ch == '+' ? 62 : 63;
        else return false;
    }
    if ((pad == 1 && (last & 3)) || (pad == 2 && (last & 15))) return false;
    size_t bytes = n / 4 * 3 - pad;
    return exact ? bytes == exact : bytes >= 16;
}

bool utf8(const char *s, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    while (n) {
        unsigned u = *p++;
        n--;
        if (u < 128) continue;
        if (u < 194 || u > 244) return false;
        unsigned count = u < 224 ? 1 : u < 240 ? 2 : 3;
        if (n < count) return false;
        u &= 63u >> count;
        n -= count;
        for (unsigned i = 0; i < count; i++) {
            if ((*p & 192) != 128) return false;
            u = u * 64 + (*p++ & 63);
        }
        if ((count == 2 && u < 2048) || (count == 3 && u < 65536) ||
            (u >= 0xd800 && u <= 0xdfff) || u > 0x10ffff) return false;
    }
    return true;
}

typedef struct {
    const char *p, *end;
    char *dst;
    Node *next, *limit;
    Json *json;
} Parser;

static void space(Parser *p) {
    while (p->p < p->end && strchr(" \t\r\n", *p->p)) p->p++;
}

static bool take(Parser *p, char c) {
    if (p->p == p->end || *p->p != c) return false;
    p->p++;
    return true;
}

static int hex4(Parser *p) {
    if (p->end - p->p < 4) return -1;
    int v = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned char c = *p->p++;
        if (!isxdigit(c)) return -1;
        v = v * 16 + (isdigit(c) ? c - '0' : tolower(c) - 'a' + 10);
    }
    return v;
}

static bool unicode(Parser *p) {
    int u = hex4(p);
    /* Decoded strings are passed to C and SQLite as NUL-terminated text. */
    if (u <= 0 || (u >= 0xdc00 && u <= 0xdfff)) return false;
    if (u >= 0xd800 && u <= 0xdbff) {
        if (!take(p, '\\') || !take(p, 'u')) return false;
        int lo = hex4(p);
        if (lo < 0xdc00 || lo > 0xdfff) return false;
        u = 65536 + (u - 0xd800) * 1024 + lo - 0xdc00;
    }
    if (u < 128) *p->dst++ = (char)u;
    else {
        int count = u < 2048 ? 1 : u < 65536 ? 2 : 3;
        *p->dst++ = (char)((count == 1 ? 192 : count == 2 ? 224 : 240) | (u >> (6*count)));
        while (count) *p->dst++ = (char)(128 | ((u >> (6 * --count)) & 63));
    }
    return true;
}

static char *parse_string(Parser *p) {
    if (!take(p, '"')) return NULL;
    char *s = p->dst;
    while (p->p < p->end) {
        unsigned char c = *p->p++;
        if (c < 32) return NULL;
        if (c == '"') { *p->dst++ = 0; return s; }
        if (c != '\\') { *p->dst++ = (char)c; continue; }
        if (p->p == p->end) return NULL;
        if (take(p, 'u')) {
            if (!unicode(p)) return NULL;
        } else {
            const char escapes[] = "\"\\/bfnrt";
            const char *e = strchr(escapes, *p->p++);
            if (!e) return NULL;
            *p->dst++ = "\"\\/\b\f\n\r\t"[e - escapes];
        }
    }
    return NULL;
}

Node *field(const Node *node, const char *key) {
    if (node && node->type == '{')
        for (Node *v = node->child; v; v = v->next)
            if (!strcmp(v->key, key)) return v;
    return NULL;
}

const char *string(const Node *node, const char *key) {
    Node *v = field(node, key);
    return v && v->type == '"' ? v->str : NULL;
}

static bool digits(Parser *p) {
    const char *start = p->p;
    while (p->p < p->end && isdigit((unsigned char)*p->p)) p->p++;
    return p->p > start;
}

static Node *value(Parser *p, unsigned depth) {
    space(p);
    if (depth > 32 || p->p == p->end || p->next == p->limit) return NULL;
    Node *v = p->next++;
    v->raw = p->p;
    v->type = *p->p;
    if (v->type == '{' || v->type == '[') {
        bool obj = *p->p++ == '{';
        char end = obj ? '}' : ']';
        Node **tail = &v->child;
        unsigned keys = 0;
        space(p);
        if (!take(p, end)) for (;;) {
            const char *key = NULL;
            if (obj) {
                space(p);
                key = parse_string(p);
                if (!key || ++keys > 64 || strlen(key) > 256 || field(v, key)) return NULL;
                if (!strcasecmp(key, "payload") || !strcasecmp(key, "plaintext") ||
                    !strcasecmp(key, "text") || !strcasecmp(key, "plain_text") ||
                    !strcasecmp(key, "body") || !strcasecmp(key, "content")) p->json->plaintext = true;
                space(p);
                if (!take(p, ':')) return NULL;
            }
            Node *child = value(p, depth+1);
            if (!child) return NULL;
            child->key = key;
            *tail = child;
            tail = &child->next;
            space(p);
            if (take(p, end)) break;
            if (!take(p, ',')) return NULL;
        }
    } else if (v->type == '"') {
        v->str = parse_string(p);
        if (!v->str) return NULL;
    } else if (v->type == 't' || v->type == 'f' || v->type == 'n') {
        const char *lit = v->type == 't' ? "true" : v->type == 'f' ? "false" : "null";
        while (*lit) if (!take(p, *lit++)) return NULL;
        if (v->type == 'n') v->type = '0';
    } else {
        v->type = 'n';
        take(p, '-');
        if (!take(p, '0') && !digits(p)) return NULL;
        if (take(p, '.') && !digits(p)) return NULL;
        if (take(p, 'e') || take(p, 'E')) {
            if (!take(p, '+')) take(p, '-');
            if (!digits(p)) return NULL;
        }
    }
    v->len = (size_t)(p->p - v->raw);
    return v;
}

Node *parse_json(Json *j, const char *s, size_t len) {
    if (!len || memchr(s, 0, len) || !utf8(s, len)) return NULL;
    size_t count = len / 2 + 1;
    if (count > 65536) count = 65536;
    j->nodes = calloc(count, sizeof(Node));
    j->strings = malloc(len+1);
    if (!j->nodes || !j->strings) return NULL;
    Parser p = {s, s+len, j->strings, j->nodes, j->nodes+count, j};
    Node *root = value(&p, 0);
    space(&p);
    return p.p == p.end ? root : NULL;
}

void free_json(Json *j) {
    free(j->strings);
    free(j->nodes);
}
