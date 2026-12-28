#ifndef RELAY_H
#define RELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sqlite3.h>

#define HEADER_MAX 16384
#define ID_LEN 32
#define APP_MAX 128
#define PAGE_MAX 1000
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
    const char *bind_addr, *path;
    int port, ttl, rate, level, connections, timeout;
    size_t max_bytes;
} Config;
extern Config config;
enum { DEBUG, INFO, WARN, ERROR };
void log_event(int level, const char *event, const char *key, int value);
int64_t now_ms(void);
bool decimal(const char *s, int64_t *out);
bool allow_request(const char *key);

typedef struct {
    char *data;
    size_t len, cap;
    bool failed;
} Buf;
void release(Buf *b);
void append(Buf *b, const void *data, size_t len);
void put(Buf *b, const char *s);
void printbuf(Buf *b, const char *fmt, ...) __attribute__((format(printf,2,3)));
void quote(Buf *b, const char *s);
bool utf8(const char *s, size_t n);
bool base64(const char *s, size_t exact);

typedef struct Node {
    char type; /* opening delimiter, 'n' for numbers, or initial of literal */
    const char *key, *str, *raw;
    size_t len;
    struct Node *child, *next;
} Node;
typedef struct {
    Node *nodes;
    char *strings;
    bool plaintext;
} Json;
Node *parse_json(Json *j, const char *s, size_t len);
void free_json(Json *j);
Node *field(const Node *node, const char *key);
const char *string(const Node *node, const char *key);

typedef struct {
    char id[ID_LEN+1], group[ID_LEN+1], app[APP_MAX+1];
} Device;
typedef struct {
    char *method, *path, *query, *auth, *ws_key, *ws_version;
    bool upgrade, connection_upgrade;
    size_t length;
    const char *body;
} Request;
typedef struct {
    int fd;
    char ip[64];
    Buf input, output, fragments;
    size_t sent, header_len, body_len;
    int64_t deadline, write_deadline;
    bool ws, closing, pinged;
    unsigned fragment_type;
    Device device;
} Conn;
extern Conn *clients;
void respond(Conn *c, int status, const char *body);
void fail(Conn *c, int status);
void handle(Conn *c, Request *req);
void upgrade(Conn *c, const Request *req);
void ws_read(Conn *c);
void ws_close(Conn *c, unsigned code);
void ws_ping(Conn *c);
void push(const char *app, const char *recipient, const Buf *message);

typedef sqlite3_int64 Id;
bool db_open(void);
void db_close(void);
bool execute(const char *sql);
void cleanup(void);
sqlite3_stmt *query(const char *sql, const char *types, ...);
int step(sqlite3_stmt *st);
bool change(sqlite3_stmt *st);
const char *text(sqlite3_stmt *st, int col);
bool authenticate(const char *token, Device *user);
int registration(Node *body, Buf *out);
int pairing_code(const Device *user, Buf *out);
int redeem(const Device *user, const char *code, Buf *out);
int devices(const Device *user, bool peers, Buf *out);
int subscriptions(const Device *user, const char *topic, bool remove, Buf *out);
int enqueue(const Device *user, Node *body, Buf *out);
int pull(const Device *user, Id since, int limit, Buf *out);
int ack(const Device *user, Id id, Buf *out);

#endif
