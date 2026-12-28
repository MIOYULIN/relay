#ifndef RELAY_CLIENT_INTERNAL_H
#define RELAY_CLIENT_INTERNAL_H

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/relay.h"
#include "client_json.h"
#include "relay.h"

#define RELAY_BODY_MAX (64u * 1024 * 1024)

struct relay_client {
    char host[256], port[6], authority[264];
    char app[APP_MAX+1], name[257], id[ID_LEN+1], token[65];
    relay_key *key;
};

typedef struct {
    Buf wire;
    Json json;
    Node *root;
} Reply;

static inline int relay_fail(relay_error err, int rc, const char *message) {
    if (err) snprintf(err, sizeof(relay_error), "%s", message);
    return rc;
}

static inline bool relay_number(Node *n, int64_t *out) {
    char buf[21] = {0};
    if (!n || n->type != 'n' || n->len >= sizeof(buf)) return false;
    memcpy(buf, n->raw, n->len);
    return decimal(buf, out);
}

bool relay_label(const char *s, size_t max, bool allow_pipe);
int relay_load_or_create(const char *path, relay_key **out, relay_error err);
int relay_decode(const relay_key *key, Node *env, const char *peer, const char *app,
                 const char *recipient, const char *topic, unsigned char **data,
                 size_t *len, unsigned char id[16], relay_error err);
void relay_remember(const unsigned char id[16]);
int relay_url(relay_client *c, const char *url, relay_error err);
int relay_request(relay_client *c, const char *path, const Buf *body, Reply *r, relay_error err);
void relay_reply_free(Reply *r);

#endif
