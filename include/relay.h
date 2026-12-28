#ifndef LIBRELAY_H
#define LIBRELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Synchronous API. Serialize calls across the process (shared replay FIFO and
 * buffer budget). Inputs are borrowed for the call. On failure, functions
 * return a nonzero code and write a diagnostic to err if non-NULL. Use output
 * values only on success, except for the pull cursor as described below. */
typedef char relay_error[256];
enum {
    RELAY_OK, RELAY_INVALID, RELAY_MEMORY, RELAY_IO, RELAY_PERMISSIONS,
    RELAY_CRYPTO, RELAY_AUTH, RELAY_EXPIRED, RELAY_REPLAY, RELAY_UNSUPPORTED,
    RELAY_HTTP, RELAY_PROTOCOL, RELAY_NO_PEER, RELAY_CALLBACK
};

typedef struct evp_pkey_st relay_key;
typedef struct relay_client relay_client;

/* generate/load give the caller a key to release with relay_key_free.
 * File format: 32 raw X25519 private bytes (unencrypted). Save replaces
 * atomically with mode 0600. Load requires an owned, regular, non-symlink
 * file with exactly 0600; group/other permissions are a hard error. */
int relay_key_generate(relay_key **out, relay_error err);
int relay_key_save(const relay_key *key, const char *path, relay_error err);
int relay_key_load(const char *path, relay_key **out, relay_error err);
int relay_key_public(const relay_key *key, char out[45], relay_error err);
void relay_key_free(relay_key *key);

/* peer is a base64 X25519 public key. HKDF-SHA256 uses the raw 16-byte
 * msg_id as salt and "relay/v1" (no NUL) as info. Ciphertext ends in the
 * 16-byte Poly1305 tag. AAD: app|sender|recipient|topic|ts|base64(msg_id).
 * NULL topic means empty. open reads sender from the authenticated envelope;
 * supply the corresponding trusted peer key. It enforces +/-300 seconds and
 * remembers the last 4096 accepted IDs in process memory, not across restarts.
 * Caller frees *json and *data with free(). *data has an extra NUL byte not
 * included in *len; binary data may contain embedded NULs. */
int relay_seal(const relay_key *key, const void *data, size_t len, const char *peer,
               const char *app, const char *sender, const char *recipient,
               const char *topic, char **json, relay_error err);
int relay_open(const relay_key *key, const char *json, const char *peer,
               const char *app, const char *recipient, const char *topic,
               unsigned char **data, size_t *len, relay_error err);

/* http://host[:port] only; https:// returns RELAY_UNSUPPORTED. Use loopback
 * or an authenticated tunnel: HTTP exposes bearer tokens and allows public
 * key substitution. Peer discovery trusts relayd. create loads or creates
 * key_path, copies configuration, and returns a client owned by the caller.
 * Register once per client; device ID/token are not persisted. The returned
 * device ID is borrowed until destroy (NULL before registration). */
int relay_client_create(const char *base_url, const char *app_id, const char *name,
                        const char *key_path, relay_client **out, relay_error err);
void relay_client_destroy(relay_client *client);
const char *relay_device_id(const relay_client *client);
int relay_register(relay_client *client, relay_error err);
int relay_pair_create(relay_client *client, char code[7], relay_error err);
int relay_pair_redeem(relay_client *client, const char *code, relay_error err);

typedef struct {
    char device_id[33], name[257], public_key[45];
} relay_peer;
/* Caller frees the array with free(); no nested allocations. */
int relay_peers(relay_client *client, relay_peer **out, size_t *count, relay_error err);

/* DIRECT: one ID. BROADCAST: no IDs, seal for every current peer. TOPIC:
 * give a topic and explicit subscribed peer IDs (relayd exposes no subscriber
 * directory). Only same-group peer keys are discoverable for send and pull. */
typedef struct {
    enum { RELAY_DIRECT, RELAY_BROADCAST, RELAY_TOPIC } kind;
    const char *const *ids;
    size_t count;
    const char *topic;
} relay_route;
int relay_send_bytes(relay_client *client, relay_route route, const void *data,
                     size_t len, relay_error err);
int relay_send_text(relay_client *client, relay_route route, const char *text, relay_error err);
int relay_subscribe(relay_client *client, const char *topic, relay_error err);
int relay_unsubscribe(relay_client *client, const char *topic, relay_error err);
int relay_ack(relay_client *client, int64_t id, relay_error err);

/* Poll one page (limit 1..1000). Start *cursor at 0. Callback arguments are
 * borrowed until it returns; topic is NULL for non-topic messages. Do not
 * reenter the library. Return zero to accept, nonzero to stop without caching
 * or acking this message. On any failure *cursor still identifies the last
 * accepted message, even if its automatic ack failed (retry relay_ack by ID).
 * Re-polling an accepted, unacked message without advancing returns REPLAY. */
typedef int (*relay_receive)(int64_t id, const char *sender, const char *topic,
                             const unsigned char *data, size_t len, void *context);
int relay_pull(relay_client *client, int64_t *cursor, int limit, bool auto_ack,
               relay_receive receive, void *context, relay_error err);

#endif
