#include <inttypes.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <time.h>
#include "client.h"

static unsigned char seen[4096][16];
static size_t used, next_id;

void relay_remember(const unsigned char id[16]) {
    memcpy(seen[next_id], id, 16);
    next_id = (next_id + 1) % COUNT(seen);
    if (used < COUNT(seen)) used++;
}

bool relay_label(const char *s, size_t max, bool allow_pipe) {
    if (!s || !*s || strlen(s) > max || !utf8(s, strlen(s))) return false;
    bool nonblank = false;
    for (; *s; s++) {
        if ((unsigned char)*s < 32 || *s == 127 || (!allow_pipe && *s == '|')) return false;
        if (*s != ' ') nonblank = true;
    }
    return nonblank;
}

static bool valid_context(const relay_key *key, const char *peer, const char *app,
                          const char *recipient, const char *topic) {
    return key && EVP_PKEY_base_id(key) == EVP_PKEY_X25519 && base64(peer, 32) &&
           relay_label(app, APP_MAX, false) && relay_label(recipient, ID_LEN, false) &&
           (!topic || !*topic || relay_label(topic, 256, false));
}

/* EVP_DecodeBlock writes complete triples, even for padded input. */
static int decode64(unsigned char *out, const char *s) {
    size_t n = strlen(s);
    int bytes = EVP_DecodeBlock(out, (const unsigned char *)s, (int)n);
    return bytes - (s[n-1] == '=') - (s[n-2] == '=');
}

static bool derive(const relay_key *key, const char *peer, const unsigned char id[16],
                   unsigned char session[32]) {
    unsigned char raw[33], secret[32];
    static const unsigned char info[] = "relay/v1";
    if (decode64(raw, peer) != 32) return false;
    EVP_PKEY *pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, raw, 32);
    EVP_PKEY_CTX *dh = EVP_PKEY_CTX_new((EVP_PKEY *)key, NULL);
    EVP_PKEY_CTX *kdf = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    size_t n = sizeof(secret);
    bool ok = pub && dh && kdf && EVP_PKEY_derive_init(dh) > 0 &&
        EVP_PKEY_derive_set_peer(dh, pub) > 0 && EVP_PKEY_derive(dh, secret, &n) > 0 && n == 32 &&
        EVP_PKEY_derive_init(kdf) > 0 && EVP_PKEY_CTX_set_hkdf_md(kdf, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(kdf, id, 16) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(kdf, secret, sizeof(secret)) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(kdf, info, sizeof(info)-1) > 0 &&
        EVP_PKEY_derive(kdf, session, &n) > 0 && n == 32;
    OPENSSL_cleanse(secret, sizeof(secret));
    EVP_PKEY_CTX_free(kdf);
    EVP_PKEY_CTX_free(dh);
    EVP_PKEY_free(pub);
    return ok;
}

typedef struct {
    const char *app, *sender, *recipient, *topic, *msg_id;
    int64_t ts;
} Metadata;

static int aead(const relay_key *key, const char *peer, const unsigned char *id,
                const unsigned char *nonce, const Metadata *m, bool encrypt,
                const unsigned char *in, int len, unsigned char *out,
                unsigned char *tag, relay_error err) {
    unsigned char session[32];
    char aad[512];
    int size = snprintf(aad, sizeof(aad), "%s|%s|%s|%s|%" PRId64 "|%s", m->app, m->sender,
                        m->recipient, m->topic ? m->topic : "", m->ts, m->msg_id);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n, tail, rc = RELAY_OK;
    if (size < 0 || (size_t)size >= sizeof(aad) || !ctx || !derive(key, peer, id, session) ||
        EVP_CipherInit_ex(ctx, EVP_chacha20_poly1305(), NULL, session, nonce, encrypt) != 1 ||
        (!encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1) ||
        EVP_CipherUpdate(ctx, NULL, &n, (const unsigned char *)aad, size) != 1 ||
        EVP_CipherUpdate(ctx, out, &n, in, len) != 1 || n != len)
        rc = relay_fail(err, RELAY_CRYPTO, "key agreement or AEAD setup failed");
    else if (EVP_CipherFinal_ex(ctx, out+n, &tail) != 1 || tail != 0 ||
             (encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1))
        rc = encrypt ? relay_fail(err, RELAY_CRYPTO, "encryption failed") :
                       relay_fail(err, RELAY_AUTH, "envelope authentication failed");
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(session, sizeof(session));
    return rc;
}

int relay_seal(const relay_key *key, const void *data, size_t len, const char *peer,
               const char *app, const char *sender, const char *recipient,
               const char *topic, char **json, relay_error err) {
    if (json) *json = NULL;
    if (!json || (!data && len) || len > RELAY_BODY_MAX || !relay_label(sender, ID_LEN, false) ||
        !valid_context(key, peer, app, recipient, topic))
        return relay_fail(err, RELAY_INVALID, "invalid seal arguments or peer key");
    unsigned char id[16], nonce[12], msg_id[25], iv[17];
    int64_t ts = time(NULL);
    if (ts < 0 || RAND_bytes(id, sizeof(id)) != 1 || RAND_bytes(nonce, sizeof(nonce)) != 1 ||
        EVP_EncodeBlock(msg_id, id, sizeof(id)) != 24 || EVP_EncodeBlock(iv, nonce, sizeof(nonce)) != 16)
        return relay_fail(err, RELAY_CRYPTO, "cannot generate envelope metadata");
    Metadata m = {app, sender, recipient, topic, (char *)msg_id, ts};
    unsigned char *ct = malloc(len+16);
    if (!ct) return relay_fail(err, RELAY_MEMORY, "out of memory");
    int rc = aead(key, peer, id, nonce, &m, true, data ? data : "", (int)len, ct, ct+len, err);
    if (!rc) {
        Buf b = {0};
        put(&b, "{\"v\":1,\"sender\":");
        quote(&b, sender);
        printbuf(&b, ",\"nonce\":\"%s\",\"ts\":%" PRId64 ",\"msg_id\":\"%s\",\"ciphertext\":\"", iv, ts, msg_id);
        size_t encoded = 4*((len+18)/3);
        if (!b.failed) *json = malloc(b.len + encoded + 3);
        if (!*json) rc = relay_fail(err, RELAY_MEMORY, "out of memory");
        else {
            memcpy(*json, b.data, b.len);
            EVP_EncodeBlock((unsigned char *)*json+b.len, ct, (int)len+16);
            memcpy(*json+b.len+encoded, "\"}", 3);
        }
        release(&b);
    }
    free(ct);
    return rc;
}

int relay_decode(const relay_key *key, Node *env, const char *peer, const char *app,
                 const char *recipient, const char *topic, unsigned char **data,
                 size_t *len, unsigned char id[16], relay_error err) {
    const char *sender = string(env, "sender"), *iv = string(env, "nonce");
    const char *msg_id = string(env, "msg_id"), *cipher = string(env, "ciphertext");
    int64_t version, ts, now = time(NULL);
    if (!valid_context(key, peer, app, recipient, topic))
        return relay_fail(err, RELAY_INVALID, "invalid open arguments or peer key");
    size_t fields = 0;
    if (env) for (Node *p = env->child; p; p = p->next) fields++;
    if (fields != 6 || !relay_number(field(env, "v"), &version) || version != 1 ||
        !relay_number(field(env, "ts"), &ts) || !relay_label(sender, ID_LEN, false) ||
        !base64(msg_id, 16) || !base64(iv, 12) || !base64(cipher, 0))
        return relay_fail(err, RELAY_PROTOCOL, "invalid v1 envelope");
    if (now < 0 || ts - now > 300 || now - ts > 300)
        return relay_fail(err, RELAY_EXPIRED, "timestamp outside 300 second window");
    unsigned char raw[18], nonce[12];
    if (decode64(raw, msg_id) != 16 || decode64(nonce, iv) != 12)
        return relay_fail(err, RELAY_PROTOCOL, "invalid envelope encoding");
    memcpy(id, raw, 16);
    size_t cap = strlen(cipher)/4*3;
    unsigned char *buf = malloc(cap+1);
    if (!buf) return relay_fail(err, RELAY_MEMORY, "out of memory");
    int n = decode64(buf, cipher) - 16;
    Metadata m = {app, sender, recipient, topic, msg_id, ts};
    int rc = n < 0 ? relay_fail(err, RELAY_PROTOCOL, "invalid ciphertext") :
        aead(key, peer, id, nonce, &m, false, buf, n, buf, buf+n, err);
    if (!rc) {
        for (size_t i = 0; i < used; i++) {
            if (!memcmp(id, seen[i], 16)) {
                rc = relay_fail(err, RELAY_REPLAY, "replayed message ID");
                break;
            }
        }
    }
    if (rc) {
        OPENSSL_cleanse(buf, cap);
        free(buf);
        return rc;
    }
    buf[n] = 0;
    *data = buf;
    *len = (size_t)n;
    return RELAY_OK;
}

int relay_open(const relay_key *key, const char *json, const char *peer,
               const char *app, const char *recipient, const char *topic,
               unsigned char **data, size_t *len, relay_error err) {
    if (!data || !len) return relay_fail(err, RELAY_INVALID, "missing plaintext output");
    *data = NULL;
    *len = 0;
    if (!json || strlen(json) > 2*RELAY_BODY_MAX)
        return relay_fail(err, RELAY_INVALID, "missing or oversized envelope");
    Json j = {0};
    unsigned char id[16];
    Node *env = parse_json(&j, json, strlen(json));
    int rc = relay_decode(key, env, peer, app, recipient, topic, data, len, id, err);
    if (!rc) relay_remember(id);
    free_json(&j);
    return rc;
}
