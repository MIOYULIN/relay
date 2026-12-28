#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "client.h"

void relay_key_free(relay_key *key) { EVP_PKEY_free(key); }

int relay_key_generate(relay_key **out, relay_error err) {
    if (!out) return relay_fail(err, RELAY_INVALID, "missing key output");
    *out = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    int ok = ctx && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_keygen(ctx, out) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok ? RELAY_OK : relay_fail(err, RELAY_CRYPTO, "X25519 key generation failed");
}

int relay_key_public(const relay_key *key, char out[45], relay_error err) {
    unsigned char raw[32];
    size_t n = sizeof(raw);
    if (!key || !out || EVP_PKEY_base_id(key) != EVP_PKEY_X25519)
        return relay_fail(err, RELAY_INVALID, "invalid X25519 key or output");
    if (EVP_PKEY_get_raw_public_key(key, raw, &n) != 1 || n != sizeof(raw) ||
        EVP_EncodeBlock((unsigned char *)out, raw, sizeof(raw)) != 44)
        return relay_fail(err, RELAY_CRYPTO, "public key export failed");
    return RELAY_OK;
}

static int save_key(const relay_key *key, const char *path, bool replace, relay_error err) {
    if (!key || EVP_PKEY_base_id(key) != EVP_PKEY_X25519 || !path || !*path)
        return relay_fail(err, RELAY_INVALID, "invalid X25519 key or path");
    size_t cap = strlen(path) + sizeof(".XXXXXX");
    char *tmp = malloc(cap);
    if (!tmp) return relay_fail(err, RELAY_MEMORY, "out of memory");
    snprintf(tmp, cap, "%s.XXXXXX", path);
    int fd = mkstemp(tmp);
    int rc = RELAY_IO;
    if (fd >= 0) {
        unsigned char raw[32];
        size_t n = sizeof(raw);
        if (EVP_PKEY_get_raw_private_key(key, raw, &n) != 1 || n != sizeof(raw))
            rc = RELAY_CRYPTO;
        else if (!fchmod(fd, 0600) && write(fd, raw, n) == (ssize_t)n && !fsync(fd))
            rc = RELAY_OK;
        OPENSSL_cleanse(raw, sizeof(raw));
        if (close(fd)) rc = RELAY_IO;
        /* link publishes a complete key only if the path is still absent. */
        if (!rc && (replace ? rename(tmp, path) : link(tmp, path))) rc = RELAY_IO;
        if (rc || !replace) unlink(tmp);
    }
    free(tmp);
    return rc ? relay_fail(err, rc, "cannot save private key") : RELAY_OK;
}

int relay_key_save(const relay_key *key, const char *path, relay_error err) {
    return save_key(key, path, true, err);
}

static int load_key(const char *path, relay_key **out, bool create, relay_error err) {
    if (!path || !*path || !out) return relay_fail(err, RELAY_INVALID, "invalid key path or output");
    *out = NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (!create || errno != ENOENT) return relay_fail(err, RELAY_IO, "cannot open private key");
        int rc = relay_key_generate(out, err);
        if (rc) return rc;
        rc = save_key(*out, path, false, err);
        if (rc) {
            relay_key_free(*out);
            *out = NULL;
        }
        return rc;
    }
    struct stat st;
    int rc = RELAY_OK;
    if (fstat(fd, &st)) rc = relay_fail(err, RELAY_IO, "cannot stat private key");
    else if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 07777) != 0600)
        rc = relay_fail(err, RELAY_PERMISSIONS, "private key must be an owned regular file with mode 0600");
    else {
        unsigned char raw[33];
        if (st.st_size != 32 || read(fd, raw, sizeof(raw)) != 32)
            rc = relay_fail(err, RELAY_IO, "expected exactly 32 private key bytes");
        else if (!(*out = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, raw, 32)))
            rc = relay_fail(err, RELAY_CRYPTO, "private key import failed");
        OPENSSL_cleanse(raw, sizeof(raw));
    }
    close(fd);
    return rc;
}

int relay_key_load(const char *path, relay_key **out, relay_error err) {
    return load_key(path, out, false, err);
}

int relay_load_or_create(const char *path, relay_key **out, relay_error err) {
    return load_key(path, out, true, err);
}
