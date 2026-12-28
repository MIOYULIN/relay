#include <relay.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static relay_error err;
static time_t clock_now = 1700000000;

/* Linker wrapper: test both boundaries using authentic, unmodified envelopes. */
time_t __wrap_time(time_t *out) {
    if (out) *out = clock_now;
    return clock_now;
}

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s failed (last diagnostic: %s)\n", __FILE__, __LINE__, #expr, err); \
    exit(1); } } while (0)

static void files(relay_key *a, const char *pub) {
    char dir[] = "/tmp/relay-crypto-XXXXXX", path[80], b64[45];
    CHECK(mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/key", dir);
    struct stat st;
    relay_key *loaded = NULL;
    mode_t mask = umask(0777);
    CHECK(relay_key_save(a, path, err) == RELAY_OK);
    umask(mask);
    CHECK(!stat(path, &st) && (st.st_mode & 07777) == 0600 && st.st_size == 32);
    CHECK(relay_key_load(path, &loaded, err) == RELAY_OK);
    CHECK(relay_key_public(loaded, b64, err) == RELAY_OK && !strcmp(pub, b64));
    relay_key_free(loaded);
    CHECK(!chmod(path, 0644));
    CHECK(relay_key_load(path, &loaded, err) == RELAY_PERMISSIONS && !loaded && *err);
    relay_client *client;
    CHECK(relay_client_create("http://localhost", "app", "alice", path, &client, err) == RELAY_PERMISSIONS);
    CHECK(relay_key_save(a, path, err) == RELAY_OK);
    CHECK(!stat(path, &st) && (st.st_mode & 07777) == 0600);
    CHECK(!truncate(path, 31));
    CHECK(relay_key_load(path, &loaded, err) == RELAY_IO);
    CHECK(!unlink(path));
    CHECK(relay_client_create("https://localhost", "app", "alice", path, &client, err) == RELAY_UNSUPPORTED);
    CHECK(relay_client_create("http://localhost\r\nX: bad", "app", "alice", path, &client, err) == RELAY_INVALID);
    CHECK(!rmdir(dir));
    puts("ok: X25519 key files, permissions, URL validation");
}

static void roundtrip(relay_key *a, relay_key *b, const char *ap, const char *bp) {
    const unsigned char msg[] = {0, 'b', 0, 255, 42, 1};
    const char *short_key = "AQID";
    unsigned char *data;
    char *env;
    size_t len;
    CHECK(relay_seal(a, msg, sizeof(msg), short_key, "app", "alice", "bob", "x", &env, err) == RELAY_INVALID);
    CHECK(relay_seal(a, msg, sizeof(msg), bp, "app|x", "alice", "bob", "x", &env, err) == RELAY_INVALID);
    CHECK(relay_seal(a, msg, sizeof(msg), bp, "app", "alice", "bob", "x", &env, err) == RELAY_OK);
    CHECK(relay_open(b, env, short_key, "app", "bob", "x", &data, &len, err) == RELAY_INVALID);
    CHECK(relay_open(b, env, bp, "app", "bob", "x", &data, &len, err) == RELAY_AUTH);
    CHECK(relay_open(b, env, ap, "other", "bob", "x", &data, &len, err) == RELAY_AUTH);
    CHECK(relay_open(b, env, ap, "app", "eve", "x", &data, &len, err) == RELAY_AUTH);
    CHECK(relay_open(b, env, ap, "app", "bob", "y", &data, &len, err) == RELAY_AUTH);
    const char *fields[] = {"\"ciphertext\":\"", "\"sender\":\"", "\"nonce\":\"", "\"msg_id\":\"", "\"ts\":170000000"};
    for (size_t i = 0; i < sizeof(fields)/sizeof(*fields); i++) {
        char *p = strstr(env, fields[i]);
        CHECK(p);
        p += strlen(fields[i]);
        char orig = *p;
        *p = orig == '1' ? '2' : '1';
        CHECK(relay_open(b, env, ap, "app", "bob", "x", &data, &len, err) == RELAY_AUTH);
        CHECK(!data && !len);
        *p = orig;
    }
    CHECK(relay_open(b, env, ap, "app", "bob", "x", &data, &len, err) == RELAY_OK);
    CHECK(len == sizeof(msg) && !memcmp(data, msg, len) && data[len] == 0);
    free(data);
    CHECK(relay_open(b, env, ap, "app", "bob", "x", &data, &len, err) == RELAY_REPLAY);
    CHECK(!data && !len);
    free(env);
    puts("ok: binary round trip, key length, authenticated fields, replay rejection");
}

static void window(relay_key *a, relay_key *b, const char *ap, const char *bp) {
    for (int sign = -1; sign <= 1; sign += 2) {
        char *env;
        unsigned char *data;
        size_t len;
        CHECK(relay_seal(a, NULL, 0, bp, "app", "alice", "bob", NULL, &env, err) == RELAY_OK);
        clock_now += sign*301;
        CHECK(relay_open(b, env, ap, "app", "bob", NULL, &data, &len, err) == RELAY_EXPIRED);
        clock_now -= sign;
        CHECK(relay_open(b, env, ap, "app", "bob", "", &data, &len, err) == RELAY_OK);
        CHECK(!len && !*data);
        free(data);
        free(env);
        clock_now -= sign*300;
    }
    puts("ok: empty plaintext, +/-300 accepted, +/-301 rejected");
}

static void fifo(relay_key *a, relay_key *b, const char *ap, const char *bp) {
    char *first = NULL, *second = NULL;
    unsigned char *data;
    size_t len;
    for (int i = 0; i <= 4096; i++) {
        char *env;
        CHECK(relay_seal(a, "x", 1, bp, "app", "alice", "bob", NULL, &env, err) == RELAY_OK);
        if (i == 4096)
            CHECK(relay_open(b, first, ap, "app", "bob", NULL, &data, &len, err) == RELAY_REPLAY);
        CHECK(relay_open(b, env, ap, "app", "bob", NULL, &data, &len, err) == RELAY_OK);
        free(data);
        if (!i) first = env;
        else if (i == 1) second = env;
        else free(env);
    }
    CHECK(relay_open(b, second, ap, "app", "bob", NULL, &data, &len, err) == RELAY_REPLAY);
    CHECK(relay_open(b, first, ap, "app", "bob", NULL, &data, &len, err) == RELAY_OK);
    free(data);
    free(first);
    free(second);
    puts("ok: 4096-entry replay FIFO eviction");
}

int main(void) {
    relay_key *a, *b;
    char ap[45], bp[45];
    CHECK(relay_key_generate(&a, err) == RELAY_OK && relay_key_generate(&b, err) == RELAY_OK);
    CHECK(relay_key_public(a, ap, err) == RELAY_OK && relay_key_public(b, bp, err) == RELAY_OK);
    CHECK(strlen(ap) == 44 && strlen(bp) == 44 && strcmp(ap, bp));
    files(a, ap);
    roundtrip(a, b, ap, bp);
    window(a, b, ap, bp);
    fifo(a, b, ap, bp);
    relay_key_free(a);
    relay_key_free(b);
    return 0;
}
