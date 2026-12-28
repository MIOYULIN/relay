#include <relay.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char direct[] = "hello from Alice";
static const unsigned char binary[] = {0, 42, 0xff, 0, 7};
static const char topic[] = "demo/updates";
static const char update[] = "topic update";

typedef struct {
    const char *sender;
    unsigned step;
} Expected;

static int check_message(int64_t id, const char *from, const char *channel,
                         const unsigned char *data, size_t len, void *context) {
    Expected *want = context;
    if (strcmp(from, want->sender)) return 1;
    switch (want->step) {
    case 0:
        if (channel || len != strlen(direct) || memcmp(data, direct, len)) return 1;
        break;
    case 1:
        if (channel || len != sizeof(binary) || memcmp(data, binary, len)) return 1;
        break;
    case 2:
        if (!channel || strcmp(channel, topic) || len != strlen(update) || memcmp(data, update, len)) return 1;
        break;
    default: return 1;
    }
    printf("  decrypted id=%lld (%zu bytes): exact match\n", (long long)id, len);
    want->step++;
    return 0;
}

#define CHECK(call) do { int rc = (call); if (rc) { \
    fprintf(stderr, "%s: %s (code %d)\n", #call, err, rc); goto cleanup; } } while (0)

int main(int argc, char **argv) {
    if (argc > 2) {
        fprintf(stderr, "usage: %s [http://127.0.0.1:3000]\n", argv[0]);
        return 2;
    }
    const char *url = argc == 2 ? argv[1] : "http://127.0.0.1:3000";
    char dir[] = "/tmp/relay-example-XXXXXX", paths[3][80] = {{0}};
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    const char *names[] = {"Alice", "Bob", "Carol"};
    relay_client *clients[3] = {0};
    relay_peer *peers = NULL;
    relay_error err;
    int result = 1;
    for (int i = 0; i < 3; i++) {
        snprintf(paths[i], sizeof(paths[i]), "%s/%s.key", dir, names[i]);
        CHECK(relay_client_create(url, "relay-demo", names[i], paths[i], &clients[i], err));
        CHECK(relay_register(clients[i], err));
        printf("registered %s: %s\n", names[i], relay_device_id(clients[i]));
    }
    relay_client *alice = clients[0], *bob = clients[1];
    for (int i = 1; i < 3; i++) {
        char code[7];
        CHECK(relay_pair_create(alice, code, err));
        CHECK(relay_pair_redeem(clients[i], code, err));
        printf("paired Alice and %s\n", names[i]);
        CHECK(relay_subscribe(clients[i], topic, err));
    }
    size_t n;
    CHECK(relay_peers(alice, &peers, &n, err));
    if (n != 2) { fprintf(stderr, "expected two peers\n"); goto cleanup; }
    puts("found two peers and subscribed both to demo/updates");
    const char *ids[] = {relay_device_id(bob), relay_device_id(clients[2])};
    relay_route one = {RELAY_DIRECT, ids, 1, NULL};
    relay_route group = {.kind = RELAY_BROADCAST};
    relay_route subscribers = {RELAY_TOPIC, ids, 2, topic};
    CHECK(relay_send_text(alice, one, direct, err));
    puts("sent encrypted direct text");
    CHECK(relay_send_bytes(alice, group, binary, sizeof(binary), err));
    puts("sent encrypted binary broadcast");
    CHECK(relay_send_text(alice, subscribers, update, err));
    puts("sent encrypted topic update");
    for (int i = 1; i < 3; i++) {
        Expected want = {relay_device_id(alice), i == 1 ? 0u : 1u};
        int64_t cursor = 0;
        printf("pulling for %s\n", names[i]);
        CHECK(relay_pull(clients[i], &cursor, 10, true, check_message, &want, err));
        if (want.step != 3) { fprintf(stderr, "missing messages\n"); goto cleanup; }
        cursor = 0;
        CHECK(relay_pull(clients[i], &cursor, 10, false, check_message, &want, err));
        CHECK(relay_unsubscribe(clients[i], topic, err));
        puts("  ack verified: queue empty");
    }
    puts("relay-client self-test passed");
    result = 0;
cleanup:
    free(peers);
    for (int i = 0; i < 3; i++) {
        relay_client_destroy(clients[i]);
        if (*paths[i]) unlink(paths[i]);
    }
    rmdir(dir);
    return result;
}
