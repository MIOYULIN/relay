CC ?= cc
PREFIX ?= /usr/local
CPPFLAGS += -D_POSIX_C_SOURCE=200809L
CFLAGS += -std=c11 -Wall -Wextra -Werror -O2
LDLIBS += -lsqlite3 -lcrypto
SOURCES = src/relayd.c src/json.c src/api.c src/storage.c src/ws.c
HEADERS = src/relay.h
BUILD = target
LIB = librelay.a
EXAMPLE = examples/relay-client
CLIENT_OBJECTS = $(addprefix $(BUILD)/,keys.o crypto.o http.o client.o json.o)
SANITIZERS = -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

.PHONY: all example asan clean install test test-crypto
all: relayd $(LIB) example

relayd: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD):
	mkdir -p $@

$(BUILD)/%.o: src/%.c src/client.h src/client_json.h include/relay.h $(HEADERS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD)/json.o: CPPFLAGS += -include src/client_json.h

$(LIB): $(CLIENT_OBJECTS)
	$(AR) rcs $@ $^

example: $(EXAMPLE)

$(EXAMPLE): examples/relay-client.c include/relay.h $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Iinclude $< $(LIB) $(LDFLAGS) -lcrypto -o $@

$(BUILD)/test_crypto: tests/test_crypto.c include/relay.h $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Iinclude $< $(LIB) $(LDFLAGS) -Wl,--wrap=time -lcrypto -o $@

test-crypto: $(BUILD)/test_crypto
	./$(BUILD)/test_crypto

test: test-crypto relayd
	python3 tests/integration.py

asan: relayd-asan
	@if test -d /proc/self/task && ! test -r /proc/$$$$/task; then \
		printf '%s\n' 'PID namespace lacks /proc/<pid>/task; skipping LeakSanitizer'; \
		export ASAN_OPTIONS="$${ASAN_OPTIONS:+$${ASAN_OPTIONS}:}detect_leaks=0"; \
	fi; \
	$(MAKE) BUILD=target/asan LIB=target/asan/librelay.a EXAMPLE=target/asan/relay-client \
		CFLAGS='$(CFLAGS) $(SANITIZERS)' example test-crypto

relayd-asan: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SANITIZERS) $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

install: relayd
	install -Dm755 relayd $(DESTDIR)$(PREFIX)/bin/relayd

clean:
	$(RM) relayd relayd-asan librelay.a examples/relay-client target/*.o target/test_crypto \
		target/asan/*.o target/asan/librelay.a target/asan/test_crypto target/asan/relay-client
