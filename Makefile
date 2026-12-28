CC ?= cc
PREFIX ?= /usr/local
CPPFLAGS += -D_POSIX_C_SOURCE=200809L
CFLAGS += -std=c11 -Wall -Wextra -Werror -O2
LDLIBS += -lsqlite3 -lcrypto
SOURCES = src/relayd.c src/json.c src/api.c src/storage.c src/ws.c
HEADERS = src/relay.h

.PHONY: all asan clean install test
all: relayd

relayd: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

asan: relayd-asan

relayd-asan: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

install: relayd
	install -Dm755 relayd $(DESTDIR)$(PREFIX)/bin/relayd

test:
	@echo 'Tests pending'

clean:
	$(RM) relayd relayd-asan
