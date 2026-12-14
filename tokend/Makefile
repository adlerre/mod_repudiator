# Builds repudiator-tokend. Needs the development files of APR, SQLite and libmicrohttpd (apr-devel,
# sqlite-devel, libmicrohttpd-devel).
#
#   make                    build
#   make VERSION=1.31.0     build with a version string

VERSION ?= dev
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wno-unused-function
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags apr-1 sqlite3 libmicrohttpd) -DTOKEND_VERSION='"$(VERSION)"'
LDLIBS += $(shell $(PKG_CONFIG) --libs apr-1 sqlite3 libmicrohttpd)

SOURCES = repudiator-tokend.c config.c token.c store.c mail.c request.c admin.c revoke.c maintain.c api.c \
          ../src/sha256.c ../src/hmac.c ../src/json.c ../src/api_buf.c

repudiator-tokend: $(SOURCES)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ repudiator-tokend.c $(LDLIBS)

clean:
	rm -f repudiator-tokend

.PHONY: clean
