# Builds repudiator-statd. Needs the development files of APR, SQLite and libmicrohttpd (apr-devel,
# sqlite-devel, libmicrohttpd-devel).
#
#   make                    build
#   make VERSION=1.28.0     build with a version string

VERSION ?= dev
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Wno-unused-function
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags apr-1 sqlite3 libmicrohttpd) -DSTATD_VERSION='"$(VERSION)"'
LDLIBS += $(shell $(PKG_CONFIG) --libs apr-1 sqlite3 libmicrohttpd) -lm

SOURCES = repudiator-statd.c config.c hll.c store.c topk.c aggregate.c receive.c suggest.c api.c \
          ../src/sha256.c ../src/hmac.c ../src/stats_batch.c ../src/json.c ../src/api_buf.c

repudiator-statd: $(SOURCES)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ repudiator-statd.c $(LDLIBS)

clean:
	rm -f repudiator-statd

.PHONY: clean
