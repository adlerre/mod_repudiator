// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// Growing buffer for the HTTP responses of repudiator-statd and repudiator-tokend (JSON, text)

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Response body that grows as needed
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} api_buf_t;

static void bufPut(api_buf_t *b, const char *s, const size_t n) {
    if (b->oom) {
        return;
    }
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (b->len + n + 1 > cap) {
            cap *= 2;
        }
        char *data = realloc(b->data, cap);
        if (data == NULL) {
            b->oom = 1;
            return;
        }
        b->data = data;
        b->cap = cap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void bufStr(api_buf_t *b, const char *s) {
    bufPut(b, s, strlen(s));
}

static void bufPrintf(api_buf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void bufPrintf(api_buf_t *b, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n > 0) {
        bufPut(b, tmp, (size_t) n < sizeof(tmp) ? (size_t) n : sizeof(tmp) - 1);
    }
}

// A JSON string, or null
static void bufJsonString(api_buf_t *b, const char *s) {
    if (s == NULL) {
        bufStr(b, "null");
        return;
    }
    bufPut(b, "\"", 1);
    const char *run = s;
    for (const char *p = s; *p != '\0'; ++p) {
        const unsigned char c = (unsigned char) *p;
        if (c >= 0x20 && c != '"' && c != '\\') {
            continue;
        }
        bufPut(b, run, (size_t) (p - run));
        if (c == '"' || c == '\\') {
            const char esc[2] = {'\\', (char) c};
            bufPut(b, esc, 2);
        } else {
            bufPrintf(b, "\\u%04x", c);
        }
        run = p + 1;
    }
    bufStr(b, run);
    bufPut(b, "\"", 1);
}
