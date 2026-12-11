// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// HMAC-SHA256 and a constant time comparison, shared by the module and repudiator-statd. Needs sha256.c.

#include <stdint.h>
#include <string.h>

// HMAC-SHA256 (RFC 2104)
static void hmacSha256(const unsigned char *key, size_t keyLen, const unsigned char *msg, const size_t msgLen,
                       uint8_t out[SHA256_BYTES_SIZE]) {
    uint8_t k[64] = {0};
    uint8_t pad[64];
    uint8_t inner[SHA256_BYTES_SIZE];
    sha256 sha;

    if (keyLen > sizeof(k)) {
        sha256_bytes(key, keyLen, k);
    } else if (keyLen > 0) {
        memcpy(k, key, keyLen);
    }

    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = k[i] ^ 0x36;
    sha256_init(&sha);
    sha256_append(&sha, pad, sizeof(pad));
    sha256_append(&sha, msg, msgLen);
    sha256_finalize_bytes(&sha, inner);

    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = k[i] ^ 0x5c;
    sha256_init(&sha);
    sha256_append(&sha, pad, sizeof(pad));
    sha256_append(&sha, inner, sizeof(inner));
    sha256_finalize_bytes(&sha, out);
}

// Compares n bytes in a time that doesn't depend on where they differ
static int constTimeEquals(const char *a, const char *b, const size_t n) {
    unsigned char diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (unsigned char) a[i] ^ (unsigned char) b[i];
    }
    return diff == 0;
}
