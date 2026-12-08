// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * utf8_trunc.h — copy a UTF-8 string into a smaller buffer without cutting a
 * character in half (static inline)
 */
#ifndef MQVPN_UTF8_TRUNC_H
#define MQVPN_UTF8_TRUNC_H

#include <stddef.h>
#include <string.h>

/* Copies src into dst (dstlen >= 1), cut at a UTF-8 character boundary,
 * always NUL-terminated. Returns the bytes written, without the NUL. With
 * dstlen 0 nothing is written and 0 is returned. */
static inline size_t
mqvpn_utf8_copy_trunc(char *dst, size_t dstlen, const char *src)
{
    if (dstlen == 0) return 0;
    size_t n = 0;
    while (n < dstlen - 1 && src[n])
        n++;
    /* src[n] is the first byte left out (or the NUL). A character has at most
     * three continuation bytes (10xxxxxx): back off over them and drop the
     * lead byte too. Input that is not UTF-8 loses at most those three. */
    for (int k = 0; k < 3 && n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80; k++)
        n--;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return n;
}

#endif /* MQVPN_UTF8_TRUNC_H */
