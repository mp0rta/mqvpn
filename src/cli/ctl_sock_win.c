// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* Windows AF_UNIX client socket layer; same contract as ctl_sock_posix.c.
 * ctl_sock_t.fd holds a SOCKET; (intptr_t)INVALID_SOCKET == -1. */
#include "ctl_sock.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <windows.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

long long
ctl_sock_now_ms(void)
{
    return (long long)GetTickCount64();
}

static int
remaining_ms(long long deadline)
{
    long long r = deadline - ctl_sock_now_ms();
    return r < 0 ? 0 : (int)r;
}

/* 0 = ready, CTL_SOCK_E_TIMEOUT, or CTL_SOCK_E_IO. POLLHUP / POLLERR count as
 * ready: the following call reports the condition. */
static int
wait_sock(SOCKET fd, short ev, long long deadline, short *revents)
{
    WSAPOLLFD p;
    memset(&p, 0, sizeof(p));
    p.fd = fd;
    p.events = ev;
    int n = WSAPoll(&p, 1, remaining_ms(deadline));
    if (revents) *revents = p.revents;
    if (n > 0) return 0;
    if (n == 0) return CTL_SOCK_E_TIMEOUT;
    return CTL_SOCK_E_IO;
}

static int
map_wsa(int e, const char *path)
{
    switch (e) {
    case WSAEACCES: return CTL_SOCK_E_ACCESS; /* never upgraded */
    case WSAECONNREFUSED: {
        /* A missing socket file reports as refused: look at the path. */
        int n = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
        if (n > 0) {
            wchar_t *w = malloc((size_t)n * sizeof(wchar_t));
            if (w) {
                if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, n) > 0 &&
                    GetFileAttributesW(w) == INVALID_FILE_ATTRIBUTES) {
                    DWORD le = GetLastError();
                    if (le == ERROR_FILE_NOT_FOUND || le == ERROR_PATH_NOT_FOUND) {
                        free(w);
                        return CTL_SOCK_E_NOENT;
                    }
                }
                free(w);
            }
        }
        return CTL_SOCK_E_REFUSED;
    }
    case WSAETIMEDOUT: return CTL_SOCK_E_TIMEOUT;
    default: return CTL_SOCK_E_IO;
    }
}

size_t
ctl_sock_max_path(void)
{
    return sizeof(((SOCKADDR_UN *)0)->sun_path) - 1;
}

int
ctl_sock_connect(ctl_sock_t *s, const char *path, int timeout_ms)
{
    static int wsa_started;
    memset(s, 0, sizeof(*s));
    s->fd = -1;

    if (!wsa_started) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return CTL_SOCK_E_IO;
        wsa_started = 1;
    }

    SOCKADDR_UN sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) return CTL_SOCK_E_IO;
    memcpy(sa.sun_path, path, strlen(path));

    SOCKET fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == INVALID_SOCKET) return CTL_SOCK_E_IO;
    (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0); /* best effort */
    u_long one = 1;
    if (ioctlsocket(fd, FIONBIO, &one) == SOCKET_ERROR) {
        closesocket(fd);
        return CTL_SOCK_E_IO;
    }

    int err = 0;
    if (connect(fd, (SOCKADDR *)&sa, sizeof(sa)) == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK) {
            short rev = 0;
            err = wait_sock(fd, POLLWRNORM, ctl_sock_now_ms() + timeout_ms, &rev);
            if (err == 0) {
                int soerr = 0;
                int sl = (int)sizeof(soerr);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&soerr, &sl) ==
                    SOCKET_ERROR)
                    err = CTL_SOCK_E_IO;
                else if (soerr != 0)
                    err = map_wsa(soerr, path);
                else if (rev & (POLLERR | POLLHUP))
                    err = CTL_SOCK_E_REFUSED; /* failed without an error code */
            }
        } else {
            err = map_wsa(e, path);
        }
    }
    if (err) {
        closesocket(fd);
        return err;
    }
    s->fd = (intptr_t)fd;
    return CTL_SOCK_OK;
}

int
ctl_sock_send_all(ctl_sock_t *s, const void *buf, size_t len, int timeout_ms)
{
    const char *p = buf;
    long long deadline = ctl_sock_now_ms() + timeout_ms;
    while (len > 0) {
        int chunk = len > (size_t)INT_MAX ? INT_MAX : (int)len;
        int n = send((SOCKET)s->fd, p, chunk, 0);
        if (n > 0) {
            p += n;
            len -= (size_t)n;
            continue;
        }
        if (n == SOCKET_ERROR) {
            int e = WSAGetLastError();
            if (e == WSAEWOULDBLOCK || e == WSAEINTR) {
                int w = wait_sock((SOCKET)s->fd, POLLWRNORM, deadline, NULL);
                if (w) return w;
                continue;
            }
        }
        return CTL_SOCK_E_IO;
    }
    return CTL_SOCK_OK;
}

int
ctl_sock_recv_line(ctl_sock_t *s, size_t max_line, int timeout_ms, const char **line,
                   size_t *line_len)
{
    long long deadline = ctl_sock_now_ms() + timeout_ms;

    /* drop the line handed out last time, keep what follows it */
    if (s->rpos > 0) {
        memmove(s->rbuf, s->rbuf + s->rpos, s->rlen - s->rpos);
        s->rlen -= s->rpos;
        s->rpos = 0;
    }

    size_t scanned = 0;
    for (;;) {
        char *lf =
            s->rlen > scanned ? memchr(s->rbuf + scanned, '\n', s->rlen - scanned) : NULL;
        if (lf) {
            size_t n = (size_t)(lf - s->rbuf);
            s->rpos = n + 1;
            if (n >= max_line) return CTL_SOCK_E_TOO_LONG; /* max_line counts the LF */
            if (n > 0 && s->rbuf[n - 1] == '\r') n--;
            s->rbuf[n] = '\0'; /* overwrites the CR or LF */
            *line = s->rbuf;
            *line_len = n;
            return CTL_SOCK_OK;
        }
        scanned = s->rlen;
        if (s->rlen >= max_line) return CTL_SOCK_E_TOO_LONG;

        if (s->rlen == s->rcap) {
            size_t ncap = s->rcap ? s->rcap * 2 : 4096;
            if (ncap > max_line + 1)
                ncap = max_line + 1; /* rlen < max_line, so it grows */
            char *nb = realloc(s->rbuf, ncap);
            if (!nb) return CTL_SOCK_E_IO;
            s->rbuf = nb;
            s->rcap = ncap;
        }
        int w = wait_sock((SOCKET)s->fd, POLLRDNORM, deadline, NULL);
        if (w) return w;
        size_t room = s->rcap - s->rlen;
        int n = recv((SOCKET)s->fd, s->rbuf + s->rlen,
                     room > (size_t)INT_MAX ? INT_MAX : (int)room, 0);
        if (n > 0) {
            s->rlen += (size_t)n;
        } else if (n == 0) {
            return CTL_SOCK_E_EOF;
        } else {
            int e = WSAGetLastError();
            if (e != WSAEWOULDBLOCK && e != WSAEINTR) return CTL_SOCK_E_IO;
        }
    }
}

void
ctl_sock_close(ctl_sock_t *s)
{
    if (s->fd != -1) closesocket((SOCKET)s->fd);
    s->fd = -1;
    free(s->rbuf);
    s->rbuf = NULL;
    s->rcap = s->rlen = s->rpos = 0;
}
