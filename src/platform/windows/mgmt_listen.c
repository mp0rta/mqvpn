// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_listen.c — Windows AF_UNIX management listener (see mgmt_listen.h).
 *
 * WSAStartup is the caller's job (main.c, the test helpers).
 */
#include "mgmt_listen.h"
#include "mgmt_group.h"
#include "cmp_proto.h"
#include "cmp_endpoint.h"
#include "log.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef IO_REPARSE_TAG_AF_UNIX
#  define IO_REPARSE_TAG_AF_UNIX 0x80000023L
#endif

/* SYSTEM and Administrators only. The directory also names its owner, so a
 * later start passes the owner check whatever the creating token's default is. */
#define MGMT_DACL_SDDL L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
#define MGMT_DIR_SDDL  L"O:BA" MGMT_DACL_SDDL
/* SocketGroup adds FILE_WRITE_DATA (what connect needs) on the socket only. */
#define MGMT_GROUP_ACE_FMT L"%ls(A;;0x2;;;%ls)"

struct mgmt_listen {
    SOCKET fd;
    HANDLE lock;    /* <path>.lock, opened with share mode 0 */
    wchar_t *wpath; /* the socket path */
    unsigned long vol;
    unsigned long long idx; /* nFileIndexHigh:nFileIndexLow */
};

#define SET_ERR(...)                                                 \
    do {                                                             \
        if (errbuf && errlen) snprintf(errbuf, errlen, __VA_ARGS__); \
    } while (0)

static wchar_t *
utf8_to_w(const char *s)
{
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = malloc((size_t)n * sizeof(wchar_t));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}

static int
w_to_utf8(const wchar_t *w, char *out, size_t out_len)
{
    return WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)out_len, NULL, NULL) > 0 ? 0
                                                                                     : -1;
}

/* The SID string of the local group <computer>\<group> (LocalFree it), or
 * NULL after one warning: the socket then stays administrator-only. */
static LPWSTR
group_sid_string(const char *group)
{
    wchar_t comp[256], wdom[256];
    char ucomp[1024], udom[1024];
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD ncomp = sizeof(comp) / sizeof(comp[0]);
    DWORD nsid = sizeof(sid), ndom = sizeof(wdom) / sizeof(wdom[0]);
    SID_NAME_USE use;
    wchar_t *wgroup = utf8_to_w(group), *acct = NULL;
    LPWSTR str = NULL;
    size_t n;
    int r;

    if (!wgroup || !GetComputerNameExW(ComputerNameNetBIOS, comp, &ncomp)) goto out;
    n = wcslen(comp) + 1 + wcslen(wgroup) + 1;
    acct = malloc(n * sizeof(wchar_t));
    if (!acct) goto out;
    r = _snwprintf(acct, n, L"%ls\\%ls", comp, wgroup);
    if (r < 0 || (size_t)r >= n) goto out;
    if (!LookupAccountNameW(NULL, acct, (PSID)sid, &nsid, wdom, &ndom, &use)) goto out;
    if (w_to_utf8(comp, ucomp, sizeof(ucomp)) != 0 ||
        w_to_utf8(wdom, udom, sizeof(udom)) != 0)
        goto out;
    if (mgmt_group_check((int)use, udom, ucomp) != MGMT_GROUP_OK) goto out;
    if (!ConvertSidToStringSidW((PSID)sid, &str)) str = NULL;
out:
    free(acct);
    free(wgroup);
    if (!str)
        LOG_WRN("mgmt ipc: SocketGroup %s is not a local group on this computer; the "
                "socket stays administrator-only",
                group);
    return str;
}

static void
norm_slashes(wchar_t *w)
{
    for (; *w; w++)
        if (*w == L'/') *w = L'\\';
}

/* Cut w at its last backslash; 0 when there is none. */
static int
strip_last(wchar_t *w)
{
    wchar_t *p = wcsrchr(w, L'\\');
    if (!p) return 0;
    *p = L'\0';
    return 1;
}

/* Identity of the file at path itself (a reparse point is not followed). */
static int
file_id_of(const wchar_t *wpath, unsigned long *vol, unsigned long long *idx)
{
    BY_HANDLE_FILE_INFORMATION bi;
    HANDLE h = CreateFileW(
        wpath, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int ok = GetFileInformationByHandle(h, &bi);
    CloseHandle(h);
    if (!ok) return -1;
    *vol = (unsigned long)bi.dwVolumeSerialNumber;
    *idx = ((unsigned long long)bi.nFileIndexHigh << 32) | bi.nFileIndexLow;
    return 0;
}

static int
path_is_ours(const wchar_t *wpath, unsigned long vol, unsigned long long idx)
{
    unsigned long v;
    unsigned long long i;
    return file_id_of(wpath, &v, &i) == 0 && v == vol && i == idx;
}

static int
read_record(HANDLE lock, unsigned long *vol, unsigned long long *idx, int *nonempty)
{
    char buf[64];
    DWORD n = 0;
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    *nonempty = 0;
    if (!SetFilePointerEx(lock, zero, NULL, FILE_BEGIN)) return -1;
    if (!ReadFile(lock, buf, sizeof(buf) - 1, &n, NULL) || n == 0) return -1;
    *nonempty = 1;
    buf[n] = '\0';
    return sscanf(buf, "%lu %llu", vol, idx) == 2 ? 0 : -1;
}

/* 0 or a Win32 error code. */
static DWORD
write_record(HANDLE lock, unsigned long vol, unsigned long long idx)
{
    char buf[64];
    DWORD w = 0;
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    int n = snprintf(buf, sizeof(buf), "%lu %llu\n", vol, idx);
    if (!SetFilePointerEx(lock, zero, NULL, FILE_BEGIN) || !SetEndOfFile(lock))
        return GetLastError();
    if (!WriteFile(lock, buf, (DWORD)n, &w, NULL)) return GetLastError();
    return w == (DWORD)n ? 0 : ERROR_WRITE_FAULT;
}

static void
truncate_lock(HANDLE lock)
{
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    if (SetFilePointerEx(lock, zero, NULL, FILE_BEGIN))
        SetEndOfFile(lock); /* best effort */
}

/* Create one directory unless it exists. 0 = ok. */
static int
make_dir_plain(const wchar_t *d, SECURITY_ATTRIBUTES *sa)
{
    DWORD a = GetFileAttributesW(d);
    if (a != INVALID_FILE_ATTRIBUTES) return (a & FILE_ATTRIBUTE_DIRECTORY) ? 0 : -1;
    if (CreateDirectoryW(d, sa)) return 0;
    return GetLastError() == ERROR_ALREADY_EXISTS ? 0 : -1;
}

/* D17: owner SYSTEM/Administrators, and every ACE an allow-full-control for
 * SYSTEM or Administrators. */
static int
dir_acl_ok(const wchar_t *dir)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    BYTE sy[SECURITY_MAX_SID_SIZE], ba[SECURITY_MAX_SID_SIZE];
    DWORD sylen = sizeof(sy), balen = sizeof(ba);
    int ok = 0;

    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, sy, &sylen) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, ba, &balen))
        return 0;
    if (GetNamedSecurityInfoW(dir, SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                              &owner, NULL, &dacl, NULL, &sd) != ERROR_SUCCESS)
        return 0;
    if (owner && dacl && (EqualSid(owner, sy) || EqualSid(owner, ba))) {
        ACL_SIZE_INFORMATION info = {0};
        ok = GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation);
        for (DWORD i = 0; ok && i < info.AceCount; i++) {
            LPVOID ace = NULL;
            ACCESS_ALLOWED_ACE *a;
            if (!GetAce(dacl, i, &ace)) {
                ok = 0;
                break;
            }
            a = (ACCESS_ALLOWED_ACE *)ace;
            if (a->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
                !(EqualSid((PSID)&a->SidStart, sy) || EqualSid((PSID)&a->SidStart, ba)) ||
                (a->Mask & FILE_ALL_ACCESS) != FILE_ALL_ACCESS)
                ok = 0;
        }
    }
    LocalFree(sd);
    return ok;
}

/* The default directory: created with the SYSTEM/Administrators DACL, or
 * verified when it exists. Nothing is created or changed on a mismatch. */
int
mgmt_win_ensure_managed_dir(const wchar_t *dir, char *errbuf, size_t errlen)
{
    char u8[1024];
    DWORD a = GetFileAttributesW(dir);
    if (a == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        if (w_to_utf8(dir, u8, sizeof(u8)) != 0) u8[0] = '\0';
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            PSECURITY_DESCRIPTOR sd = NULL;
            SECURITY_ATTRIBUTES sa;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    MGMT_DIR_SDDL, SDDL_REVISION_1, &sd, NULL)) {
                SET_ERR("cannot build the ACL for %s: error %lu", u8, GetLastError());
                return -1;
            }
            sa.nLength = sizeof(sa);
            sa.lpSecurityDescriptor = sd;
            sa.bInheritHandle = FALSE;
            BOOL created = CreateDirectoryW(dir, &sa);
            e = created ? 0 : GetLastError();
            LocalFree(sd);
            if (created) return 0;
            if (e != ERROR_ALREADY_EXISTS) {
                SET_ERR("cannot create directory %s: error %lu", u8, e);
                return -1;
            }
            /* lost a race with another creator: verify what is there */
        } else {
            SET_ERR("cannot inspect %s: error %lu", u8, e);
            return -1;
        }
    }
    /* A junction or symlink is checked at its target, which its creator can
     * retarget later: refuse it like a foreign ACL. */
    a = GetFileAttributesW(dir);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY) ||
        (a & FILE_ATTRIBUTE_REPARSE_POINT) || !dir_acl_ok(dir)) {
        if (w_to_utf8(dir, u8, sizeof(u8)) != 0) u8[0] = '\0';
        SET_ERR("directory %s has an unexpected owner or ACL", u8);
        return -1;
    }
    return 0;
}

/* Create the missing parents of wpath (already backslash-normalised). */
static int
ensure_parents(const wchar_t *wpath, char *errbuf, size_t errlen)
{
    wchar_t *dir = _wcsdup(wpath);
    wchar_t *def = NULL;
    char defu8[CMP_ENDPOINT_MAX], u8[1024];
    int rc = -1, is_default = 0;

    if (!dir) {
        SET_ERR("out of memory");
        return -1;
    }
    if (!strip_last(dir)) { /* no directory part */
        free(dir);
        return 0;
    }
    /* D10: only the default directory is DACL-managed. */
    if (cmp_endpoint_default(defu8, sizeof(defu8)) == 0 && (def = utf8_to_w(defu8))) {
        norm_slashes(def);
        if (strip_last(def)) is_default = _wcsicmp(def, dir) == 0;
    }

    for (wchar_t *p = dir + 1; *p; p++) {
        if (*p != L'\\') continue;
        *p = L'\0';
        if (make_dir_plain(dir, NULL) != 0) goto plain_fail;
        *p = L'\\';
    }
    if (is_default) {
        rc = mgmt_win_ensure_managed_dir(dir, errbuf, errlen);
    } else if (make_dir_plain(dir, NULL) == 0) {
        rc = 0;
    } else {
        goto plain_fail;
    }
    goto out;

plain_fail: {
    DWORD le = GetLastError();
    if (w_to_utf8(dir, u8, sizeof(u8)) != 0) u8[0] = '\0';
    SET_ERR("cannot create directory %s: error %lu", u8, le);
}
out:
    free(def);
    free(dir);
    return rc;
}

mgmt_listen_t *
mgmt_listen_open(const mgmt_listen_opts_t *opts, char *errbuf, size_t errlen)
{
    const char *path = opts->path;
    wchar_t *wpath = NULL, *wlock = NULL;
    char *lock_path = NULL;
    HANDLE lock = INVALID_HANDLE_VALUE;
    SOCKET fd = INVALID_SOCKET;
    SOCKADDR_UN sa;
    unsigned long rvol = 0, vol = 0;
    unsigned long long ridx = 0, idx = 0;
    int have_rec = 0, nonempty = 0, bound = 0, have_id = 0;
    DWORD le;
    mgmt_listen_t *l = NULL;

    wpath = utf8_to_w(path);
    if (!wpath) {
        SET_ERR("endpoint path is not valid UTF-8");
        return NULL;
    }
    if (strlen(path) > sizeof(sa.sun_path) - 1) {
        SET_ERR("endpoint path too long for AF_UNIX");
        goto fail;
    }
    norm_slashes(wpath);
    if (ensure_parents(wpath, errbuf, errlen) != 0) goto fail;

    size_t lplen = strlen(path) + sizeof(".lock");
    lock_path = malloc(lplen);
    wlock = malloc((wcslen(wpath) + 6) * sizeof(wchar_t));
    if (!lock_path || !wlock) {
        SET_ERR("out of memory");
        goto fail;
    }
    snprintf(lock_path, lplen, "%s.lock", path);
    wcscpy(wlock, wpath);
    wcscat(wlock, L".lock");

    lock = CreateFileW(wlock, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (lock == INVALID_HANDLE_VALUE) {
        le = GetLastError();
        if (le == ERROR_SHARING_VIOLATION)
            SET_ERR("another endpoint owns %s", path);
        else
            SET_ERR("cannot open lock file %s: error %lu", lock_path, le);
        goto fail;
    }
    {
        BY_HANDLE_FILE_INFORMATION lbi;
        if (!GetFileInformationByHandle(lock, &lbi) ||
            (lbi.dwFileAttributes &
             (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
            SET_ERR("%s exists and is not an mqvpn lock file", lock_path);
            goto fail_keep;
        }
    }

    /* The lock file is ours only if it is empty or holds a record. */
    have_rec = read_record(lock, &rvol, &ridx, &nonempty) == 0;
    if (nonempty && !have_rec) {
        SET_ERR("%s exists and is not an mqvpn lock file", lock_path);
        goto fail_keep;
    }

    {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExW(wpath, GetFileExInfoStandard, &fad)) {
            int ours = 0;
            if (have_rec && (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                WIN32_FIND_DATAW ffd;
                HANDLE fh = FindFirstFileW(wpath, &ffd);
                if (fh != INVALID_HANDLE_VALUE) {
                    ours = ffd.dwReserved0 == (DWORD)IO_REPARSE_TAG_AF_UNIX;
                    FindClose(fh);
                }
                if (ours) ours = path_is_ours(wpath, rvol, ridx);
            }
            if (!ours) {
                SET_ERR("%s exists and is not a socket owned by mqvpn", path);
                goto fail_keep;
            }
            /* No connect probe on Windows: the file id is not reused the way an
             * inode number is. */
            if (!DeleteFileW(wpath)) {
                SET_ERR("cannot remove stale socket %s: error %lu", path, GetLastError());
                goto fail_keep;
            }
        } else {
            le = GetLastError();
            if (le != ERROR_FILE_NOT_FOUND && le != ERROR_PATH_NOT_FOUND) {
                SET_ERR("cannot inspect %s: error %lu", path, le);
                goto fail_keep;
            }
        }
    }

    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == INVALID_SOCKET) {
        SET_ERR("socket(AF_UNIX) failed for %s: error %d", path, WSAGetLastError());
        goto fail_unlock;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, strlen(path));
    if (bind(fd, (SOCKADDR *)&sa, sizeof(sa)) == SOCKET_ERROR) {
        SET_ERR("bind %s failed: error %d", path, WSAGetLastError());
        goto fail_unlock;
    }
    bound = 1;

    /* Record ownership before anything else can fail or crash. */
    if (file_id_of(wpath, &vol, &idx) == 0) have_id = 1;
    if (!have_id) {
        SET_ERR("endpoint path replaced after bind: %s", path);
        goto fail_unlock;
    }
    le = write_record(lock, vol, idx);
    if (le != 0) {
        SET_ERR("cannot record socket ownership for %s: error %lu", path, le);
        goto fail_unlock;
    }

    {
        /* The named security APIs follow reparse points, and an AF_UNIX socket
         * is one nothing can follow: open the socket file itself and stamp the
         * DACL through the handle, after checking it is still our file. */
        PSECURITY_DESCRIPTOR sd = NULL;
        PACL dacl = NULL;
        BOOL present = FALSE, defaulted = FALSE;
        const wchar_t *sddl = MGMT_DACL_SDDL;
        wchar_t gsddl[512];
        LPWSTR gsid =
            (opts->group && opts->group[0]) ? group_sid_string(opts->group) : NULL;
        if (gsid) {
            int r = _snwprintf(gsddl, sizeof(gsddl) / sizeof(gsddl[0]),
                               MGMT_GROUP_ACE_FMT, MGMT_DACL_SDDL, gsid);
            LocalFree(gsid);
            if (r < 0 || (size_t)r >= sizeof(gsddl) / sizeof(gsddl[0])) {
                SET_ERR("cannot set the ACL of %s: SocketGroup SID too long", path);
                goto fail_unlock;
            }
            sddl = gsddl;
        }
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
                                                                  &sd, NULL)) {
            SET_ERR("cannot set the ACL of %s: error %lu", path, GetLastError());
            goto fail_unlock;
        }
        if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present) {
            le = GetLastError();
            LocalFree(sd);
            SET_ERR("cannot set the ACL of %s: error %lu", path, le);
            goto fail_unlock;
        }
        HANDLE h = CreateFileW(
            wpath, READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            le = GetLastError();
        } else {
            BY_HANDLE_FILE_INFORMATION bi;
            if (!GetFileInformationByHandle(h, &bi) || bi.dwVolumeSerialNumber != vol ||
                (((unsigned long long)bi.nFileIndexHigh << 32) | bi.nFileIndexLow) != idx)
                le = ERROR_FILE_NOT_FOUND; /* replaced after bind */
            else
                le = SetSecurityInfo(h, SE_FILE_OBJECT,
                                     DACL_SECURITY_INFORMATION |
                                         PROTECTED_DACL_SECURITY_INFORMATION,
                                     NULL, NULL, dacl, NULL);
            CloseHandle(h);
        }
        LocalFree(sd);
        if (le != ERROR_SUCCESS) {
            SET_ERR("cannot set the ACL of %s: error %lu", path, le);
            goto fail_unlock;
        }
    }
    if (opts->mode != 0660) LOG_INF("mgmt ipc: SocketMode is ignored on Windows");

    if (listen(fd, CMP_LISTEN_BACKLOG) == SOCKET_ERROR) {
        SET_ERR("listen %s failed: error %d", path, WSAGetLastError());
        goto fail_unlock;
    }
    (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0); /* best effort */

    l = calloc(1, sizeof(*l));
    if (!l) {
        SET_ERR("out of memory");
        goto fail_unlock;
    }
    l->fd = fd;
    l->lock = lock;
    l->wpath = wpath;
    l->vol = vol;
    l->idx = idx;
    free(lock_path);
    free(wlock);
    return l;

fail_unlock:
    /* Delete only a socket verified as ours. */
    if (bound && have_id && path_is_ours(wpath, vol, idx)) DeleteFileW(wpath);
    if (fd != INVALID_SOCKET) closesocket(fd);
    truncate_lock(lock);
fail_keep: /* nothing of ours on disk: keep the record, just drop the lock */
    CloseHandle(lock);
fail:
    free(lock_path);
    free(wlock);
    free(wpath);
    return NULL;
}

evutil_socket_t
mgmt_listen_fd(const mgmt_listen_t *l)
{
    return (evutil_socket_t)l->fd;
}

void
mgmt_listen_close(mgmt_listen_t *l)
{
    if (!l) return;
    closesocket(l->fd);
    int gone = 1;
    if (path_is_ours(l->wpath, l->vol, l->idx)) gone = DeleteFileW(l->wpath) != 0;
    /* If the delete failed the socket is still ours: keep the record. */
    if (gone) truncate_lock(l->lock);
    CloseHandle(l->lock);
    free(l->wpath);
    free(l);
}
