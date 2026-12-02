/*
 * driver_link.c - DeviceIoControl wrappers.
 *
 * Every call checks the reply size the driver reports rather than trusting the
 * struct size we asked for: a protocol mismatch should surface as an error, not
 * as a half-filled struct.
 */
#include "driver_link.h"

#include <stdio.h>

static const wchar_t *kDevicePath = L"\\\\.\\Aegis";

static int AegisCall(AEGIS_LINK *link, DWORD code, void *in, DWORD in_len,
                     void *out, DWORD out_len, DWORD *returned)
{
    DWORD got = 0;

    if (returned)
        *returned = 0;
    if (!link || !link->ready || link->device == INVALID_HANDLE_VALUE)
        return 0;
    if (!DeviceIoControl(link->device, code, in, in_len, out, out_len, &got, NULL)) {
        link->last_error = GetLastError();
        return 0;
    }
    if (returned)
        *returned = got;
    return 1;
}

const char *AegisEventName(DWORD type)
{
    switch (type) {
    case AeEventModuleLoad:      return "module_load";
    case AeEventUnsignedImage:   return "unsigned_image";
    case AeEventBlockedDriver:   return "blocked_image";
    case AeEventHandleStripped:  return "handle_stripped";
    case AeEventThreadAnomaly:   return "thread_anomaly";
    case AeEventPatternHit:      return "pattern_hit";
    case AeEventIntegrityFail:   return "integrity_fail";
    case AeEventDebugAttach:     return "debug_attach";
    case AeEventServiceLost:     return "service_lost";
    case AeEventPolicyChange:    return "policy";
    default:                     return "unknown";
    }
}

const char *AegisSeverityName(DWORD severity)
{
    switch (severity) {
    case AeSevInfo:  return "info";
    case AeSevWarn:  return "warn";
    case AeSevFlag:  return "flag";
    case AeSevKick:  return "kick";
    default:         return "?";
    }
}

int AegisLinkOpen(AEGIS_LINK *link)
{
    AE_HELLO       hello;
    AE_HELLO_REPLY reply;
    DWORD          returned = 0;

    if (!link)
        return 1;

    link->ready = FALSE;
    link->session = 0;
    link->device = CreateFileW(kDevicePath, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (link->device == INVALID_HANDLE_VALUE) {
        link->last_error = GetLastError();
        return 2;
    }

    ZeroMemory(&hello, sizeof(hello));
    hello.magic    = AEGIS_MAGIC;
    hello.protocol = AEGIS_PROTOCOL;
    hello.pid      = GetCurrentProcessId();

    if (!AegisCall(link, AE_IOCTL_HELLO, &hello, sizeof(hello),
                   &reply, sizeof(reply), &returned) ||
        returned < sizeof(reply)) {
        link->last_error = GetLastError();
        CloseHandle(link->device);
        link->device = INVALID_HANDLE_VALUE;
        return 3;
    }

    if (reply.magic != AEGIS_MAGIC || reply.protocol != AEGIS_PROTOCOL) {
        link->last_error = ERROR_REVISION_MISMATCH;
        CloseHandle(link->device);
        link->device = INVALID_HANDLE_VALUE;
        return 4;
    }

    if (reply.status != AE_STATUS_OK) {
        link->last_error = reply.status;
        CloseHandle(link->device);
        link->device = INVALID_HANDLE_VALUE;
        return 5;
    }

    link->session = reply.session;
    link->ready = TRUE;
    link->last_heartbeat = GetTickCount();
    return 0;
}

void AegisLinkClose(AEGIS_LINK *link)
{
    if (!link)
        return;
    if (link->device != INVALID_HANDLE_VALUE && link->device != NULL)
        CloseHandle(link->device);
    link->device = INVALID_HANDLE_VALUE;
    link->ready = FALSE;
    link->session = 0;
}

int AegisLinkReopen(AEGIS_LINK *link)
{
    AegisLinkClose(link);
    return AegisLinkOpen(link);
}

int AegisLinkHeartbeat(AEGIS_LINK *link)
{
    int ok = AegisCall(link, AE_IOCTL_HEARTBEAT, &link->session,
                       sizeof(link->session), NULL, 0, NULL);
    if (ok)
        link->last_heartbeat = GetTickCount();
    else
        link->ready = FALSE;
    return ok;
}

int AegisLinkSetPolicy(AEGIS_LINK *link, const AE_POLICY *policy)
{
    AE_POLICY copy;

    if (!link || !policy)
        return 0;
    copy = *policy;
    copy.session = link->session;
    return AegisCall(link, AE_IOCTL_SET_POLICY, &copy, sizeof(copy), NULL, 0, NULL);
}

int AegisLinkProtect(AEGIS_LINK *link, DWORD pid, const char *image, int enable)
{
    AE_PROTECT req;

    if (!link)
        return 0;
    ZeroMemory(&req, sizeof(req));
    req.session = link->session;
    req.pid     = pid;
    req.enable  = enable ? 1 : 0;
    if (image) {
        strncpy_s(req.image, sizeof(req.image), image, _TRUNCATE);
    }
    return AegisCall(link, AE_IOCTL_PROTECT, &req, sizeof(req), NULL, 0, NULL);
}

int AegisLinkTerminate(AEGIS_LINK *link, DWORD pid)
{
    AE_PROTECT req;

    if (!link)
        return 0;
    ZeroMemory(&req, sizeof(req));
    req.session = link->session;
    req.pid     = pid;
    return AegisCall(link, AE_IOCTL_TERMINATE, &req, sizeof(req), NULL, 0, NULL);
}

int AegisLinkScan(AEGIS_LINK *link, DWORD pid, DWORD mode)
{
    AE_SCAN_REQ req;

    if (!link)
        return 0;
    ZeroMemory(&req, sizeof(req));
    req.session = link->session;
    req.pid     = pid;
    req.mode    = mode;
    return AegisCall(link, AE_IOCTL_SCAN, &req, sizeof(req), NULL, 0, NULL);
}

int AegisLinkStatus(AEGIS_LINK *link, AE_STATUS *out)
{
    DWORD    returned = 0;
    AE_STATUS local;

    if (!link || !out)
        return 0;
    ZeroMemory(&local, sizeof(local));
    if (!AegisCall(link, AE_IOCTL_STATUS, &link->session, sizeof(link->session),
                   &local, sizeof(local), &returned))
        return 0;
    if (returned < sizeof(local))
        return 0;
    *out = local;
    return 1;
}

int AegisLinkEvents(AEGIS_LINK *link, AE_EVENT *out, int max)
{
    DWORD returned = 0;
    ULONG request;
    int   count;

    if (!link || !out || max <= 0)
        return -1;
    if (max > AEGIS_EVENT_BATCH)
        max = AEGIS_EVENT_BATCH;

    request = link->session;
    if (!AegisCall(link, AE_IOCTL_GET_EVENTS, &request, sizeof(request),
                   out, (DWORD)max * (DWORD)sizeof(AE_EVENT), &returned))
        return -1;

    if (returned % sizeof(AE_EVENT) != 0)
        return -1;

    count = (int)(returned / sizeof(AE_EVENT));
    return count > max ? max : count;
}
