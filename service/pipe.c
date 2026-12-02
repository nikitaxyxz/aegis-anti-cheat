/*
 * pipe.c - client pipe server.
 *
 * One instance is created at a time and handed to whichever client connects
 * first. A title only needs one connection, and creating a fresh instance after
 * each disconnect keeps a wedged client from holding the slot.
 *
 * Reports are turned into ledger lines here. The verdict is conservative: a
 * single debugger or hardware breakpoint report is a warning, a patched .text is
 * a kick regardless of thresholds, because that one cannot happen by accident.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "pipe.h"
#include "driver_link.h"
#include "policy.h"

#define AE_PIPE_BUFFER 0x1000

static void AegisPipeEvent(const AEGIS_POLICY *policy, const AE_CLIENT_MSG *msg,
                           AE_SEVERITY severity)
{
    AE_EVENT event;

    memset(&event, 0, sizeof(event));
    event.type     = (msg->report_flags & AE_REPORT_PATCHED_TEXT) ? AeEventIntegrityFail
                   : (msg->report_flags & AE_REPORT_HOOK_DETECTED) ? AeEventThreadAnomaly
                   : (msg->report_flags & AE_REPORT_DEBUGGER) ? AeEventDebugAttach
                   : AeEventPolicyChange;
    event.severity = severity;
    event.pid      = msg->pid;
    {
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        event.timestamp = ((ULONGLONG)now.dwHighDateTime << 32) | now.dwLowDateTime;
    }
    strncpy_s(event.process, sizeof(event.process), msg->image, _TRUNCATE);
    strncpy_s(event.detail, sizeof(event.detail), msg->detail, _TRUNCATE);
    event.aux = msg->report_flags;

    AegisPolicyLedger(policy, &event);
}

static DWORD AegisPipeVerdict(const AEGIS_POLICY *policy, const AE_CLIENT_MSG *msg)
{
    if (msg->report_flags & AE_REPORT_PATCHED_TEXT)
        return AE_VERDICT_KICK;
    if (msg->report_flags & AE_REPORT_HOOK_DETECTED)
        return AE_VERDICT_KICK;
    if (msg->report_flags & AE_REPORT_DEBUGGER)
        return policy && policy->action == AE_ACTION_TERMINATE
               ? AE_VERDICT_KICK : AE_VERDICT_WARN;
    return AE_VERDICT_OK;
}

static VOID AegisPipeServeOne(HANDLE pipe, const AEGIS_POLICY *policy, AEGIS_LINK *link)
{
    AE_CLIENT_MSG msg;
    DWORD         read = 0;

    for (;;) {
        AE_CLIENT_MSG reply;
        DWORD         written = 0;
        DWORD         verdict;

        memset(&msg, 0, sizeof(msg));
        if (!ReadFile(pipe, &msg, sizeof(msg), &read, NULL) || read != sizeof(msg))
            break;
        if (msg.magic != AE_CLIENT_MAGIC)
            break;

        if (msg.kind == AeClientBye)
            break;

        verdict = AegisPipeVerdict(policy, &msg);

        if (msg.report_flags) {
            DWORD severity = (verdict & AE_VERDICT_KICK) ? AeSevKick
                           : (verdict & AE_VERDICT_WARN) ? AeSevWarn
                           : AeSevInfo;
            AegisPipeEvent(policy, &msg, (AE_SEVERITY)severity);
        }

        memset(&reply, 0, sizeof(reply));
        reply.magic  = AE_CLIENT_MAGIC;
        reply.kind   = AeClientVerdict;
        reply.pid    = GetCurrentProcessId();
        reply.flags  = verdict;
        strncpy_s(reply.image, sizeof(reply.image), msg.image, _TRUNCATE);

        if (!WriteFile(pipe, &reply, sizeof(reply), &written, NULL) ||
            written != sizeof(reply))
            break;

        if ((verdict & AE_VERDICT_KICK) && link && policy &&
            policy->action == AE_ACTION_TERMINATE && msg.pid) {
            /* The kill still goes through ring 0: the service has no handle on
             * the client, and deliberately so. */
            if (AegisLinkTerminate(link, msg.pid))
                printf("terminated pid %lu via driver (client report)\n",
                       (unsigned long)msg.pid);
        }
    }
}

static DWORD WINAPI AegisPipeThread(PVOID parameter)
{
    struct {
        HANDLE             stop;
        AEGIS_LINK        *link;
        const AEGIS_POLICY *policy;
    } *ctx = (void *)parameter;
    HANDLE stop = ctx->stop;
    AEGIS_LINK *link = ctx->link;
    const AEGIS_POLICY *policy = ctx->policy;

    /* The context is owned by main and outlives this thread only if the thread
     * copies what it needs; it does, so no bookkeeping is required here. */

    for (;;) {
        HANDLE pipe;
        BOOL   connected;

        if (WaitForSingleObject(stop, 0) == WAIT_OBJECT_0)
            break;

        pipe = CreateNamedPipeW(AE_PIPE_NAME,
                                PIPE_ACCESS_DUPLEX,
                                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE |
                                PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                1, AE_PIPE_BUFFER, AE_PIPE_BUFFER, 0, NULL);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (WaitForSingleObject(stop, 500) == WAIT_OBJECT_0)
                break;
            continue;
        }

        connected = ConnectNamedPipe(pipe, NULL)
                    ? TRUE
                    : (GetLastError() == ERROR_PIPE_CONNECTED);

        if (!connected) {
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            continue;
        }

        AegisPipeServeOne(pipe, policy, link);

        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }

    return 0;
}

HANDLE AegisPipeStart(HANDLE stop, void *link, const void *policy)
{
    static struct {
        HANDLE             stop;
        AEGIS_LINK        *link;
        const AEGIS_POLICY *policy;
    } context;

    context.stop   = stop;
    context.link   = (AEGIS_LINK *)link;
    context.policy = (const AEGIS_POLICY *)policy;

    return CreateThread(NULL, 0, AegisPipeThread, &context, 0, NULL);
}
