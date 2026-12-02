/*
 * thread_guard.c - thread creation notifications.
 *
 * A thread appearing inside a watched process whose creator is a *different*
 * process is remote thread creation: the mechanism every injector uses, whether
 * it goes through CreateRemoteThread, NtCreateThreadEx, or a queue behind
 * SetThreadContext. The notification gives us that pair directly, which is a
 * stronger signal than any post-hoc stack walk.
 *
 * Threads created by their own process are ignored: games create worker threads
 * constantly and flagging those would bury the real events.
 */
#include "aegis.h"

static PVOID g_notify = NULL;

static VOID AeThreadNotify(HANDLE pid, HANDLE tid, BOOLEAN create)
{
    HANDLE owner_pid, creator_pid;

    UNREFERENCED_PARAMETER(tid);

    if (!create)
        return;                            /* thread creation cancelled */

    if (!(g_aegis.policy & AE_POLICY_THREAD_GUARD))
        return;

    owner_pid   = pid;
    creator_pid = PsGetCurrentProcessId();

    if (!AeIsProtected(owner_pid))
        return;

    /* Same process, or the process itself is the creator: normal. */
    if (owner_pid == creator_pid)
        return;

    /* Creation by a trusted system component is normal too - the loader,
     * the debugger service and the crash handler all do it. */
    {
        char image[64];
        image[0] = 0;
        if (NT_SUCCESS(AeQueryProcessImage(creator_pid, image, sizeof(image)))) {
            static const char *trusted[] = {
                "System", "smss.exe", "csrss.exe", "services.exe", "lsass.exe",
                "svchost.exe", "WerFault.exe", "MsMpEng.exe", "NisSrv.exe"
            };
            for (ULONG i = 0; i < sizeof(trusted) / sizeof(trusted[0]); ++i) {
                if (AeEndsWithI(image, trusted[i]))
                    return;
            }
        }
    }

    {
        char detail[AEGIS_DETAIL_MAX];
        char creator[AEGIS_DETAIL_MAX];

        creator[0] = 0;
        AeQueryProcessImage(creator_pid, creator, sizeof(creator));

        RtlStringCchPrintfA(detail, sizeof(detail),
                            "remote thread in watched process from %s",
                            creator[0] ? creator : "unknown");

        AeEventPushEx(AeEventThreadAnomaly, AeSevKick,
                      (ULONG)(ULONG_PTR)owner_pid,
                      (ULONG)(ULONG_PTR)PsGetCurrentThreadId(),
                      0, (ULONG64)(ULONG_PTR)creator_pid,
                      creator, detail);
    }
}

NTSTATUS AeThreadGuardInit(VOID)
{
    NTSTATUS status = PsSetCreateThreadNotifyRoutine(AeThreadNotify);

    if (!NT_SUCCESS(status)) {
        AeEventPush(AeEventPolicyChange, AeSevWarn, "thread guard registration failed");
        g_aegis.policy &= ~AE_POLICY_THREAD_GUARD;
        return status;
    }
    g_notify = (PVOID)AeThreadNotify;
    return STATUS_SUCCESS;
}

VOID AeThreadGuardStop(VOID)
{
    if (g_notify) {
        PsRemoveCreateThreadNotifyRoutine(AeThreadNotify);
        g_notify = NULL;
    }
}
