/*
 * process_guard.c - process creation and exit notifications.
 *
 * Used for two things: refusing to start images that exist only to load kernel
 * payloads, and cleaning the watched set when a client exits so a recycled PID
 * is never silently watched.
 *
 * The callback is EX (PsSetCreateProcessNotifyRoutineEx), so returning a failure
 * status actually cancels the creation.
 */
#include "aegis.h"

static PVOID g_notify = NULL;

static const char *g_refuse[] = {
    "kdmapper.exe", "kd2.exe", "mapdriver.exe", "drvload.exe",
    "winio64.exe", "dbk64.exe", "physmem.exe", "rwdrv.exe"
};

static BOOLEAN AeRefuseImage(const char *image)
{
    for (ULONG i = 0; i < sizeof(g_refuse) / sizeof(g_refuse[0]); ++i) {
        if (AeEndsWithI(image, g_refuse[i]))
            return TRUE;
    }
    return FALSE;
}

static VOID AeProcessNotify(PEPROCESS process, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    char image[64];

    image[0] = 0;
    if (info && info->ImageFileName && info->ImageFileName->Buffer &&
        info->ImageFileName->Length > 0) {
        ULONG n = info->ImageFileName->Length / sizeof(WCHAR);
        ULONG out = 0;
        for (ULONG i = 0; i < n && out + 1 < sizeof(image); ++i) {
            WCHAR c = info->ImageFileName->Buffer[i];
            if (c == L'\\' || c == L'/')
                out = 0;
            else
                image[out++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
        }
        image[out] = 0;
    } else {
        AeQueryProcessImage(pid, image, sizeof(image));
    }

    if (info) {
        /* Creation. */
        if ((g_aegis.policy & AE_POLICY_IMAGE_GUARD) && AeRefuseImage(image)) {
            AeEventPushEx(AeEventBlockedDriver, AeSevKick, (ULONG)(ULONG_PTR)pid,
                          (ULONG)(ULONG_PTR)PsGetCurrentThreadId(), 0, 0,
                          image, "blocked mapper process creation");
            info->CreationStatus = STATUS_ACCESS_DENIED;
            return;
        }

        /* A watched client that spawns a child is worth one line in the log:
         * launchers do this, and so do injectors. */
        if (AeIsProtected(PsGetCurrentProcessId()) && image[0]) {
            char detail[AEGIS_DETAIL_MAX];
            RtlStringCchPrintfA(detail, sizeof(detail),
                                "watched process spawned %s (pid %lu)", image,
                                (unsigned long)(ULONG_PTR)pid);
            AeEventPushEx(AeEventPolicyChange, AeSevInfo, (ULONG)(ULONG_PTR)pid,
                          (ULONG)(ULONG_PTR)PsGetCurrentThreadId(), 0, 0,
                          image, detail);
        }
    } else {
        /* Exit. Release the watch so a recycled PID does not inherit it. */
        if (AeIsProtected(pid)) {
            AeProtectRemove(pid);
            AeEventPushEx(AeEventPolicyChange, AeSevInfo, (ULONG)(ULONG_PTR)pid,
                          0, 0, 0, image, "watched process exited");
        }
    }

    UNREFERENCED_PARAMETER(process);
}

NTSTATUS AeProcessGuardInit(VOID)
{
    NTSTATUS status = PsSetCreateProcessNotifyRoutineEx(AeProcessNotify, FALSE);

    if (!NT_SUCCESS(status)) {
        AeEventPush(AeEventPolicyChange, AeSevWarn, "process guard registration failed");
        return status;
    }
    g_notify = (PVOID)AeProcessNotify;
    return STATUS_SUCCESS;
}

VOID AeProcessGuardStop(VOID)
{
    if (g_notify) {
        PsSetCreateProcessNotifyRoutineEx(AeProcessNotify, TRUE);
        g_notify = NULL;
    }
}
