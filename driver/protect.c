/*
 * protect.c - the set of processes under watch.
 *
 * Small fixed array, one spinlock. Handle callbacks run at PASSIVE_LEVEL but
 * thread creation notify can run at APC level, so lookups must not block or
 * allocate. Linear scan over 32 entries is the right data structure here.
 */
#include "aegis.h"

static KSPIN_LOCK g_lock_ready;
static volatile LONG g_lock_init = 0;

static VOID AeEnsureLock(VOID)
{
    if (InterlockedCompareExchange(&g_lock_init, 1, 0) == 0) {
        KeInitializeSpinLock(&g_lock_ready);
        InterlockedExchange(&g_lock_init, 2);
    }
    while (g_lock_init != 2)
        YieldProcessor();
}

BOOLEAN AeIsProtected(HANDLE pid)
{
    KIRQL irql;
    BOOLEAN found = FALSE;

    if (!pid)
        return FALSE;
    AeEnsureLock();

    KeAcquireSpinLock(&g_lock_ready, &irql);
    for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
        if (g_aegis.protect[i].active && g_aegis.protect[i].pid == pid) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_lock_ready, irql);
    return found;
}

NTSTATUS AeProtectAdd(HANDLE pid, const char *image)
{
    KIRQL   irql;
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;

    if (!pid)
        return STATUS_INVALID_PARAMETER;
    AeEnsureLock();

    KeAcquireSpinLock(&g_lock_ready, &irql);
    for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
        if (g_aegis.protect[i].active && g_aegis.protect[i].pid == pid) {
            status = STATUS_SUCCESS;      /* already watched */
            break;
        }
    }
    if (status != STATUS_SUCCESS) {
        for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
            if (!g_aegis.protect[i].active) {
                AeCopyAnsi(g_aegis.protect[i].image,
                           sizeof(g_aegis.protect[i].image), image);
                g_aegis.protect[i].pid = pid;
                InterlockedExchange(&g_aegis.protect[i].active, 1);
                status = STATUS_SUCCESS;
                break;
            }
        }
    }
    KeReleaseSpinLock(&g_lock_ready, irql);

    if (NT_SUCCESS(status)) {
        char detail[96];
        RtlStringCchPrintfA(detail, sizeof(detail), "watching %s (%lu)",
                            image ? image : "?", (unsigned long)(ULONG_PTR)pid);
        AeEventPushEx(AeEventPolicyChange, AeSevInfo, (ULONG)(ULONG_PTR)pid, 0,
                      0, 0, image, detail);
    }
    return status;
}

NTSTATUS AeProtectRemove(HANDLE pid)
{
    KIRQL   irql;
    NTSTATUS status = STATUS_NOT_FOUND;

    AeEnsureLock();
    KeAcquireSpinLock(&g_lock_ready, &irql);
    for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
        if (g_aegis.protect[i].active && g_aegis.protect[i].pid == pid) {
            InterlockedExchange(&g_aegis.protect[i].active, 0);
            g_aegis.protect[i].pid = NULL;
            g_aegis.protect[i].image[0] = 0;
            status = STATUS_SUCCESS;
            break;
        }
    }
    KeReleaseSpinLock(&g_lock_ready, irql);
    return status;
}

ULONG AeProtectCount(VOID)
{
    KIRQL irql;
    ULONG n = 0;

    AeEnsureLock();
    KeAcquireSpinLock(&g_lock_ready, &irql);
    for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
        if (g_aegis.protect[i].active)
            ++n;
    }
    KeReleaseSpinLock(&g_lock_ready, irql);
    return n;
}

VOID AeProtectRemoveAll(VOID)
{
    KIRQL irql;

    AeEnsureLock();
    KeAcquireSpinLock(&g_lock_ready, &irql);
    for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
        g_aegis.protect[i].pid = NULL;
        g_aegis.protect[i].image[0] = 0;
        g_aegis.protect[i].active = 0;
    }
    KeReleaseSpinLock(&g_lock_ready, irql);
}
