/*
 * event.c - the single event ring.
 *
 * Producers are the guards and the scanner, running at arbitrary IRQL. The
 * consumer is the service, pulling batches at PASSIVE_LEVEL. Everything between
 * them is one spinlock and a fixed array, so no allocation happens on a
 * detection path and a full ring drops the oldest entry rather than blocking.
 */
#include "aegis.h"

static VOID AeEventFill(AE_EVENT *slot, ULONG type, ULONG severity,
                        ULONG pid, ULONG tid, ULONG64 address, ULONG64 aux,
                        const char *process, const char *detail)
{
    RtlZeroMemory(slot, sizeof(*slot));
    slot->type      = type;
    slot->severity  = severity;
    slot->pid       = pid;
    slot->tid       = tid;
    slot->address   = address;
    slot->aux       = aux;
    slot->timestamp = AeSystemTime();
    slot->seq       = (ULONG)InterlockedIncrement((volatile LONG *)&g_aegis.seq);
    AeCopyAnsi(slot->process, sizeof(slot->process), process);
    AeCopyAnsi(slot->detail, sizeof(slot->detail), detail);
}

/*
 * Insert without consulting policy. The kick path calls this: AeTerminate raises
 * its own record, and routing that through the public entry point would take the
 * terminate branch again and recurse until the stack died.
 */
static VOID AeEventInsert(ULONG type, ULONG severity, ULONG pid, ULONG tid,
                          ULONG64 address, ULONG64 aux,
                          const char *process, const char *detail)
{
    KIRQL irql;

    if (type == AeEventNone || type >= AeEventMax)
        type = AeEventNone;

    KeAcquireSpinLock(&g_aegis.event_lock, &irql);

    if (((g_aegis.head + 1) % AEGIS_EVENT_QUEUE) == g_aegis.tail) {
        /* Ring full: advance the tail. Losing the oldest event is better than
         * stalling a callback that may be holding a loader lock. */
        g_aegis.tail = (g_aegis.tail + 1) % AEGIS_EVENT_QUEUE;
        InterlockedIncrement(&g_aegis.dropped);
    }

    AeEventFill(&g_aegis.events[g_aegis.head], type, severity, pid, tid,
                address, aux, process, detail);
    g_aegis.head = (g_aegis.head + 1) % AEGIS_EVENT_QUEUE;

    KeReleaseSpinLock(&g_aegis.event_lock, irql);
}

VOID AeEventPushEx(ULONG type, ULONG severity, ULONG pid, ULONG tid,
                   ULONG64 address, ULONG64 aux,
                   const char *process, const char *detail)
{
    AeEventInsert(type, severity, pid, tid, address, aux, process, detail);

    /*
     * No inline kill. Producers run under the loader lock (image notify), inside
     * object-manager callbacks, or on a thread that belongs to the process being
     * judged; terminating from there can deadlock the machine or the client. The
     * service enforces by calling AE_IOCTL_TERMINATE, and the watchdog thread -
     * which owns no callback and holds no lock - is the only other killer.
     */
}

VOID AeEventPush(ULONG type, ULONG severity, const char *detail)
{
    AeEventInsert(type, severity, (ULONG)(ULONG_PTR)PsGetCurrentProcessId(),
                  (ULONG)(ULONG_PTR)PsGetCurrentThreadId(), 0, 0, "", detail);
}

ULONG AeEventPop(AE_EVENT *out, ULONG max)
{
    KIRQL irql;
    ULONG count = 0;

    if (!out || max == 0)
        return 0;

    KeAcquireSpinLock(&g_aegis.event_lock, &irql);
    while (count < max && g_aegis.tail != g_aegis.head) {
        out[count++] = g_aegis.events[g_aegis.tail];
        g_aegis.tail = (g_aegis.tail + 1) % AEGIS_EVENT_QUEUE;
    }
    KeReleaseSpinLock(&g_aegis.event_lock, irql);

    return count;
}

ULONG AeEventQueued(VOID)
{
    KIRQL irql;
    ULONG n;

    KeAcquireSpinLock(&g_aegis.event_lock, &irql);
    n = (g_aegis.head + AEGIS_EVENT_QUEUE - g_aegis.tail) % AEGIS_EVENT_QUEUE;
    KeReleaseSpinLock(&g_aegis.event_lock, irql);
    return n;
}
