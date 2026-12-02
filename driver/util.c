/*
 * util.c - time, strings and process termination.
 *
 * The only place that kills a process. Everything else raises an event and lets
 * the policy layer decide, so the kill path is one function under one lock.
 *
 * String helpers are hand-rolled: the driver may not link the CRT, and the
 * safe-string library allocates nothing but is heavier than three loops.
 */
#include "aegis.h"

ULONG64 AeSystemTime(VOID)
{
    LARGE_INTEGER t;
    KeQuerySystemTime(&t);
    return (ULONG64)t.QuadPart;
}

VOID AeAnsiToUpper(char *s)
{
    if (!s)
        return;
    while (*s) {
        if (*s >= 'a' && *s <= 'z')
            *s = (char)(*s - 'a' + 'A');
        ++s;
    }
}

static SIZE_T AeStrLen(const char *s)
{
    SIZE_T n = 0;
    if (!s)
        return 0;
    while (s[n])
        ++n;
    return n;
}

static char AeUpper(char c)
{
    return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
}

static BOOLEAN AeStrEqI(const char *a, const char *b)
{
    if (!a || !b)
        return a == b;
    while (*a && *b) {
        if (AeUpper(*a) != AeUpper(*b))
            return FALSE;
        ++a;
        ++b;
    }
    return *a == *b;
}

BOOLEAN AeEndsWithI(const char *s, const char *suffix)
{
    SIZE_T ls = AeStrLen(s);
    SIZE_T lf = AeStrLen(suffix);

    if (lf > ls)
        return FALSE;
    return AeStrEqI(s + (ls - lf), suffix);
}

BOOLEAN AeContainsI(const char *s, const char *needle)
{
    SIZE_T ls, ln, i, j;

    if (!s || !needle)
        return FALSE;
    ls = AeStrLen(s);
    ln = AeStrLen(needle);
    if (ln == 0 || ln > ls)
        return FALSE;

    for (i = 0; i + ln <= ls; ++i) {
        for (j = 0; j < ln; ++j) {
            if (AeUpper(s[i + j]) != AeUpper(needle[j]))
                break;
        }
        if (j == ln)
            return TRUE;
    }
    return FALSE;
}

VOID AeCopyAnsi(char *dst, SIZE_T dst_len, const char *src)
{
    SIZE_T i = 0;

    if (!dst || dst_len == 0)
        return;
    if (src) {
        for (; i + 1 < dst_len && src[i]; ++i)
            dst[i] = src[i];
    }
    dst[i] = 0;
}

VOID AeTerminate(HANDLE pid, const char *reason)
{
    PEPROCESS process = NULL;
    HANDLE    handle = NULL;
    NTSTATUS  status;

    status = PsLookupProcessByProcessId(pid, &process);
    if (!NT_SUCCESS(status))
        return;

    /*
     * AeEventPush, not AeEventPushEx: this is the record *of* a termination, and
     * the public entry point would treat a kick severity as a new order to kill
     * the same process, recursing forever.
     */
    {
        char detail[96];
        RtlStringCchPrintfA(detail, sizeof(detail), "terminated: %s (%lu)",
                            reason ? reason : "policy action",
                            (unsigned long)(ULONG_PTR)pid);
        AeEventPush(AeEventPolicyChange, AeSevKick, detail);
    }

    /* A kernel handle with PROCESS_TERMINATE is enough; no user-mode rights are
     * involved, so a handle-protection callback cannot veto the close. */
    if (NT_SUCCESS(ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL,
                                         PROCESS_TERMINATE, *PsProcessType,
                                         KernelMode, &handle))) {
        ZwTerminateProcess(handle, STATUS_ACCESS_DENIED);
        ZwClose(handle);
    }
    ObDereferenceObject(process);
}
