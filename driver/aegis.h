/*
 * aegis.h - driver internal interfaces.
 *
 * One header so each guard file only sees the primitives it needs, and the
 * globals live in exactly one translation unit.
 */
#ifndef AEGIS_DRIVER_H
#define AEGIS_DRIVER_H

#include <ntifs.h>
#include <ntddk.h>
#include <ntstrsafe.h>
#include "../common/aegis_shared.h"

/*
 * Pool allocation. ExAllocatePoolWithTag is deprecated in current WDKs and the
 * driver projects build with warnings as errors, so prefer the modern call when
 * the target version has it.
 */
#if defined(NTDDI_WIN10_VB) && (NTDDI_VERSION >= NTDDI_WIN10_VB)
#define AE_ALLOC(size) ExAllocatePool2(POOL_FLAG_NON_PAGED, (size), AE_TAG)
#else
#define AE_ALLOC(size) ExAllocatePoolWithTag(NonPagedPool, (size), AE_TAG)
#endif
#define AE_FREE(p) ExFreePoolWithTag((p), AE_TAG)

/* ------------------------------------------------------------- state */

typedef struct _AE_PROTECTED {
    volatile LONG active;
    HANDLE  pid;
    char    image[64];
} AE_PROTECTED;

typedef struct _AE_STATE {
    PDEVICE_OBJECT  device;
    KSPIN_LOCK      event_lock;
    AE_EVENT        events[AEGIS_EVENT_QUEUE];
    ULONG           head;
    ULONG           tail;
    volatile LONG   dropped;
    ULONG           seq;

    KSPIN_LOCK      protect_lock;
    AE_PROTECTED    protect[AEGIS_MAX_PROTECT];

    volatile LONG   session;
    volatile LONG   heartbeat_ms;
    volatile LONG64 last_beat;
    volatile LONG   policy;
    volatile LONG   action;
    volatile LONG   scan_interval;
    volatile LONG   scans_run;
    volatile LONG   hits;
    volatile LONG64 total_read;
    volatile LONG64 last_scan;
    volatile LONG   max_scan_bytes;
    volatile LONG   stopping;
    ULONG64         boot_nonce;
    KEVENT          stop_event;

    PKTHREAD        scan_thread;
    HANDLE          scan_thread_handle;
    PKTHREAD        watchdog_thread;
    HANDLE          watchdog_thread_handle;
} AE_STATE;

extern AE_STATE g_aegis;

/* ------------------------------------------------------------- event */

VOID AeEventPushEx(ULONG type, ULONG severity, ULONG pid, ULONG tid,
                   ULONG64 address, ULONG64 aux,
                   const char *process, const char *detail);
VOID AeEventPush(ULONG type, ULONG severity, const char *detail);
ULONG AeEventPop(AE_EVENT *out, ULONG max);
ULONG AeEventQueued(VOID);

/* ------------------------------------------------------------- memory */

NTSTATUS AeReadProcessMemory(HANDLE pid, ULONG64 address, PVOID buffer, SIZE_T size, PSIZE_T read);
NTSTATUS AeWriteProcessMemory(HANDLE pid, ULONG64 address, const VOID *buffer, SIZE_T size, PSIZE_T written);
NTSTATUS AeQueryProcessImage(HANDLE pid, char *out, SIZE_T out_len);
NTSTATUS AeQueryFullImagePath(HANDLE pid, char *out, SIZE_T out_len);
NTSTATUS AeFindModule(HANDLE pid, const char *name, PULONG64 base, PULONG64 image_size);
NTSTATUS AeAttach(HANDLE pid, PKAPC_STATE apc, PEPROCESS *process);
VOID     AeDetach(PKAPC_STATE apc, PEPROCESS process);

/* ------------------------------------------------------------- guards */

NTSTATUS AeHandleGuardInit(VOID);
VOID     AeHandleGuardStop(VOID);
NTSTATUS AeImageGuardInit(VOID);
VOID     AeImageGuardStop(VOID);
NTSTATUS AeProcessGuardInit(VOID);
VOID     AeProcessGuardStop(VOID);
NTSTATUS AeThreadGuardInit(VOID);
VOID     AeThreadGuardStop(VOID);

/* ------------------------------------------------------------- protect */

BOOLEAN AeIsProtected(HANDLE pid);
NTSTATUS AeProtectAdd(HANDLE pid, const char *image);
NTSTATUS AeProtectRemove(HANDLE pid);
ULONG   AeProtectCount(VOID);
VOID    AeProtectRemoveAll(VOID);

/* ------------------------------------------------------------- scan */

NTSTATUS AeScanInit(VOID);
VOID     AeScanStop(VOID);
NTSTATUS AeScanProcess(HANDLE pid, ULONG mode);

/* ------------------------------------------------------------- util */

ULONG64 AeSystemTime(VOID);
VOID    AeCopyAnsi(char *dst, SIZE_T dst_len, const char *src);
VOID    AeTerminate(HANDLE pid, const char *reason);
VOID    AeAnsiToUpper(char *s);
BOOLEAN AeEndsWithI(const char *s, const char *suffix);
BOOLEAN AeContainsI(const char *s, const char *needle);

#endif
