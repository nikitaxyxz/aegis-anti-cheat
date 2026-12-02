/*
 * aegis_shared.h - contract shared by the Aegis driver, service, SDK and tools.
 *
 * Everything crossing the device boundary is defined here exactly once. The
 * driver is the only writer of events; the service is the only reader.
 */
#ifndef AEGIS_SHARED_H
#define AEGIS_SHARED_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
typedef ULONG32 ae_u32;
typedef ULONG64 ae_u64;
typedef LONG32  ae_i32;
#else
#include <stdint.h>
typedef uint32_t ae_u32;
typedef uint64_t ae_u64;
typedef int32_t  ae_i32;
#endif

#define AEGIS_MAGIC      0x41454753u   /* 'AEGS' */
#define AEGIS_PROTOCOL   3

#define AEGIS_EVENT_QUEUE 512
#define AEGIS_EVENT_BATCH 64
#define AEGIS_DETAIL_MAX  192
#define AEGIS_MAX_PROTECT 32
#define AEGIS_SIG_MAX     512

typedef enum _AE_EVENT_TYPE {
    AeEventNone = 0,
    AeEventModuleLoad,        /* image mapped into a protected process      */
    AeEventUnsignedImage,     /* image has no embedded signature            */
    AeEventBlockedDriver,     /* image hash on the driver blocklist         */
    AeEventHandleStripped,    /* foreign handle open denied or downgraded   */
    AeEventThreadAnomaly,     /* thread start address outside every module  */
    AeEventPatternHit,        /* memory matched a known-cheat signature     */
    AeEventIntegrityFail,     /* protected module .text differs from policy */
    AeEventDebugAttach,       /* debugger or debug object present           */
    AeEventServiceLost,       /* heartbeat expired                          */
    AeEventPolicyChange,
    AeEventMax
} AE_EVENT_TYPE;

typedef enum _AE_SEVERITY {
    AeSevInfo = 0,
    AeSevWarn = 1,
    AeSevFlag = 2,
    AeSevKick = 3
} AE_SEVERITY;

#pragma pack(push, 8)

typedef struct _AE_EVENT {
    ae_u32  type;
    ae_u32  severity;
    ae_u32  pid;
    ae_u32  tid;
    ae_u64  timestamp;        /* 100ns units, system time                */
    ae_u64  address;          /* faulting / matching address, else 0     */
    ae_u64  aux;              /* type specific value                     */
    ae_u32  seq;
    ae_u32  reserved;
    char    process[64];      /* image name, ANSI, always terminated     */
    char    detail[AEGIS_DETAIL_MAX];
} AE_EVENT;

typedef struct _AE_HELLO {
    ae_u32 magic;
    ae_u32 protocol;
    ae_u32 pid;
    ae_u32 flags;
} AE_HELLO;

typedef struct _AE_HELLO_REPLY {
    ae_u32 magic;
    ae_u32 protocol;
    ae_u32 status;            /* 0 accepted, else AE_STATUS_*            */
    ae_u32 session;           /* required on every later request         */
    ae_u64 boot_nonce;
} AE_HELLO_REPLY;

typedef struct _AE_POLICY {
    ae_u32 session;
    ae_u32 flags;             /* AE_POLICY_*                             */
    ae_u32 heartbeat_ms;      /* service must beat within this window    */
    ae_u32 scan_interval_ms;  /* periodic memory scan cadence            */
    ae_u32 action;            /* AE_ACTION_* applied on AeSevKick        */
    ae_u32 max_scan_bytes;    /* ceiling per scan pass                   */
} AE_POLICY;

typedef struct _AE_PROTECT {
    ae_u32 session;
    ae_u32 pid;
    ae_u32 enable;
    ae_u32 reserved;
    char   image[64];
} AE_PROTECT;

typedef struct _AE_STATUS {
    ae_u32 magic;
    ae_u32 protocol;
    ae_u32 protected_count;
    ae_u32 event_count;
    ae_u32 queued;
    ae_u32 dropped;
    ae_u32 heartbeat_age_ms;
    ae_u32 policy_flags;
    ae_u32 scans_run;
    ae_u32 hits;
    ae_u64 total_read;
    ae_u64 last_scan;
} AE_STATUS;

typedef struct _AE_SCAN_REQ {
    ae_u32 session;
    ae_u32 pid;
    ae_u32 mode;              /* AE_SCAN_*                               */
    ae_u32 reserved;
} AE_SCAN_REQ;

#pragma pack(pop)

/* Policy flags. */
#define AE_POLICY_HANDLE_GUARD     0x00000001u
#define AE_POLICY_IMAGE_GUARD      0x00000002u
#define AE_POLICY_THREAD_GUARD     0x00000004u
#define AE_POLICY_MEMORY_SCAN      0x00000008u
#define AE_POLICY_INTEGRITY        0x00000010u
#define AE_POLICY_DEBUG_GUARD      0x00000020u
#define AE_POLICY_DEFAULT \
    (AE_POLICY_HANDLE_GUARD | AE_POLICY_IMAGE_GUARD | AE_POLICY_THREAD_GUARD | \
     AE_POLICY_MEMORY_SCAN | AE_POLICY_INTEGRITY | AE_POLICY_DEBUG_GUARD)

/* Kick actions. */
#define AE_ACTION_LOG     0
#define AE_ACTION_TERMINATE 1

/* Scan modes. */
#define AE_SCAN_QUICK     0    /* pattern pass over committed private pages */
#define AE_SCAN_FULL      1    /* pattern pass over all committed pages     */
#define AE_SCAN_INTEGRITY 2    /* module .text hash verification only       */

/* Hello status values. */
#define AE_STATUS_OK           0
#define AE_STATUS_BAD_MAGIC    1
#define AE_STATUS_BAD_PROTOCOL 2
#define AE_STATUS_NOT_ELEVATED 3
#define AE_STATUS_BAD_CALLER   4
#define AE_STATUS_ALREADY_UP   5
#define AE_STATUS_POLICY       6

#define AE_IOCTL(index) \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800 + (index), METHOD_BUFFERED, \
             FILE_READ_DATA | FILE_WRITE_DATA)

#define AE_IOCTL_HELLO        AE_IOCTL(0)
#define AE_IOCTL_HEARTBEAT    AE_IOCTL(1)
#define AE_IOCTL_GET_EVENTS   AE_IOCTL(2)
#define AE_IOCTL_SET_POLICY   AE_IOCTL(3)
#define AE_IOCTL_PROTECT      AE_IOCTL(4)
#define AE_IOCTL_STATUS       AE_IOCTL(5)
#define AE_IOCTL_SCAN         AE_IOCTL(6)
#define AE_IOCTL_TERMINATE    AE_IOCTL(7)

/* ------------------------------------------------------------------ client
 *
 * The game-side SDK does not talk to the driver; it talks to the service over a
 * named pipe. That keeps gaming clients unprivileged and means the only process
 * holding a session with ring 0 is the service.
 */
#define AE_PIPE_NAME      L"\\\\.\\pipe\\aegis-client"
#define AE_CLIENT_MAGIC   0x41454743u   /* 'AEGC' */

typedef enum _AE_CLIENT_KIND {
    AeClientHello   = 1,
    AeClientReport  = 2,
    AeClientVerdict = 3,
    AeClientBye     = 4
} AE_CLIENT_KIND;

#pragma pack(push, 8)

typedef struct _AE_CLIENT_MSG {
    ae_u32 magic;
    ae_u32 kind;
    ae_u32 pid;
    ae_u32 flags;
    ae_u32 module_count;
    ae_u32 report_flags;
    ae_u64 uptime_ms;
    char   image[64];
    char   detail[AEGIS_DETAIL_MAX];
} AE_CLIENT_MSG;

#pragma pack(pop)

/* report_flags */
#define AE_REPORT_DEBUGGER      0x00000001u
#define AE_REPORT_PATCHED_TEXT  0x00000002u
#define AE_REPORT_MODULE_EXTRA  0x00000004u
#define AE_REPORT_HOOK_DETECTED 0x00000008u

/* verdict flags returned to the client */
#define AE_VERDICT_OK       0x00000000u
#define AE_VERDICT_WARN     0x00000001u
#define AE_VERDICT_KICK     0x00000002u

#ifdef _KERNEL_MODE
#define AE_TAG 'segA'
#endif

#endif /* AEGIS_SHARED_H */
