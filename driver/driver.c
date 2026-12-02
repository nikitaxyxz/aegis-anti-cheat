/*
 * driver.c - load, unload, dispatch and the service watchdog.
 *
 * The device is a control channel only. Every request is answered from kernel
 * state; nothing here maps user buffers directly or trusts a length. Inputs are
 * read out of the buffered packet with checked lengths, and the reply is sized
 * by the caller's output buffer.
 *
 * Authority is a per-load session number handed out once, to a caller that is
 * both elevated and resolvable to an installed Aegis image. Every later request
 * carries it. Losing the service invalidates the session.
 */
#include "aegis.h"

#define AE_PROCESS_IMAGE_FILE_NAME 27

AE_STATE g_aegis;

static UNICODE_STRING g_device_name;
static UNICODE_STRING g_link_name;

/* ------------------------------------------------------------- authority */

static NTSTATUS AeCallerImage(char *out, SIZE_T out_len)
{
    NTSTATUS        status;
    ULONG           need = 0;
    PVOID           buffer = NULL;
    UNICODE_STRING *un;
    ANSI_STRING     ansi;
    char            local[260];

    if (!out || out_len == 0)
        return STATUS_INVALID_PARAMETER;
    out[0] = 0;

    status = ZwQueryInformationProcess(ZwCurrentProcess(),
                                       (PROCESSINFOCLASS)AE_PROCESS_IMAGE_FILE_NAME,
                                       NULL, 0, &need);
    if (status != STATUS_INFO_LENGTH_MISMATCH || need == 0)
        return STATUS_INVALID_PARAMETER;

    buffer = AE_ALLOC(need);
    if (!buffer)
        return STATUS_INSUFFICIENT_RESOURCES;

    status = ZwQueryInformationProcess(ZwCurrentProcess(),
                                       (PROCESSINFOCLASS)AE_PROCESS_IMAGE_FILE_NAME,
                                       buffer, need, &need);
    if (!NT_SUCCESS(status)) {
        AE_FREE(buffer);
        return status;
    }

    un = (UNICODE_STRING *)buffer;
    ansi.Buffer        = local;
    ansi.MaximumLength = (USHORT)sizeof(local);
    ansi.Length        = 0;

    status = RtlUnicodeStringToAnsiString(&ansi, un, FALSE);
    if (NT_SUCCESS(status)) {
        ULONG n = ansi.Length;
        if (n > out_len - 1)
            n = (ULONG)(out_len - 1);
        RtlCopyMemory(out, local, n);
        out[n] = 0;
    }

    AE_FREE(buffer);
    return status;
}

/*
 * System runs with an unrestricted token but with TokenElevation clear, because
 * that flag tracks UAC elevation rather than privilege. A service account has to
 * be accepted on its identity, not on the flag.
 */
static BOOLEAN AeCallerPrivileged(VOID)
{
    PACCESS_TOKEN  token;
    PVOID          info = NULL;
    NTSTATUS       status;
    BOOLEAN        privileged = FALSE;

    if (PsGetCurrentProcess() == PsInitialSystemProcess)
        return TRUE;

    token = PsReferencePrimaryToken(PsGetCurrentProcess());
    if (!token)
        return FALSE;

    status = SeQueryInformationToken(token, TokenElevation, &info);
    if (NT_SUCCESS(status) && info) {
        TOKEN_ELEVATION *te = (TOKEN_ELEVATION *)info;
        privileged = te->TokenIsElevated ? TRUE : FALSE;
        ExFreePool(info);
    }

    PsDereferencePrimaryToken(token);
    return privileged;
}

/*
 * Registry allow list, written by the installer:
 *   HKLM\SOFTWARE\Aegis\ServiceImage  (REG_SZ, full NT path)
 * When it is absent the name check below is the whole policy, which is what
 * lets a source build run without an INF install.
 */
static BOOLEAN AePathAllowed(const char *image)
{
    UNICODE_STRING    key_path;
    OBJECT_ATTRIBUTES attr;
    HANDLE            key = NULL;
    WCHAR             value[520];
    ULONG             length = 0;
    NTSTATUS          status;
    UNICODE_STRING    value_name;
    BOOLEAN           allowed = FALSE;

    if (!image || !image[0])
        return FALSE;

    RtlInitUnicodeString(&key_path, L"\\Registry\\Machine\\SOFTWARE\\Aegis");
    InitializeObjectAttributes(&attr, &key_path,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwOpenKey(&key, KEY_READ, &attr);
    if (!NT_SUCCESS(status))
        return FALSE;

    RtlInitUnicodeString(&value_name, L"ServiceImage");
    status = ZwQueryValueKey(key, &value_name, KeyValuePartialInformation,
                             value, sizeof(value), &length);
    ZwClose(key);

    if (NT_SUCCESS(status) && length > FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data)) {
        KEY_VALUE_PARTIAL_INFORMATION *kv = (KEY_VALUE_PARTIAL_INFORMATION *)value;
        ANSI_STRING ansi;
        char        narrow[260];

        if (kv->Type != REG_SZ || kv->DataLength == 0)
            return FALSE;

        ansi.Buffer        = narrow;
        ansi.MaximumLength = (USHORT)sizeof(narrow);
        ansi.Length        = 0;

        {
            UNICODE_STRING stored;
            stored.Buffer        = (PWSTR)kv->Data;
            stored.Length        = (USHORT)kv->DataLength;
            stored.MaximumLength = (USHORT)kv->DataLength;

            if (NT_SUCCESS(RtlUnicodeStringToAnsiString(&ansi, &stored, FALSE))) {
                ULONG n = ansi.Length;
                if (n >= sizeof(narrow))
                    n = sizeof(narrow) - 1;
                narrow[n] = 0;
                allowed = AeEndsWithI(image, narrow) || AeEndsWithI(narrow, image);
            }
        }
    }

    return allowed;
}

static BOOLEAN AeCallerAllowed(VOID)
{
    char image[260];

    if (!AeCallerPrivileged())
        return FALSE;

    if (!NT_SUCCESS(AeCallerImage(image, sizeof(image))))
        return FALSE;

    if (AePathAllowed(image))
        return TRUE;

    /* Name plus location. A copy of the binary on the desktop is not the
     * installed service, and elevation alone is one UAC prompt away. */
    if ((AeEndsWithI(image, "aegis-service.exe") ||
         AeEndsWithI(image, "aegisctl.exe")) &&
        (AeContainsI(image, "\\program files") ||
         AeContainsI(image, "\\windows\\system32")))
        return TRUE;

    return FALSE;
}

/* ------------------------------------------------------------- dispatch */

static NTSTATUS AeComplete(PIRP irp, NTSTATUS status, ULONG bytes)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = bytes;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS AeHello(PIRP irp, ULONG in_len, ULONG out_len)
{
    AE_HELLO        req_copy;
    AE_HELLO       *req = (AE_HELLO *)irp->AssociatedIrp.SystemBuffer;
    AE_HELLO_REPLY *reply;
    LARGE_INTEGER   perf;
    ULONG           session;

    if (in_len < sizeof(AE_HELLO) || out_len < sizeof(AE_HELLO_REPLY))
        return AeComplete(irp, STATUS_BUFFER_TOO_SMALL, 0);

    /* METHOD_BUFFERED uses one buffer for request and reply, so the request has
     * to be copied out before the reply overwrites it. */
    RtlCopyMemory(&req_copy, req, sizeof(req_copy));

    reply = (AE_HELLO_REPLY *)irp->AssociatedIrp.SystemBuffer;
    reply->magic      = AEGIS_MAGIC;
    reply->protocol   = AEGIS_PROTOCOL;
    reply->session    = 0;
    reply->boot_nonce = g_aegis.boot_nonce;

    if (req_copy.magic != AEGIS_MAGIC) {
        reply->status = AE_STATUS_BAD_MAGIC;
        return AeComplete(irp, STATUS_SUCCESS, sizeof(*reply));
    }
    if (req_copy.protocol != AEGIS_PROTOCOL) {
        reply->status = AE_STATUS_BAD_PROTOCOL;
        return AeComplete(irp, STATUS_SUCCESS, sizeof(*reply));
    }
    if (!AeCallerAllowed()) {
        reply->status = AE_STATUS_BAD_CALLER;
        AeEventPushEx(AeEventPolicyChange, AeSevWarn,
                      (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), 0, 0, 0, "",
                      "hello rejected: caller not authorised");
        return AeComplete(irp, STATUS_SUCCESS, sizeof(*reply));
    }

    /* A fresh session per handshake means a number copied out of an earlier run
     * cannot be replayed into this one. */
    KeQueryPerformanceCounter(&perf);
    session = (ULONG)(perf.QuadPart ^ g_aegis.boot_nonce ^ AeSystemTime());
    session ^= session >> 16;
    if (session == 0)
        session = 0x5E55104u;

    InterlockedExchange(&g_aegis.session, (LONG)session);
    InterlockedExchange64(&g_aegis.last_beat, (LONG64)AeSystemTime());

    reply->session = session;
    reply->status  = AE_STATUS_OK;

    AeEventPushEx(AeEventPolicyChange, AeSevInfo,
                  (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), 0, 0, 0, "",
                  "service handshake accepted");
    return AeComplete(irp, STATUS_SUCCESS, sizeof(*reply));
}

static BOOLEAN AeSessionOk(ULONG supplied)
{
    LONG current = g_aegis.session;
    return current != 0 && supplied == (ULONG)current;
}

static NTSTATUS AeDispatch(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack;
    ULONG        code, in_len, out_len;
    PVOID        buffer;
    NTSTATUS     status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG        bytes = 0;

    UNREFERENCED_PARAMETER(device);

    stack = IoGetCurrentIrpStackLocation(irp);

    if (stack->MajorFunction == IRP_MJ_CREATE ||
        stack->MajorFunction == IRP_MJ_CLOSE ||
        stack->MajorFunction == IRP_MJ_CLEANUP)
        return AeComplete(irp, STATUS_SUCCESS, 0);

    code    = stack->Parameters.DeviceIoControl.IoControlCode;
    in_len  = stack->Parameters.DeviceIoControl.InputBufferLength;
    out_len = stack->Parameters.DeviceIoControl.OutputBufferLength;
    buffer  = irp->AssociatedIrp.SystemBuffer;

    if (code == AE_IOCTL_HELLO)
        return AeHello(irp, in_len, out_len);

    if (!buffer)
        return AeComplete(irp, STATUS_INVALID_PARAMETER, 0);

    switch (code) {
    case AE_IOCTL_HEARTBEAT:
        if (in_len < sizeof(ULONG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!AeSessionOk(*(ULONG *)buffer)) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        InterlockedExchange64(&g_aegis.last_beat, (LONG64)AeSystemTime());
        status = STATUS_SUCCESS;
        break;

    case AE_IOCTL_GET_EVENTS:
        if (in_len < sizeof(ULONG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!AeSessionOk(*(ULONG *)buffer)) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (out_len < sizeof(AE_EVENT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        {
            ULONG max = out_len / sizeof(AE_EVENT);
            if (max > AEGIS_EVENT_BATCH)
                max = AEGIS_EVENT_BATCH;
            bytes  = AeEventPop((AE_EVENT *)buffer, max) * sizeof(AE_EVENT);
            status = STATUS_SUCCESS;
        }
        break;

    case AE_IOCTL_SET_POLICY: {
        AE_POLICY *p = (AE_POLICY *)buffer;
        if (in_len < sizeof(AE_POLICY)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!AeSessionOk(p->session)) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        InterlockedExchange(&g_aegis.policy, (LONG)p->flags);
        InterlockedExchange(&g_aegis.action, (LONG)p->action);
        InterlockedExchange(&g_aegis.heartbeat_ms,
                            p->heartbeat_ms ? (LONG)p->heartbeat_ms : 5000);
        InterlockedExchange(&g_aegis.scan_interval,
                            p->scan_interval_ms ? (LONG)p->scan_interval_ms : 15000);
        InterlockedExchange(&g_aegis.max_scan_bytes,
                            p->max_scan_bytes ? (LONG)p->max_scan_bytes : 0x800000);
        InterlockedExchange64(&g_aegis.last_beat, (LONG64)AeSystemTime());
        AeEventPushEx(AeEventPolicyChange, AeSevInfo, 0, 0, 0, p->flags, "",
                      "policy updated");
        status = STATUS_SUCCESS;
        break;
    }

    case AE_IOCTL_PROTECT: {
        AE_PROTECT *p = (AE_PROTECT *)buffer;
        if (in_len < sizeof(AE_PROTECT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!AeSessionOk(p->session)) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        p->image[sizeof(p->image) - 1] = 0;
        if (p->enable)
            status = AeProtectAdd((HANDLE)(ULONG_PTR)p->pid, p->image);
        else
            status = AeProtectRemove((HANDLE)(ULONG_PTR)p->pid);
        break;
    }

    case AE_IOCTL_STATUS: {
        AE_STATUS *st;
        ULONG64    now, beat;
        if (in_len < sizeof(ULONG)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!AeSessionOk(*(ULONG *)buffer)) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        if (out_len < sizeof(AE_STATUS)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        st = (AE_STATUS *)buffer;
        RtlZeroMemory(st, sizeof(*st));
        st->magic           = AEGIS_MAGIC;
        st->protocol        = AEGIS_PROTOCOL;
        st->protected_count = AeProtectCount();
        st->event_count     = (ULONG)g_aegis.seq;
        st->queued          = AeEventQueued();
        st->dropped         = (ULONG)g_aegis.dropped;
        st->policy_flags    = (ULONG)g_aegis.policy;
        st->scans_run       = (ULONG)g_aegis.scans_run;
        st->hits            = (ULONG)g_aegis.hits;
        st->total_read      = (ae_u64)g_aegis.total_read;
        st->last_scan       = (ae_u64)g_aegis.last_scan;

        now  = AeSystemTime();
        beat = (ULONG64)g_aegis.last_beat;
        st->heartbeat_age_ms = beat ? (ULONG)((now - beat) / 10000ull) : 0xFFFFFFFFu;

        bytes  = sizeof(*st);
        status = STATUS_SUCCESS;
        break;
    }

    case AE_IOCTL_SCAN: {
        AE_SCAN_REQ *p = (AE_SCAN_REQ *)buffer;
        if (in_len < sizeof(AE_SCAN_REQ)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!AeSessionOk(p->session)) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        status = AeScanProcess((HANDLE)(ULONG_PTR)p->pid, p->mode);
        break;
    }

    case AE_IOCTL_TERMINATE: {
        AE_PROTECT *p = (AE_PROTECT *)buffer;
        if (in_len < sizeof(AE_PROTECT)) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!AeSessionOk(p->session)) {
            status = STATUS_ACCESS_DENIED;
            break;
        }
        AeTerminate((HANDLE)(ULONG_PTR)p->pid, "service requested termination");
        status = STATUS_SUCCESS;
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    return AeComplete(irp, status, bytes);
}

/* ------------------------------------------------------------- watchdog */

static VOID AeWatchdogThread(PVOID context)
{
    LARGE_INTEGER interval;
    UNREFERENCED_PARAMETER(context);

    for (;;) {
        ULONG   limit = (ULONG)g_aegis.heartbeat_ms;
        ULONG64 now, beat;

        if (g_aegis.stopping)
            break;

        if (limit < 1000)
            limit = 1000;
        interval.QuadPart = -((LONGLONG)limit * 10000LL);
        KeWaitForSingleObject(&g_aegis.stop_event, Executive, KernelMode, FALSE, &interval);

        if (g_aegis.stopping)
            break;

        now  = AeSystemTime();
        beat = (ULONG64)g_aegis.last_beat;
        if (beat == 0)
            continue;

        if ((now - beat) / 10000ull > (ULONG64)limit * 3ull) {
            AeEventPushEx(AeEventServiceLost, AeSevFlag, 0, 0, 0, 0, "",
                          "service heartbeat expired");
            InterlockedExchange(&g_aegis.session, 0);

            if ((ULONG)g_aegis.action == AE_ACTION_TERMINATE) {
                for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
                    if (g_aegis.protect[i].active)
                        AeTerminate(g_aegis.protect[i].pid,
                                    "protected client dropped: service lost");
                }
            }
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* ------------------------------------------------------------- lifecycle */

static VOID AeUnload(PDRIVER_OBJECT driver)
{
    AeImageGuardStop();
    AeProcessGuardStop();
    AeThreadGuardStop();
    AeHandleGuardStop();

    g_aegis.stopping = 1;
    KeSetEvent(&g_aegis.stop_event, IO_NO_INCREMENT, FALSE);

    if (g_aegis.watchdog_thread_handle) {
        if (g_aegis.watchdog_thread) {
            KeWaitForSingleObject(g_aegis.watchdog_thread, Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(g_aegis.watchdog_thread);
            g_aegis.watchdog_thread = NULL;
        }
        ZwClose(g_aegis.watchdog_thread_handle);
        g_aegis.watchdog_thread_handle = NULL;
    }

    AeScanStop();
    AeProtectRemoveAll();

    if (g_link_name.Buffer)
        IoDeleteSymbolicLink(&g_link_name);
    if (driver->DeviceObject)
        IoDeleteDevice(driver->DeviceObject);

    g_aegis.device = NULL;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path)
{
    NTSTATUS       status;
    PDEVICE_OBJECT device = NULL;

    UNREFERENCED_PARAMETER(registry_path);

    RtlZeroMemory(&g_aegis, sizeof(g_aegis));
    KeInitializeSpinLock(&g_aegis.event_lock);
    KeInitializeEvent(&g_aegis.stop_event, NotificationEvent, FALSE);

    g_aegis.policy         = AE_POLICY_DEFAULT;
    g_aegis.action         = AE_ACTION_LOG;
    g_aegis.heartbeat_ms   = 5000;
    g_aegis.scan_interval  = 15000;
    g_aegis.max_scan_bytes = 0x800000;   /* 8 MB per process per pass */
    g_aegis.boot_nonce     = AeSystemTime() ^ (ULONG64)(ULONG_PTR)driver;

    RtlInitUnicodeString(&g_device_name, L"\\Device\\Aegis");
    RtlInitUnicodeString(&g_link_name, L"\\DosDevices\\Aegis");

    status = IoCreateDevice(driver, 0, &g_device_name,
                            FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                            FALSE, &device);
    if (!NT_SUCCESS(status))
        return status;

    device->Flags |= DO_BUFFERED_IO;
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    g_aegis.device = device;

    status = IoCreateSymbolicLink(&g_link_name, &g_device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        g_aegis.device = NULL;
        return status;
    }

    driver->MajorFunction[IRP_MJ_CREATE]         = AeDispatch;
    driver->MajorFunction[IRP_MJ_CLOSE]          = AeDispatch;
    driver->MajorFunction[IRP_MJ_CLEANUP]        = AeDispatch;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = AeDispatch;
    driver->DriverUnload                         = AeUnload;

    /* Guards are independent: one failing must not take the driver down, so the
     * failure is recorded as an event and the matching policy bit is cleared. */
    AeHandleGuardInit();
    AeImageGuardInit();
    AeProcessGuardInit();
    AeThreadGuardInit();
    AeScanInit();

    status = PsCreateSystemThread(&g_aegis.watchdog_thread_handle, THREAD_ALL_ACCESS,
                                  NULL, NULL, NULL, AeWatchdogThread, NULL);
    if (NT_SUCCESS(status)) {
        if (!NT_SUCCESS(ObReferenceObjectByHandle(g_aegis.watchdog_thread_handle,
                                                  THREAD_ALL_ACCESS, *PsThreadType,
                                                  KernelMode,
                                                  (PVOID *)&g_aegis.watchdog_thread,
                                                  NULL)))
            g_aegis.watchdog_thread = NULL;
    }

    AeEventPushEx(AeEventPolicyChange, AeSevInfo, 0, 0, 0,
                  (ULONG64)AE_POLICY_DEFAULT, "aegis online");

    return STATUS_SUCCESS;
}
