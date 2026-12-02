/*
 * handle_guard.c - strips dangerous access from handles aimed at a watched
 * process.
 *
 * Registered once at load with ObRegisterCallbacks. For any handle open or
 * duplication whose target process is watched, the requested access is reduced
 * before the handle exists: the caller gets a valid handle that cannot read
 * memory, write memory, inject, suspend or read thread context.
 *
 * The callback must be fast and must not allocate. Everything it needs is in
 * the fixed protected array and one PID comparison.
 */
#include "aegis.h"

#define AE_ALTITUDE L"321000"

static PVOID g_registration = NULL;

/* Access that makes external cheating practical. Everything else is left
 * alone so diagnostics, crash handlers and the OS keep working. */
#define AE_STRIP_PROCESS (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | \
                          PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION | \
                          PROCESS_CREATE_THREAD)

#define AE_STRIP_THREAD  (THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | \
                          THREAD_SET_CONTEXT | THREAD_SET_INFORMATION | \
                          THREAD_SET_LIMITED_INFORMATION)

static BOOLEAN AeTrustedCaller(HANDLE caller)
{
    char image[64];

    /* System and idle hold the object manager's own references. */
    if (caller == NULL || (ULONG_PTR)caller <= 4)
        return TRUE;
    if (AeIsProtected(caller))
        return TRUE;

    /* Defensive tooling and the shell are expected to open handles during
     * normal operation; blocking them breaks the machine, not the cheat. This is
     * the caller's image name, not the caller's identity as current process -
     * in a pre-operation callback the caller is always the current process, so
     * that comparison would allow everyone. */
    image[0] = 0;
    if (NT_SUCCESS(AeQueryProcessImage(caller, image, sizeof(image)))) {
        static const char *trusted[] = {
            "System", "Registry", "smss.exe", "csrss.exe", "wininit.exe",
            "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
            "explorer.exe", "taskmgr.exe", "MsMpEng.exe", "NisSrv.exe",
            "WerFault.exe", "dwm.exe", "audiodg.exe", "conhost.exe"
        };
        for (ULONG i = 0; i < sizeof(trusted) / sizeof(trusted[0]); ++i) {
            if (AeEndsWithI(image, trusted[i]))
                return TRUE;
        }
    }
    return FALSE;
}

static OB_PREOP_CALLBACK_STATUS AePreProcess(PVOID context, POB_PRE_OPERATION_INFORMATION info)
{
    PEPROCESS target;
    HANDLE    target_pid, caller_pid;
    ACCESS_MASK original, strip;

    UNREFERENCED_PARAMETER(context);

    if (!info || !(g_aegis.policy & AE_POLICY_HANDLE_GUARD))
        return OB_PREOP_SUCCESS;
    if (info->KernelHandle)
        return OB_PREOP_SUCCESS;          /* our own and the OS's handles */

    target = (PEPROCESS)info->Object;
    if (!target)
        return OB_PREOP_SUCCESS;

    target_pid = PsGetProcessId(target);
    if (!AeIsProtected(target_pid))
        return OB_PREOP_SUCCESS;

    caller_pid = PsGetCurrentProcessId();
    if (caller_pid == target_pid)
        return OB_PREOP_SUCCESS;          /* the process asking about itself */
    if (AeTrustedCaller(caller_pid))
        return OB_PREOP_SUCCESS;

    strip    = AE_STRIP_PROCESS;
    original = info->Parameters->CreateHandleInformation.OriginalDesiredAccess;
    if (!(original & strip))
        return OB_PREOP_SUCCESS;

    info->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;

    AeEventPushEx(AeEventHandleStripped, AeSevWarn, (ULONG)(ULONG_PTR)caller_pid,
                  (ULONG)(ULONG_PTR)PsGetCurrentThreadId(),
                  (ULONG64)(ULONG_PTR)target_pid,
                  (ULONG64)(original & strip), "",
                  "process handle access downgraded");
    return OB_PREOP_SUCCESS;
}

static OB_PREOP_CALLBACK_STATUS AePreThread(PVOID context, POB_PRE_OPERATION_INFORMATION info)
{
    PETHREAD  thread;
    PEPROCESS owner;
    HANDLE    owner_pid, caller_pid;
    ACCESS_MASK original, strip;

    UNREFERENCED_PARAMETER(context);

    if (!info || !(g_aegis.policy & AE_POLICY_HANDLE_GUARD))
        return OB_PREOP_SUCCESS;
    if (info->KernelHandle)
        return OB_PREOP_SUCCESS;

    thread = (PETHREAD)info->Object;
    if (!thread)
        return OB_PREOP_SUCCESS;

    owner = IoThreadToProcess(thread);
    if (!owner)
        return OB_PREOP_SUCCESS;

    owner_pid = PsGetProcessId(owner);
    if (!AeIsProtected(owner_pid))
        return OB_PREOP_SUCCESS;

    caller_pid = PsGetCurrentProcessId();
    if (caller_pid == owner_pid)
        return OB_PREOP_SUCCESS;          /* the owner inspecting its own thread */
    if (AeTrustedCaller(caller_pid))
        return OB_PREOP_SUCCESS;

    strip    = AE_STRIP_THREAD;
    original = info->Parameters->CreateHandleInformation.OriginalDesiredAccess;
    if (!(original & strip))
        return OB_PREOP_SUCCESS;

    info->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;

    AeEventPushEx(AeEventHandleStripped, AeSevFlag, (ULONG)(ULONG_PTR)caller_pid,
                  (ULONG)(ULONG_PTR)PsGetCurrentThreadId(),
                  (ULONG64)(ULONG_PTR)owner_pid,
                  (ULONG64)(original & strip), "",
                  "thread handle access downgraded");
    return OB_PREOP_SUCCESS;
}

NTSTATUS AeHandleGuardInit(VOID)
{
    OB_OPERATION_REGISTRATION ops[2];
    OB_CALLBACK_REGISTRATION  reg;
    UNICODE_STRING            altitude;
    NTSTATUS                  status;

    RtlInitUnicodeString(&altitude, AE_ALTITUDE);

    RtlZeroMemory(ops, sizeof(ops));
    ops[0].ObjectType    = PsProcessType;
    ops[0].Operations    = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[0].PreOperation  = AePreProcess;
    ops[0].PostOperation = NULL;

    ops[1].ObjectType    = PsThreadType;
    ops[1].Operations    = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[1].PreOperation  = AePreThread;
    ops[1].PostOperation = NULL;

    RtlZeroMemory(&reg, sizeof(reg));
    reg.Version                    = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 2;
    reg.Altitude                   = altitude;
    reg.RegistrationContext        = NULL;
    reg.OperationRegistration      = ops;

    status = ObRegisterCallbacks(&reg, &g_registration);
    if (!NT_SUCCESS(status)) {
        AeEventPush(AeEventPolicyChange, AeSevWarn, "handle guard registration failed");
        g_registration = NULL;
        g_aegis.policy &= ~AE_POLICY_HANDLE_GUARD;
    }
    return status;
}

VOID AeHandleGuardStop(VOID)
{
    if (g_registration) {
        ObUnRegisterCallbacks(g_registration);
        g_registration = NULL;
    }
}
