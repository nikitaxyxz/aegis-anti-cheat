/*
 * memory.c - cross-process read/write and module discovery.
 *
 * Reads go through MmCopyVirtualMemory, which does its own attach and copy and
 * is the documented path for this. No user-mode handle with VM_READ is ever
 * created, so a handle-protection callback has nothing to strip.
 *
 * Every entry point validates the request before touching it, and a partial
 * copy reports the bytes actually moved.
 */
#include "aegis.h"

#define AE_COPY_LIMIT  0x1000000u             /* 16 MB ceiling per request */
#define AE_USER_LIMIT  0x0000800000000000ull  /* top of canonical user VA  */

static NTSTATUS AeLookup(HANDLE pid, PEPROCESS *out)
{
    if (!out)
        return STATUS_INVALID_PARAMETER;
    *out = NULL;
    return PsLookupProcessByProcessId(pid, out);
}

NTSTATUS AeAttach(HANDLE pid, PKAPC_STATE apc, PEPROCESS *process)
{
    PEPROCESS target = NULL;
    NTSTATUS  status;

    if (!apc || !process)
        return STATUS_INVALID_PARAMETER;
    *process = NULL;

    status = PsLookupProcessByProcessId(pid, &target);
    if (!NT_SUCCESS(status))
        return status;

    KeStackAttachProcess(target, apc);
    *process = target;
    return STATUS_SUCCESS;
}

VOID AeDetach(PKAPC_STATE apc, PEPROCESS process)
{
    if (apc)
        KeUnstackDetachProcess(apc);
    if (process)
        ObDereferenceObject(process);
}

NTSTATUS AeReadProcessMemory(HANDLE pid, ULONG64 address, PVOID buffer,
                             SIZE_T size, PSIZE_T read)
{
    PEPROCESS target = NULL;
    NTSTATUS  status;
    SIZE_T    moved = 0;

    if (read)
        *read = 0;
    if (!buffer || size == 0 || address == 0)
        return STATUS_INVALID_PARAMETER;
    if (size > AE_COPY_LIMIT)
        return STATUS_INVALID_BUFFER_SIZE;
    if (address >= AE_USER_LIMIT || address + size < address)
        return STATUS_INVALID_PARAMETER;
    if (address + size > AE_USER_LIMIT)
        return STATUS_INVALID_PARAMETER;

    status = AeLookup(pid, &target);
    if (!NT_SUCCESS(status))
        return status;

    status = MmCopyVirtualMemory(target, (PVOID)(ULONG_PTR)address,
                                 PsGetCurrentProcess(), buffer, size,
                                 KernelMode, &moved);
    ObDereferenceObject(target);

    if (NT_SUCCESS(status))
        InterlockedAdd64(&g_aegis.total_read, (LONG64)moved);
    if (read)
        *read = moved;
    return status;
}

NTSTATUS AeWriteProcessMemory(HANDLE pid, ULONG64 address, const VOID *buffer,
                              SIZE_T size, PSIZE_T written)
{
    PEPROCESS target = NULL;
    NTSTATUS  status;
    SIZE_T    moved = 0;

    if (written)
        *written = 0;
    if (!buffer || size == 0 || address == 0)
        return STATUS_INVALID_PARAMETER;
    if (size > AE_COPY_LIMIT)
        return STATUS_INVALID_BUFFER_SIZE;
    if (address >= AE_USER_LIMIT || address + size < address)
        return STATUS_INVALID_PARAMETER;
    if (address + size > AE_USER_LIMIT)
        return STATUS_INVALID_PARAMETER;

    status = AeLookup(pid, &target);
    if (!NT_SUCCESS(status))
        return status;

    status = MmCopyVirtualMemory(PsGetCurrentProcess(), (PVOID)buffer,
                                 target, (PVOID)(ULONG_PTR)address,
                                 size, KernelMode, &moved);
    ObDereferenceObject(target);

    if (written)
        *written = moved;
    return status;
}

NTSTATUS AeQueryProcessImage(HANDLE pid, char *out, SIZE_T out_len)
{
    PEPROCESS process = NULL;
    NTSTATUS  status;
    PUCHAR    image;
    SIZE_T    len = 0;

    if (!out || out_len == 0)
        return STATUS_INVALID_PARAMETER;
    out[0] = 0;

    status = AeLookup(pid, &process);
    if (!NT_SUCCESS(status))
        return status;

    image = PsGetProcessImageFileName(process);
    if (image) {
        /* ImageFileName is 16 bytes and always terminated. Copy at most 15. */
        while (len < 15 && image[len])
            ++len;
        if (len > out_len - 1)
            len = out_len - 1;
        RtlCopyMemory(out, image, len);
        out[len] = 0;
    }
    ObDereferenceObject(process);
    return STATUS_SUCCESS;
}

/*
 * Full NT path of the executable backing a process, in the form the file system
 * expects ("\??\C:\..."). The loader's own path is not reachable from the EPROCESS
 * without walking the PEB, so this asks the target directly while attached.
 */
NTSTATUS AeQueryFullImagePath(HANDLE pid, char *out, SIZE_T out_len)
{
    KAPC_STATE     apc;
    PEPROCESS      process = NULL;
    NTSTATUS       status;
    ULONG          need = 0;
    PVOID          buffer = NULL;
    UNICODE_STRING us;
    ANSI_STRING    ansi;
    char           narrow[520];

    if (!out || out_len == 0)
        return STATUS_INVALID_PARAMETER;
    out[0] = 0;

    status = AeAttach(pid, &apc, &process);
    if (!NT_SUCCESS(status))
        return status;

    status = ZwQueryInformationProcess(ZwCurrentProcess(),
                                       ProcessImageFileName,
                                       NULL, 0, &need);
    if (status != STATUS_INFO_LENGTH_MISMATCH || need == 0) {
        AeDetach(&apc, process);
        return STATUS_INVALID_PARAMETER;
    }

    buffer = AE_ALLOC(need);
    if (!buffer) {
        AeDetach(&apc, process);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = ZwQueryInformationProcess(ZwCurrentProcess(),
                                       ProcessImageFileName,
                                       buffer, need, &need);
    AeDetach(&apc, process);
    if (!NT_SUCCESS(status)) {
        AE_FREE(buffer);
        return status;
    }

    us = *(UNICODE_STRING *)buffer;
    ansi.Buffer        = narrow;
    ansi.MaximumLength = (USHORT)sizeof(narrow);
    ansi.Length        = 0;

    status = RtlUnicodeStringToAnsiString(&ansi, &us, FALSE);
    if (NT_SUCCESS(status)) {
        ULONG n = ansi.Length;
        if (n >= sizeof(narrow))
            n = sizeof(narrow) - 1;
        narrow[n] = 0;

        RtlStringCchPrintfA(out, out_len, "\\??\\%s", narrow);
        status = STATUS_SUCCESS;
    }

    AE_FREE(buffer);
    return status;
}

/*
 * Walks the target PEB loader list. The PEB's fast lock is held because the list
 * is mutated by every DLL load, and a walk racing a load is a guaranteed
 * bugcheck on a live client that is still loading modules.
 */
NTSTATUS AeFindModule(HANDLE pid, const char *name, PULONG64 base, PULONG64 image_size)
{
    KAPC_STATE    apc;
    PEPROCESS     process = NULL;
    PPEB          peb = NULL;
    PPEB_LDR_DATA ldr = NULL;
    NTSTATUS      status;
    BOOLEAN       attached = FALSE;
    BOOLEAN       locked = FALSE;

    if (!base || !name)
        return STATUS_INVALID_PARAMETER;
    *base = 0;
    if (image_size)
        *image_size = 0;

    status = AeLookup(pid, &process);
    if (!NT_SUCCESS(status))
        return status;

    KeStackAttachProcess(process, &apc);
    attached = TRUE;

    __try {
        /* NtCurrentPeb reads the PEB pointer of the attached context, which is
         * the target's once KeStackAttachProcess has run. */
        peb = NtCurrentPeb();
        if (!peb || !peb->Ldr)
            __leave;

        ldr = peb->Ldr;

        KeEnterCriticalRegion();
        RtlEnterCriticalSection(peb->FastPebLock);
        locked = TRUE;

        {
            PLIST_ENTRY head = &ldr->InLoadOrderModuleList;
            PLIST_ENTRY entry = head->Flink;

            while (entry != head) {
                PLDR_DATA_TABLE_ENTRY mod =
                    CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
                ANSI_STRING string;
                char        buf[260];

                entry = entry->Flink;

                if (!mod->FullDllName.Buffer || mod->FullDllName.Length == 0)
                    continue;

                string.Buffer        = buf;
                string.MaximumLength = (USHORT)(sizeof(buf) - 1);
                string.Length        = 0;

                if (!NT_SUCCESS(RtlUnicodeStringToAnsiString(
                        &string, &mod->FullDllName, FALSE)))
                    continue;

                if (string.Length >= sizeof(buf))
                    string.Length = (USHORT)(sizeof(buf) - 1);

                buf[string.Length] = 0;
                if (AeEndsWithI(buf, name)) {
                    *base = (ULONG64)(ULONG_PTR)mod->DllBase;
                    if (image_size)
                        *image_size = (ULONG64)mod->SizeOfImage;
                    break;
                }
            }
        }
    }
    __finally {
        if (locked) {
            RtlLeaveCriticalSection(peb->FastPebLock);
            KeLeaveCriticalRegion();
        }
        if (attached)
            KeUnstackDetachProcess(&apc);
        ObDereferenceObject(process);
    }

    return (*base != 0) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}
