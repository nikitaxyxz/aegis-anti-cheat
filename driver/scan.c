/*
 * scan.c - periodic memory inspection and module integrity.
 *
 * A system thread wakes every scan_interval_ms and performs two passes over each
 * watched process:
 *
 *   integrity - the .text of the main module is hashed in memory and compared
 *               against the same range in the file on disk. A patch applied at
 *               runtime changes the memory hash but not the file, which is the
 *               whole point of the comparison.
 *
 *   patterns  - committed, non-image, writable or executable pages are read in
 *               chunks and matched against the signature table. Chunks overlap
 *               by the longest signature so a match spanning a boundary is still
 *               found.
 *
 * All work is bounded: a page budget per pass, a hard cap per read, and a
 * region count cap so a deliberately fragmented heap cannot hold the thread.
 */
#include "aegis.h"
#include "pattern.h"
#include "sha256.h"

#define AE_PAGE        0x1000u
#define AE_CHUNK       0x10000u        /* 64 KB per read    */
#define AE_OVERLAP     32u
#define AE_MAX_REGIONS 4096u

typedef struct _AE_BASELINE {
    char          image[64];
    unsigned char hash[AE_SHA256_LEN];
    BOOLEAN       valid;
} AE_BASELINE;

static AE_BASELINE g_baselines[8];
static KSPIN_LOCK  g_baseline_lock;
static volatile LONG g_scan_stop = 0;

/* --------------------------------------------------------------- file hash */

static NTSTATUS AeHashFileRange(const char *dos_path, ULONG64 offset, ULONG length,
                                unsigned char out[AE_SHA256_LEN])
{
    UNICODE_STRING  path;
    OBJECT_ATTRIBUTES attr;
    IO_STATUS_BLOCK  ios;
    HANDLE          file = NULL;
    NTSTATUS        status;
    AE_SHA256_CTX   ctx;
    PUCHAR          buffer;
    WCHAR           wide[520];
    ULONG           i;
    ULONG           remaining = length;

    if (!dos_path || !out || length == 0)
        return STATUS_INVALID_PARAMETER;

    /* The image name is ANSI; convert without allocating from a pool at a
     * moment when the thread may be under memory pressure. */
    for (i = 0; dos_path[i] && i < 500; ++i)
        wide[i] = (WCHAR)(UCHAR)dos_path[i];
    wide[i] = 0;

    RtlInitUnicodeString(&path, wide);
    InitializeObjectAttributes(&attr, &path,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwCreateFile(&file, GENERIC_READ | SYNCHRONIZE, &attr, &ios, NULL,
                          FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE |
                          FILE_SEQUENTIAL_ONLY, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    buffer = (PUCHAR)AE_ALLOC(AE_CHUNK);
    if (!buffer) {
        ZwClose(file);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    AeSha256Init(&ctx);

    {
        LARGE_INTEGER pos;
        pos.QuadPart = (LONGLONG)offset;
        status = ZwReadFile(file, NULL, NULL, NULL, &ios, buffer, AE_CHUNK, &pos, NULL);
    }

    while (NT_SUCCESS(status) && remaining > 0) {
        ULONG got = (ULONG)ios.Information;
        if (got == 0)
            break;
        if (got > remaining)
            got = remaining;
        AeSha256Update(&ctx, buffer, got);
        remaining -= got;

        {
            LARGE_INTEGER pos;
            pos.QuadPart = (LONGLONG)(offset + (length - remaining));
            status = ZwReadFile(file, NULL, NULL, NULL, &ios, buffer,
                                remaining < AE_CHUNK ? remaining : AE_CHUNK,
                                &pos, NULL);
        }
    }

    AE_FREE(buffer);
    ZwClose(file);

    if (remaining != 0)
        return STATUS_END_OF_FILE;

    AeSha256Final(&ctx, out);
    return STATUS_SUCCESS;
}

/* --------------------------------------------------------------- module map */

typedef struct _AE_TEXT_RANGE {
    ULONG64 memory_base;    /* address of .text in the mapped image  */
    ULONG   memory_size;
    ULONG64 file_offset;    /* PointerToRawData in the file          */
    ULONG   file_size;      /* SizeOfRawData                         */
} AE_TEXT_RANGE;

static BOOLEAN AeTextRange(HANDLE pid, ULONG64 base, AE_TEXT_RANGE *out)
{
    IMAGE_DOS_HEADER     dos;
    IMAGE_FILE_HEADER    file;
    IMAGE_SECTION_HEADER sections[32];
    SIZE_T               read = 0;
    ULONG                count, i, section_offset;
    ULONG                signature = 0;

    if (!out)
        return FALSE;
    RtlZeroMemory(out, sizeof(*out));

    if (!NT_SUCCESS(AeReadProcessMemory(pid, base, &dos, sizeof(dos), &read)))
        return FALSE;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0)
        return FALSE;

    /*
     * The section table starts after the optional header, whose length is in the
     * file header. Using SizeOfOptionalHeader instead of a struct size means the
     * same code reads a 32-bit and a 64-bit image, which matters because a 32-bit
     * client is the common case and the driver is always 64-bit.
     */
    if (!NT_SUCCESS(AeReadProcessMemory(pid, base + (ULONG)dos.e_lfanew, &signature,
                                        sizeof(signature), &read)))
        return FALSE;
    if (signature != IMAGE_NT_SIGNATURE)
        return FALSE;

    if (!NT_SUCCESS(AeReadProcessMemory(pid,
            base + (ULONG)dos.e_lfanew + sizeof(ULONG), &file, sizeof(file), &read)))
        return FALSE;

    count = file.NumberOfSections;
    if (count == 0 || count > 32)
        return FALSE;

    section_offset = (ULONG)dos.e_lfanew + sizeof(ULONG) + sizeof(IMAGE_FILE_HEADER) +
                     file.SizeOfOptionalHeader;

    if (!NT_SUCCESS(AeReadProcessMemory(pid, base + section_offset, sections,
                                        count * sizeof(IMAGE_SECTION_HEADER), &read)))
        return FALSE;

    for (i = 0; i < count; ++i) {
        const char *name = (const char *)sections[i].Name;
        if (name[0] == '.' && name[1] == 't' && name[2] == 'e' && name[3] == 'x' &&
            name[4] == 't') {
            out->memory_base = base + sections[i].VirtualAddress;
            out->memory_size = sections[i].Misc.VirtualSize
                             ? sections[i].Misc.VirtualSize
                             : sections[i].SizeOfRawData;
            out->file_offset = sections[i].PointerToRawData;
            out->file_size   = sections[i].SizeOfRawData;
            return (out->memory_size != 0 && out->file_size != 0);
        }
    }
    return FALSE;
}

static NTSTATUS AeHashMemory(HANDLE pid, ULONG64 address, ULONG length,
                             unsigned char out[AE_SHA256_LEN])
{
    AE_SHA256_CTX ctx;
    PUCHAR        buffer;
    ULONG         done = 0;
    NTSTATUS      status = STATUS_SUCCESS;

    if (length == 0)
        return STATUS_INVALID_PARAMETER;

    buffer = (PUCHAR)AE_ALLOC(AE_CHUNK);
    if (!buffer)
        return STATUS_INSUFFICIENT_RESOURCES;

    AeSha256Init(&ctx);
    while (done < length) {
        ULONG     want = length - done;
        SIZE_T    got = 0;
        if (want > AE_CHUNK)
            want = AE_CHUNK;
        status = AeReadProcessMemory(pid, address + done, buffer, want, &got);
        if (!NT_SUCCESS(status) || got != want) {
            status = STATUS_END_OF_FILE;
            break;
        }
        AeSha256Update(&ctx, buffer, want);
        done += want;
    }
    AE_FREE(buffer);

    if (!NT_SUCCESS(status))
        return status;
    AeSha256Final(&ctx, out);
    return STATUS_SUCCESS;
}

/* -------------------------------------------------------------- baselines */

static NTSTATUS AeBaselineGet(const char *image, unsigned char out[AE_SHA256_LEN])
{
    KIRQL irql;

    KeAcquireSpinLock(&g_baseline_lock, &irql);
    for (ULONG i = 0; i < sizeof(g_baselines) / sizeof(g_baselines[0]); ++i) {
        if (g_baselines[i].valid && AeEndsWithI(g_baselines[i].image, image)) {
            RtlCopyMemory(out, g_baselines[i].hash, AE_SHA256_LEN);
            KeReleaseSpinLock(&g_baseline_lock, irql);
            return STATUS_SUCCESS;
        }
    }
    KeReleaseSpinLock(&g_baseline_lock, irql);
    return STATUS_NOT_FOUND;
}

static VOID AeBaselineSet(const char *image, const unsigned char hash[AE_SHA256_LEN])
{
    KIRQL irql;

    KeAcquireSpinLock(&g_baseline_lock, &irql);
    for (ULONG i = 0; i < sizeof(g_baselines) / sizeof(g_baselines[0]); ++i) {
        if (!g_baselines[i].valid || AeEndsWithI(g_baselines[i].image, image)) {
            AeCopyAnsi(g_baselines[i].image, sizeof(g_baselines[i].image), image);
            RtlCopyMemory(g_baselines[i].hash, hash, AE_SHA256_LEN);
            g_baselines[i].valid = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_baseline_lock, irql);
}

/* --------------------------------------------------------------- integrity */

static NTSTATUS AeCheckIntegrity(HANDLE pid, const char *image, ULONG64 module_base)
{
    AE_TEXT_RANGE range;
    unsigned char in_memory[AE_SHA256_LEN];
    unsigned char on_disk[AE_SHA256_LEN];
    unsigned char baseline[AE_SHA256_LEN];
    char          path[560];
    char          detail[AEGIS_DETAIL_MAX];
    NTSTATUS      status;
    ULONG         hash_len;

    if (!AeTextRange(pid, module_base, &range))
        return STATUS_NOT_FOUND;

    /*
     * VirtualSize is the loaded size, SizeOfRawData the file size; the two differ
     * by the tail padding of the last page. Hash the common length on both sides
     * or the comparison is guaranteed to fail on a clean image.
     */
    hash_len = range.file_size < range.memory_size ? range.file_size
                                                   : range.memory_size;
    if (hash_len == 0)
        return STATUS_NOT_FOUND;

    status = AeHashMemory(pid, range.memory_base, hash_len, in_memory);
    if (!NT_SUCCESS(status))
        return status;

    /* First pass on this image records what disk looks like. Later passes only
     * compare, which is the check that matters: a runtime patch changes memory
     * and leaves the file alone. */
    if (!NT_SUCCESS(AeBaselineGet(image, baseline))) {
        status = AeQueryFullImagePath(pid, path, sizeof(path));
        if (!NT_SUCCESS(status))
            return STATUS_NOT_FOUND;

        if (!NT_SUCCESS(AeHashFileRange(path, range.file_offset, hash_len, on_disk)))
            return STATUS_NOT_FOUND;
        AeBaselineSet(image, on_disk);
        InterlockedIncrement(&g_aegis.scans_run);
        return STATUS_SUCCESS;
    }

    if (RtlCompareMemory(baseline, in_memory, AE_SHA256_LEN) != AE_SHA256_LEN) {
        char hmem[65], hbase[65];
        AeSha256Hex(baseline, hbase);
        AeSha256Hex(in_memory, hmem);
        RtlStringCchPrintfA(detail, sizeof(detail),
                            ".text differs from baseline (%.8s vs %.8s)", hbase, hmem);
        AeEventPushEx(AeEventIntegrityFail, AeSevKick, (ULONG)(ULONG_PTR)pid,
                      0, range.memory_base, 0, image, detail);
        InterlockedIncrement(&g_aegis.hits);
        return STATUS_SUCCESS;
    }
    InterlockedIncrement(&g_aegis.scans_run);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ pattern */

/*
 * A PE image sitting in a private, non-image page is a manual map: the loader
 * never saw it, so the ordinary module list has no entry and the image guard
 * never fired. Checking the header is cheaper and far more specific than any
 * byte signature, and a page that is not a PE image costs four comparisons.
 */
static BOOLEAN AeLooksLikeMappedImage(const unsigned char *buffer, ULONG length)
{
    LONG lfanew;

    if (!buffer || length < 0x40 + 4)
        return FALSE;
    if (buffer[0] != 'M' || buffer[1] != 'Z')
        return FALSE;

    RtlCopyMemory(&lfanew, buffer + 0x3C, sizeof(lfanew));
    if (lfanew <= 0 || (ULONG)lfanew + 4 > length)
        return FALSE;

    return buffer[(ULONG)lfanew] == 'P' && buffer[(ULONG)lfanew + 1] == 'E' &&
           buffer[(ULONG)lfanew + 2] == 0  && buffer[(ULONG)lfanew + 3] == 0;
}

static VOID AeScanRegion(HANDLE pid, ULONG64 address, ULONG size, const char *image,
                         ULONG *budget)
{
    const AE_SIGNATURE *table;
    unsigned long       count = 0;
    PUCHAR              buffer;
    ULONG               offset = 0;

    if (*budget == 0 || size == 0)
        return;

    table = AeSignatureTable(&count);
    if (!table || count == 0)
        return;

    buffer = (PUCHAR)AE_ALLOC(AE_CHUNK + AE_OVERLAP);
    if (!buffer)
        return;

    while (offset < size && *budget > 0) {
        ULONG  want = size - offset;
        ULONG  chunk;
        SIZE_T got = 0;
        ULONG  i;

        chunk = (want > AE_CHUNK) ? AE_CHUNK : want;
        if (chunk > *budget)
            chunk = *budget;

        if (!NT_SUCCESS(AeReadProcessMemory(pid, address + offset, buffer, chunk, &got))
            || got != chunk)
            break;

        /* Only the first chunk of a region can be a mapped image header, and a
         * hit here is not a heuristic: an image in private memory has no loader
         * entry and no signature, so it is reported as a kick outright. */
        if (offset == 0 && AeLooksLikeMappedImage(buffer, chunk)) {
            char detail[AEGIS_DETAIL_MAX];
            RtlStringCchPrintfA(detail, sizeof(detail),
                                "PE image in private memory at 0x%llx",
                                (unsigned long long)address);
            AeEventPushEx(AeEventPatternHit, AeSevKick,
                          (ULONG)(ULONG_PTR)pid, 0, address, chunk, image, detail);
            InterlockedIncrement(&g_aegis.hits);
        }

        for (i = 0; i < count; ++i) {
            LONG hit;
            if (table[i].severity < AeSevWarn)
                continue;
            hit = AeFindPattern(buffer, chunk, &table[i]);
            if (hit >= 0) {
                char detail[AEGIS_DETAIL_MAX];
                RtlStringCchPrintfA(detail, sizeof(detail),
                                    "%s at 0x%llx",
                                    table[i].name,
                                    (unsigned long long)(address + offset + (ULONG)hit));
                AeEventPushEx(AeEventPatternHit, table[i].severity,
                              (ULONG)(ULONG_PTR)pid, 0,
                              address + offset + (ULONG)hit, table[i].length,
                              image, detail);
                InterlockedIncrement(&g_aegis.hits);
            }
        }

        *budget -= chunk;
        if (chunk <= AE_OVERLAP)
            break;
        offset += chunk - AE_OVERLAP;
    }

    AE_FREE(buffer);
}

static VOID AeScanVirtual(HANDLE pid, const char *image, ULONG mode, ULONG *budget)
{
    ULONG64 address = AE_PAGE;
    ULONG   regions = 0;

    while (regions < AE_MAX_REGIONS && *budget > 0) {
        MEMORY_BASIC_INFORMATION mbi;
        KAPC_STATE             apc;
        PEPROCESS              process = NULL;
        NTSTATUS               status;
        SIZE_T                 got = 0;

        if (!NT_SUCCESS(AeAttach(pid, &apc, &process)))
            return;

        status = ZwQueryVirtualMemory(ZwCurrentProcess(), (PVOID)(ULONG_PTR)address,
                                      MemoryBasicInformation, &mbi, sizeof(mbi), &got);
        AeDetach(&apc, process);

        if (!NT_SUCCESS(status) || mbi.RegionSize == 0)
            break;

        address = (ULONG64)(ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        ++regions;

        if (address < AE_PAGE)          /* wrapped the address space */
            break;

        if (mbi.State != MEM_COMMIT)
            continue;
        if (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE)
            continue;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))
            continue;

        /* Quick sweep = writable private pages, where injected stubs live.
         * Full sweep also takes read-only private pages. */
        if (mode == AE_SCAN_QUICK &&
            !(mbi.Protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY |
                             PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ)))
            continue;

        AeScanRegion(pid, (ULONG64)(ULONG_PTR)mbi.BaseAddress,
                     (ULONG)mbi.RegionSize, image, budget);
    }
}

/* ------------------------------------------------------------------- entry */

NTSTATUS AeScanProcess(HANDLE pid, ULONG mode)
{
    char     image[64];
    ULONG64  module_base = 0, module_size = 0;
    ULONG    budget;

    if (!pid)
        return STATUS_INVALID_PARAMETER;

    image[0] = 0;
    AeQueryProcessImage(pid, image, sizeof(image));

    if (!NT_SUCCESS(AeFindModule(pid, image, &module_base, &module_size)) || !module_base)
        return STATUS_NOT_FOUND;

    if (mode == AE_SCAN_INTEGRITY || (g_aegis.policy & AE_POLICY_INTEGRITY))
        AeCheckIntegrity(pid, image, module_base);

    if (mode != AE_SCAN_INTEGRITY && (g_aegis.policy & AE_POLICY_MEMORY_SCAN)) {
        budget = (ULONG)(g_aegis.max_scan_bytes > 0 ? g_aegis.max_scan_bytes : 0x800000);
        AeScanVirtual(pid, image, mode, &budget);
    }

    InterlockedExchange64(&g_aegis.last_scan, (LONG64)AeSystemTime());
    return STATUS_SUCCESS;
}

static VOID AeScanThread(PVOID context)
{
    LARGE_INTEGER interval;
    UNREFERENCED_PARAMETER(context);

    while (g_scan_stop == 0) {
        ULONG interval_ms = (ULONG)g_aegis.scan_interval;
        if (interval_ms < 1000)
            interval_ms = 1000;

        /* Wait on the stop event so unload does not have to spin. */
        interval.QuadPart = -((LONGLONG)interval_ms * 10000LL);
        KeWaitForSingleObject(&g_aegis.stop_event, Executive, KernelMode, FALSE, &interval);

        if (g_scan_stop)
            break;

        for (ULONG i = 0; i < AEGIS_MAX_PROTECT; ++i) {
            if (!g_aegis.protect[i].active)
                continue;
            if (g_scan_stop)
                break;
            AeScanProcess(g_aegis.protect[i].pid, AE_SCAN_QUICK);
        }
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS AeScanInit(VOID)
{
    NTSTATUS status;

    KeInitializeSpinLock(&g_baseline_lock);
    g_scan_stop = 0;

    status = PsCreateSystemThread(&g_aegis.scan_thread_handle, THREAD_ALL_ACCESS,
                                  NULL, NULL, NULL, AeScanThread, NULL);
    if (!NT_SUCCESS(status)) {
        AeEventPush(AeEventPolicyChange, AeSevWarn, "scan thread failed to start");
        return status;
    }

    status = ObReferenceObjectByHandle(g_aegis.scan_thread_handle, THREAD_ALL_ACCESS,
                                       *PsThreadType, KernelMode,
                                       (PVOID *)&g_aegis.scan_thread, NULL);
    if (!NT_SUCCESS(status))
        g_aegis.scan_thread = NULL;

    return STATUS_SUCCESS;
}

VOID AeScanStop(VOID)
{
    g_scan_stop = 1;
    KeSetEvent(&g_aegis.stop_event, IO_NO_INCREMENT, FALSE);

    if (g_aegis.scan_thread_handle) {
        if (g_aegis.scan_thread) {
            KeWaitForSingleObject(g_aegis.scan_thread, Executive, KernelMode, FALSE, NULL);
            ObDereferenceObject(g_aegis.scan_thread);
            g_aegis.scan_thread = NULL;
        }
        ZwClose(g_aegis.scan_thread_handle);
        g_aegis.scan_thread_handle = NULL;
    }
}
