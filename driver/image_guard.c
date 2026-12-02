/*
 * image_guard.c - module load notifications.
 *
 * Runs in the context of the process loading the image, at PASSIVE_LEVEL, but
 * while the loader lock is held. That rules out file I/O and rules out
 * anything that can page: only the mapped headers are touched, and only
 * fields that are already resident because the loader just read them.
 *
 * Three checks, in increasing cost:
 *   1. image name against a small blocklist of loader and mapper artefacts
 *   2. optional header present, image not a raw file
 *   3. certificate table entry, which is what "signed" means at this stage
 */
#include "aegis.h"

static PVOID g_notify = NULL;

static const char *g_blocked[] = {
    "kd2.sys", "kdmapper.sys", "iqvw64e.sys", "winio64.sys", "winio32.sys",
    "dbk64.sys", "dbk32.sys", "gdrv.sys", "asiodrvg.sys", "speedfan.sys",
    "msio64.sys", "physmem.sys", "rwdrv.sys", "sense5ext.sys", "atszio.sys",
    "aegis.sys"      /* a second copy of us is always worth a note */
};

static const char *g_loader_artefacts[] = {
    ".asi", "dinput8.dll", "dsound.dll", "version.dll", "winmm.dll",
    "xinput1_3.dll", "d3d9.dll"
};

static BOOLEAN AeNameInList(const char *name, const char **list, ULONG count)
{
    for (ULONG i = 0; i < count; ++i) {
        if (AeEndsWithI(name, list[i]))
            return TRUE;
    }
    return FALSE;
}

static BOOLEAN AeImageSigned(PVOID base, ULONG size)
{
    PIMAGE_DOS_HEADER   dos;
    PIMAGE_FILE_HEADER  file;
    PIMAGE_DATA_DIRECTORY dir;
    PUCHAR              nt;
    ULONG               opt_at, dir_at;
    USHORT              magic;

    if (!base || size < sizeof(IMAGE_DOS_HEADER))
        return FALSE;

    dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return FALSE;
    if (dos->e_lfanew <= 0 || (ULONG)dos->e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER) > size)
        return FALSE;

    nt = (PUCHAR)base + dos->e_lfanew;
    if (*(PULONG)nt != IMAGE_NT_SIGNATURE)
        return FALSE;

    file   = (PIMAGE_FILE_HEADER)(nt + 4);
    opt_at = (ULONG)dos->e_lfanew + 4 + sizeof(IMAGE_FILE_HEADER);
    if (opt_at + 2 > size || file->SizeOfOptionalHeader < 2)
        return FALSE;

    /* A watched client is commonly 32-bit while the driver is always 64-bit, so
     * the optional header is interpreted by its own magic, not by the type the
     * driver was compiled for. The security directory sits at the same relative
     * position in both layouts; only the offset of the array differs. */
    magic  = *(PUSHORT)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
    dir_at = opt_at + (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC
                       ? FIELD_OFFSET(IMAGE_OPTIONAL_HEADER32, DataDirectory)
                       : FIELD_OFFSET(IMAGE_OPTIONAL_HEADER64, DataDirectory));

    if (dir_at + sizeof(IMAGE_DATA_DIRECTORY) * (IMAGE_DIRECTORY_ENTRY_SECURITY + 1) > size)
        return FALSE;

    dir = (PIMAGE_DATA_DIRECTORY)((PUCHAR)base + dir_at) + IMAGE_DIRECTORY_ENTRY_SECURITY;
    return dir->VirtualAddress != 0 && dir->Size != 0;
}

static VOID AeImageNotify(PUNICODE_STRING full, HANDLE pid, PIMAGE_INFO info)
{
    char   name[64];
    char   detail[AEGIS_DETAIL_MAX];
    ULONG  len = 0;

    if (!(g_aegis.policy & AE_POLICY_IMAGE_GUARD))
        return;
    if (!full || !full->Buffer || full->Length == 0)
        return;

    /* Copy the base name only: the notify path may not allocate, and the
     * directory is irrelevant for every check below. */
    for (ULONG i = 0; i < full->Length / sizeof(WCHAR); ++i) {
        WCHAR c = full->Buffer[i];
        if (c == L'\\' || c == L'/')
            len = 0;
        else if (len + 1 < sizeof(name)) {
            name[len++] = (c >= 0x20 && c < 0x7F) ? (char)c : '?';
        }
    }
    name[len] = 0;
    if (len == 0)
        return;

    if (AeNameInList(name, g_blocked, sizeof(g_blocked) / sizeof(g_blocked[0]))) {
        RtlStringCchPrintfA(detail, sizeof(detail), "blocked image loaded: %s", name);
        AeEventPushEx(AeEventBlockedDriver, AeSevKick,
                      (ULONG)(ULONG_PTR)pid, (ULONG)(ULONG_PTR)PsGetCurrentThreadId(),
                      info ? (ULONG64)(ULONG_PTR)info->ImageBase : 0, 0,
                      name, detail);
        return;
    }

    /* Only watched processes are inspected further. Everything else loading a
     * normal DLL is the OS doing its job. */
    if (!AeIsProtected(pid))
        return;

    if (info && info->ImageBase && !AeImageSigned(info->ImageBase, info->ImageSize)) {
        RtlStringCchPrintfA(detail, sizeof(detail), "unsigned image in watched process: %s", name);
        AeEventPushEx(AeEventUnsignedImage, AeSevWarn,
                      (ULONG)(ULONG_PTR)pid, (ULONG)(ULONG_PTR)PsGetCurrentThreadId(),
                      (ULONG64)(ULONG_PTR)info->ImageBase, info->ImageSize,
                      name, detail);
    }

    if (AeNameInList(name, g_loader_artefacts,
                     sizeof(g_loader_artefacts) / sizeof(g_loader_artefacts[0]))) {
        RtlStringCchPrintfA(detail, sizeof(detail), "loader artefact mapped: %s", name);
        AeEventPushEx(AeEventModuleLoad, AeSevFlag,
                      (ULONG)(ULONG_PTR)pid, (ULONG)(ULONG_PTR)PsGetCurrentThreadId(),
                      info ? (ULONG64)(ULONG_PTR)info->ImageBase : 0, 0,
                      name, detail);
    }
}

NTSTATUS AeImageGuardInit(VOID)
{
    NTSTATUS status = PsSetLoadImageNotifyRoutine(AeImageNotify);

    if (!NT_SUCCESS(status)) {
        AeEventPush(AeEventPolicyChange, AeSevWarn, "image guard registration failed");
        g_aegis.policy &= ~AE_POLICY_IMAGE_GUARD;
        return status;
    }
    g_notify = (PVOID)AeImageNotify;
    return STATUS_SUCCESS;
}

VOID AeImageGuardStop(VOID)
{
    if (g_notify) {
        PsRemoveLoadImageNotifyRoutine(AeImageNotify);
        g_notify = NULL;
    }
}
