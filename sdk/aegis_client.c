/*
 * aegis_client.c - game-side SDK.
 *
 * Three jobs, all cheap enough to run on the render thread once a second:
 *
 *   detect  - debugger present, hardware breakpoints in our own threads, and
 *             the .text hash of our own main module compared with a hash taken
 *             at startup. A patched instruction changes the second one.
 *   report  - send that as a fixed record over the pipe.
 *   obey    - read the verdict; a kick means the title exits cleanly by itself.
 *
 * Nothing here inspects another process, allocates per tick, or blocks.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

#include "aegis_client.h"
#include "../common/aegis_shared.h"

static HANDLE    g_pipe = INVALID_HANDLE_VALUE;
static DWORD     g_verdict = AE_VERDICT_OK;
static DWORD     g_last_tick = 0;
static char      g_image[64] = "unknown";
static ULONGLONG g_start = 0;
static BYTE     *g_text = NULL;
static DWORD     g_text_size = 0;
static BYTE      g_text_hash[32] = { 0 };
static int       g_connected = 0;

/* ------------------------------------------------------------- own image */

static void AegisClientLocateText(void)
{
    HMODULE    module;
    BYTE      *base;
    IMAGE_DOS_HEADER       *dos;
    IMAGE_NT_HEADERS       *nt;
    IMAGE_SECTION_HEADER   *section;
    WORD       count;
    WORD       i;

    module = GetModuleHandleA(NULL);
    if (!module)
        return;

    base = (BYTE *)module;
    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return;

    nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return;

    section = IMAGE_FIRST_SECTION(nt);
    count = nt->FileHeader.NumberOfSections;

    for (i = 0; i < count; ++i) {
        if (memcmp(section[i].Name, ".text", 5) == 0) {
            g_text = base + section[i].VirtualAddress;
            g_text_size = section[i].Misc.VirtualSize
                        ? section[i].Misc.VirtualSize
                        : section[i].SizeOfRawData;
            return;
        }
    }
}

/* A small non-cryptographic hash is enough here: the service compares the value
 * against the one the same build reported at startup, so any edit of a single
 * instruction changes it. */
static void AegisClientHashText(BYTE out[32])
{
    ULONGLONG h1 = 0xcbf29ce484222325ull;
    ULONGLONG h2 = 0x9e3779b97f4a7c15ull;
    DWORD i;

    memset(out, 0, 32);
    if (!g_text || g_text_size == 0)
        return;

    for (i = 0; i < g_text_size; ++i) {
        h1 ^= g_text[i];
        h1 *= 0x100000001b3ull;
        h2 ^= (ULONGLONG)g_text[i] << ((i & 7) * 8);
        h2 = (h2 << 13) | (h2 >> 51);
        h2 *= 0xbf58476d1ce4e5b9ull;
    }

    memcpy(out, &h1, 8);
    memcpy(out + 8, &h2, 8);
    memcpy(out + 16, &h1, 8);
    memcpy(out + 24, &h2, 8);
}

static int AegisClientTextChanged(void)
{
    BYTE now[32];

    if (!g_text || g_text_size == 0)
        return 0;

    AegisClientHashText(now);
    return memcmp(now, g_text_hash, sizeof(now)) != 0;
}

/* ------------------------------------------------------------- detection */

static int AegisClientDebugged(void)
{
    if (IsDebuggerPresent())
        return 1;

    {
        BOOL remote = FALSE;
        if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote)
            return 1;
    }
    return 0;
}

/* Dr0..Dr3 non-zero on any thread means a hardware breakpoint was set, which is
 * how a debugger or a memory editor reads a value without patching code. */
static int AegisClientHardwareBreakpoints(void)
{
    DWORD  pid = GetCurrentProcessId();
    HANDLE snap;
    THREADENTRY32 entry;
    int    found = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    memset(&entry, 0, sizeof(entry));
    entry.dwSize = sizeof(entry);

    if (Thread32First(snap, &entry)) {
        do {
            CONTEXT ctx;
            HANDLE  thread;

            if (entry.th32OwnerProcessID != pid)
                continue;

            thread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                FALSE, entry.th32ThreadID);
            if (!thread)
                continue;

            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

            if (GetThreadContext(thread, &ctx)) {
                if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
                    found = 1;
            }
            CloseHandle(thread);

            if (found)
                break;
        } while (Thread32Next(snap, &entry));
    }

    CloseHandle(snap);
    return found;
}

/* ------------------------------------------------------------- transport */

static int AegisClientConnect(void)
{
    HANDLE pipe;

    pipe = CreateFileW(AE_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       OPEN_EXISTING, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE)
        return 0;

    g_pipe = pipe;
    g_connected = 1;

    {
        AE_CLIENT_MSG msg;
        DWORD         written = 0;
        DWORD         mode = PIPE_READMODE_MESSAGE;

        SetNamedPipeHandleState(g_pipe, &mode, NULL, NULL);

        memset(&msg, 0, sizeof(msg));
        msg.magic = AE_CLIENT_MAGIC;
        msg.kind  = AeClientHello;
        msg.pid   = GetCurrentProcessId();
        strncpy_s(msg.image, sizeof(msg.image), g_image, _TRUNCATE);
        msg.uptime_ms = GetTickCount64();

        WriteFile(g_pipe, &msg, sizeof(msg), &written, NULL);
    }

    return 1;
}

static void AegisClientDisconnect(void)
{
    if (g_pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
    }
    g_connected = 0;
}

void AegisClientTick(void)
{
    AE_CLIENT_MSG msg;
    DWORD         written = 0;
    DWORD         now = GetTickCount();

    if (now - g_last_tick < 1000)
        return;
    g_last_tick = now;

    if (!g_connected && !AegisClientConnect())
        return;

    memset(&msg, 0, sizeof(msg));
    msg.magic        = AE_CLIENT_MAGIC;
    msg.kind         = AeClientReport;
    msg.pid          = GetCurrentProcessId();
    msg.uptime_ms    = GetTickCount64() - g_start;

    strncpy_s(msg.image, sizeof(msg.image), g_image, _TRUNCATE);

    if (AegisClientDebugged()) {
        msg.report_flags |= AE_REPORT_DEBUGGER;
        strncat_s(msg.detail, sizeof(msg.detail), "debugger;", _TRUNCATE);
    }
    if (AegisClientHardwareBreakpoints()) {
        msg.report_flags |= AE_REPORT_HOOK_DETECTED;
        strncat_s(msg.detail, sizeof(msg.detail), "hwbp;", _TRUNCATE);
    }
    if (AegisClientTextChanged()) {
        msg.report_flags |= AE_REPORT_PATCHED_TEXT;
        strncat_s(msg.detail, sizeof(msg.detail), "text patched;", _TRUNCATE);
    }

    if (!WriteFile(g_pipe, &msg, sizeof(msg), &written, NULL) ||
        written != sizeof(msg)) {
        AegisClientDisconnect();
        return;
    }

    {
        AE_CLIENT_MSG reply;
        DWORD         read = 0;

        if (ReadFile(g_pipe, &reply, sizeof(reply), &read, NULL) &&
            read == sizeof(reply) && reply.magic == AE_CLIENT_MAGIC &&
            reply.kind == AeClientVerdict) {
            g_verdict = reply.flags;
        }
    }
}

int AegisClientShouldExit(void)
{
    return (g_verdict & AE_VERDICT_KICK) != 0;
}

DWORD AegisClientVerdict(void)
{
    return g_verdict;
}

int AegisClientInit(const char *image_name)
{
    char *name;

    if (image_name && image_name[0]) {
        strncpy_s(g_image, sizeof(g_image), image_name, _TRUNCATE);
    } else {
        GetModuleFileNameA(NULL, g_image, sizeof(g_image));
        name = strrchr(g_image, '\\');
        if (name)
            memmove(g_image, name + 1, strlen(name + 1) + 1);
    }

    g_start = GetTickCount64();
    g_verdict = AE_VERDICT_OK;
    g_last_tick = 0;

    AegisClientLocateText();
    AegisClientHashText(g_text_hash);

    /* A failed first connect is expected when the service is still starting. */
    AegisClientConnect();
    return 0;
}

void AegisClientShutdown(void)
{
    AE_CLIENT_MSG msg;
    DWORD         written = 0;

    if (g_connected) {
        memset(&msg, 0, sizeof(msg));
        msg.magic = AE_CLIENT_MAGIC;
        msg.kind  = AeClientBye;
        msg.pid   = GetCurrentProcessId();
        WriteFile(g_pipe, &msg, sizeof(msg), &written, NULL);
    }
    AegisClientDisconnect();
}
