/*
 * aegisctl.c - operator console.
 *
 * Must run elevated: the driver only hands a session to an elevated caller whose
 * image is a known Aegis binary.
 *
 *   aegisctl status
 *   aegisctl events [count]
 *   aegisctl protect <pid> [image]
 *   aegisctl unprotect <pid>
 *   aegisctl scan <pid> [quick|full|integrity]
 *   aegisctl kick <pid>
 *   aegisctl follow <image>        protect every matching process, forever
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../service/driver_link.h"

static void Usage(void)
{
    printf("usage: aegisctl <command> [args]\n"
           "  status\n"
           "  events [count]\n"
           "  protect <pid> [image]\n"
           "  unprotect <pid>\n"
           "  scan <pid> [quick|full|integrity]\n"
           "  kick <pid>\n"
           "  follow <image>\n");
}

static DWORD FindProcess(const char *image)
{
    HANDLE         snap;
    PROCESSENTRY32 entry;
    WCHAR          wide[MAX_PATH];
    DWORD          pid = 0;

    if (!image || !image[0])
        return 0;

    if (MultiByteToWideChar(CP_ACP, 0, image, -1, wide, MAX_PATH) == 0)
        return 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    memset(&entry, 0, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Process32First(snap, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, wide) == 0) {
                pid = entry.th32ProcessID;
                break;
            }
        } while (Process32Next(snap, &entry));
    }
    CloseHandle(snap);
    return pid;
}

static int OpenLink(AEGIS_LINK *link)
{
    int rc = AegisLinkOpen(link);

    if (rc == 0)
        return 0;

    switch (rc) {
    case 2:
        printf("cannot open \\\\.\\Aegis (error %lu)\n"
               "the driver is not loaded\n", link->last_error);
        break;
    case 5:
        printf("handshake refused (status %lu)\n"
               "run elevated, from an installed aegis-service.exe or aegisctl.exe\n",
               link->last_error);
        break;
    default:
        printf("handshake failed (code %d, error %lu)\n", rc, link->last_error);
        break;
    }
    return 1;
}

static int CmdStatus(AEGIS_LINK *link)
{
    AE_STATUS st;

    if (!AegisLinkStatus(link, &st)) {
        printf("status request failed (error %lu)\n", link->last_error);
        return 1;
    }

    printf("aegis      protocol %lu\n", (unsigned long)st.protocol);
    printf("protected  %lu\n", (unsigned long)st.protected_count);
    printf("events     %lu total, %lu queued, %lu dropped\n",
           (unsigned long)st.event_count, (unsigned long)st.queued,
           (unsigned long)st.dropped);
    printf("scans      %lu, hits %lu\n", (unsigned long)st.scans_run,
           (unsigned long)st.hits);
    printf("bytes read %llu\n", (unsigned long long)st.total_read);
    printf("heartbeat  %lu ms\n", (unsigned long)st.heartbeat_age_ms);
    printf("policy     0x%08lx%s%s%s%s%s%s\n", (unsigned long)st.policy_flags,
           (st.policy_flags & AE_POLICY_HANDLE_GUARD) ? " handle" : "",
           (st.policy_flags & AE_POLICY_IMAGE_GUARD) ? " image" : "",
           (st.policy_flags & AE_POLICY_THREAD_GUARD) ? " thread" : "",
           (st.policy_flags & AE_POLICY_MEMORY_SCAN) ? " memory" : "",
           (st.policy_flags & AE_POLICY_INTEGRITY) ? " integrity" : "",
           (st.policy_flags & AE_POLICY_DEBUG_GUARD) ? " debug" : "");
    return 0;
}

static int CmdEvents(AEGIS_LINK *link, int count)
{
    AE_EVENT events[AEGIS_EVENT_BATCH];
    int      total = 0;

    while (total < count) {
        int want = count - total;
        int got;

        if (want > AEGIS_EVENT_BATCH)
            want = AEGIS_EVENT_BATCH;

        got = AegisLinkEvents(link, events, want);
        if (got < 0) {
            printf("event request failed (error %lu)\n", link->last_error);
            return 1;
        }
        if (got == 0)
            break;

        for (int i = 0; i < got; ++i) {
            AE_EVENT *e = &events[i];
            printf("%-15s %-9s pid=%-6lu %-20s %s",
                   AegisEventName(e->type), AegisSeverityName(e->severity),
                   (unsigned long)e->pid, e->process, e->detail);
            if (e->address)
                printf("  @0x%llx", (unsigned long long)e->address);
            printf("\n");
        }
        total += got;
    }

    if (total == 0)
        printf("no events queued\n");
    return 0;
}

int main(int argc, char **argv)
{
    AEGIS_LINK link;
    int        rc = 1;

    link.device  = INVALID_HANDLE_VALUE;
    link.session = 0;
    link.ready   = FALSE;
    link.last_error = 0;

    if (argc < 2) {
        Usage();
        return 1;
    }

    if (_stricmp(argv[1], "follow") == 0) {
        const char *image;
        DWORD       last_pid = 0;

        if (argc < 3) {
            Usage();
            return 1;
        }
        image = argv[2];

        if (OpenLink(&link))
            return 1;

        printf("following %s - Ctrl+C to stop\n", image);
        for (;;) {
            DWORD pid;
            if (!link.ready && AegisLinkOpen(&link) != 0) {
                Sleep(1000);
                continue;
            }
            pid = FindProcess(image);
            if (pid && pid != last_pid) {
                if (AegisLinkProtect(&link, pid, image, 1)) {
                    printf("protecting %s pid %lu\n", image, (unsigned long)pid);
                    last_pid = pid;
                }
            } else if (!pid) {
                last_pid = 0;
            }
            if (!AegisLinkHeartbeat(&link))
                link.ready = FALSE;
            Sleep(1000);
        }
    }

    if (OpenLink(&link))
        return 1;

    if (_stricmp(argv[1], "status") == 0) {
        rc = CmdStatus(&link);
    } else if (_stricmp(argv[1], "events") == 0) {
        int count = (argc > 2) ? atoi(argv[2]) : 32;
        if (count <= 0)
            count = 32;
        rc = CmdEvents(&link, count);
    } else if (_stricmp(argv[1], "protect") == 0 && argc > 2) {
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 0);
        const char *image = (argc > 3) ? argv[3] : "";
        if (AegisLinkProtect(&link, pid, image, 1)) {
            printf("protected %lu\n", (unsigned long)pid);
            rc = 0;
        } else {
            printf("protect failed (error %lu)\n", link.last_error);
        }
    } else if (_stricmp(argv[1], "unprotect") == 0 && argc > 2) {
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 0);
        if (AegisLinkProtect(&link, pid, NULL, 0)) {
            printf("released %lu\n", (unsigned long)pid);
            rc = 0;
        } else {
            printf("unprotect failed (error %lu)\n", link.last_error);
        }
    } else if (_stricmp(argv[1], "scan") == 0 && argc > 2) {
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 0);
        DWORD mode = AE_SCAN_QUICK;
        if (argc > 3) {
            if (_stricmp(argv[3], "full") == 0)
                mode = AE_SCAN_FULL;
            else if (_stricmp(argv[3], "integrity") == 0)
                mode = AE_SCAN_INTEGRITY;
        }
        if (AegisLinkScan(&link, pid, mode)) {
            printf("scan queued for %lu\n", (unsigned long)pid);
            rc = 0;
        } else {
            printf("scan failed (error %lu)\n", link.last_error);
        }
    } else if (_stricmp(argv[1], "kick") == 0 && argc > 2) {
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 0);
        if (AegisLinkTerminate(&link, pid)) {
            printf("terminated %lu\n", (unsigned long)pid);
            rc = 0;
        } else {
            printf("kick failed (error %lu)\n", link.last_error);
        }
    } else {
        Usage();
    }

    AegisLinkClose(&link);
    return rc;
}
