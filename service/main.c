/*
 * main.c - the Aegis service.
 *
 * Runs as SYSTEM, opens the control channel, keeps the heartbeat alive, attaches
 * to each configured target process once it appears, and drains the event queue
 * into the ledger. When the driver reports a kick-severity event and the policy
 * says terminate, the kill goes back through the driver so nothing in user mode
 * needs a handle on the client.
 *
 * Modes:
 *   aegis-service.exe            run as installed service
 *   aegis-service.exe --console  run in the foreground for debugging
 *   aegis-service.exe --install  register the service
 *   aegis-service.exe --remove   unregister it
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>

#include "driver_link.h"
#include "policy.h"
#include "pipe.h"

#define AEGIS_SERVICE_NAME L"Aegis"

static SERVICE_STATUS_HANDLE g_status_handle = NULL;
static SERVICE_STATUS        g_status;
static HANDLE                g_stop_event = NULL;
static AEGIS_POLICY          g_policy;
static AEGIS_LINK            g_link;

/* ------------------------------------------------------------- helpers */

static char *AegisModuleDir(char *out, size_t out_len)
{
    char *slash;

    if (!out || out_len == 0)
        return NULL;
    out[0] = 0;
    if (!GetModuleFileNameA(NULL, out, (DWORD)out_len))
        return NULL;
    slash = strrchr(out, '\\');
    if (slash)
        slash[1] = 0;
    return out;
}

/*
 * The ledger path in the ini is a full file name; its directory is created at
 * startup so a fresh install logs on the first event instead of failing silently.
 */
static void AegisEnsureDirectory(const char *path)
{
    char  buffer[MAX_PATH];
    char *p;

    if (!path || !path[0])
        return;

    strncpy_s(buffer, sizeof(buffer), path, _TRUNCATE);
    p = strrchr(buffer, '\\');
    if (!p)
        return;
    *p = 0;

    for (p = buffer + 3; *p; ++p) {
        if (*p == '\\') {
            *p = 0;
            CreateDirectoryA(buffer, NULL);
            *p = '\\';
        }
    }
    CreateDirectoryA(buffer, NULL);
}

static DWORD AegisFindProcess(const char *image){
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

static void AegisAttachTargets(void)
{
    for (int i = 0; i < g_policy.target_count; ++i) {
        AEGIS_TARGET *t = &g_policy.targets[i];
        DWORD pid = AegisFindProcess(t->image);

        if (pid && pid != t->pid) {
            if (AegisLinkProtect(&g_link, pid, t->image, 1)) {
                printf("watching %s (pid %lu)\n", t->image, (unsigned long)pid);
                t->pid = pid;
            }
        } else if (!pid && t->pid) {
            /* Exit is handled by the driver, but clear our copy so a recycled
             * PID is never re-sent as already watched. */
            t->pid = 0;
        }
    }
}

/* ------------------------------------------------------------- pump */

static DWORD WINAPI AegisPump(PVOID unused)
{
    static AE_EVENT events[AEGIS_EVENT_BATCH];
    DWORD          last_beat = 0;
    DWORD          last_attach = 0;

    UNREFERENCED_PARAMETER(unused);

    for (;;) {
        DWORD now;

        if (WaitForSingleObject(g_stop_event, 100) == WAIT_OBJECT_0)
            break;

        now = GetTickCount();

        if (!g_link.ready) {
            if (AegisLinkOpen(&g_link) == 0) {
                AE_POLICY kernel_policy;
                printf("driver attached\n");
                AegisPolicyToKernel(&g_policy, &kernel_policy);
                AegisLinkSetPolicy(&g_link, &kernel_policy);
                last_attach = 0;
                for (int i = 0; i < g_policy.target_count; ++i)
                    g_policy.targets[i].pid = 0;
            } else {
                Sleep(1000);
                continue;
            }
        }

        if (now - last_beat >= g_policy.heartbeat_ms / 2 || last_beat == 0) {
            if (!AegisLinkHeartbeat(&g_link)) {
                printf("heartbeat failed, reconnecting\n");
                AegisLinkReopen(&g_link);
                last_beat = 0;
                continue;
            }
            last_beat = now;
        }

        if (now - last_attach >= 2000 || last_attach == 0) {
            AegisAttachTargets();
            last_attach = now;
        }

        for (;;) {
            int count = AegisLinkEvents(&g_link, events, AEGIS_EVENT_BATCH);
            if (count <= 0)
                break;

            for (int i = 0; i < count; ++i) {
                AE_EVENT *e = &events[i];
                DWORD severity = AegisPolicyClassify(&g_policy, e);

                AegisPolicyLedger(&g_policy, e);

                if (severity >= AeSevFlag) {
                    printf("[%s] %s pid=%lu %s %s\n", AegisSeverityName(severity),
                           AegisEventName(e->type), (unsigned long)e->pid,
                           e->process, e->detail);
                }

                if (severity >= AeSevKick && g_policy.action == AE_ACTION_TERMINATE &&
                    e->pid) {
                    AegisLinkTerminate(&g_link, e->pid);
                    printf("terminated pid %lu: %s\n", (unsigned long)e->pid,
                           e->detail);
                }
            }
        }
    }

    AegisLinkClose(&g_link);
    return 0;
}

/* ------------------------------------------------------------- service */

static void AegisReportStatus(DWORD state, DWORD exit_code, DWORD wait_hint)
{
    static DWORD checkpoint = 1;

    g_status.dwServiceType             = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState            = state;
    g_status.dwControlsAccepted        = (state == SERVICE_START_PENDING)
                                         ? 0 : SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwWin32ExitCode           = exit_code;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwCheckPoint              = (state == SERVICE_RUNNING ||
                                          state == SERVICE_STOPPED) ? 0 : checkpoint++;
    g_status.dwWaitHint                = wait_hint;

    if (g_status_handle)
        SetServiceStatus(g_status_handle, &g_status);
}

static void WINAPI AegisServiceMain(DWORD argc, LPSTR *argv)
{
    char config[MAX_PATH];
    HANDLE pump;
    HANDLE pipe_thread;
    DWORD  wait_result;

    UNREFERENCED_PARAMETER(argc);
    UNREFERENCED_PARAMETER(argv);

    g_status_handle = RegisterServiceCtrlHandlerA("Aegis", NULL);
    AegisReportStatus(SERVICE_START_PENDING, NO_ERROR, 3000);

    AegisModuleDir(config, sizeof(config));
    strncat_s(config, sizeof(config), "aegis.ini", _TRUNCATE);

    AegisPolicyDefaults(&g_policy, config);
    AegisPolicyLoad(&g_policy);
    AegisPolicyReset();
    AegisEnsureDirectory(g_policy.ledger_path);

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event) {
        AegisReportStatus(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    AegisReportStatus(SERVICE_RUNNING, NO_ERROR, 0);

    pump = CreateThread(NULL, 0, AegisPump, NULL, 0, NULL);
    if (!pump) {
        AegisReportStatus(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    pipe_thread = AegisPipeStart(g_stop_event, &g_link, &g_policy);

    wait_result = WaitForSingleObject(pump, INFINITE);
    (void)wait_result;

    SetEvent(g_stop_event);
    if (pipe_thread) {
        WaitForSingleObject(pipe_thread, 3000);
        CloseHandle(pipe_thread);
    }

    CloseHandle(pump);
    CloseHandle(g_stop_event);
    g_stop_event = NULL;

    AegisReportStatus(SERVICE_STOPPED, NO_ERROR, 0);
}

static int AegisInstall(void)
{
    SC_HANDLE scm, service;
    char      path[MAX_PATH];
    WCHAR     wide[MAX_PATH + 8];

    if (!GetModuleFileNameA(NULL, path, MAX_PATH))
        return 1;

    /* Quote the path: an unquoted service binary in a directory with a space is
     * the classic unquoted-service-path hijack. */
    if (MultiByteToWideChar(CP_ACP, 0, path, -1, wide + 1, MAX_PATH) == 0)
        return 1;
    wide[0] = L'"';
    {
        size_t len = wcslen(wide);
        wide[len]     = L'"';
        wide[len + 1] = 0;
    }

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        printf("OpenSCManager failed: %lu\n", GetLastError());
        return 1;
    }

    service = CreateServiceW(scm, AEGIS_SERVICE_NAME, L"Aegis Anti-Cheat",
                             SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                             SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                             wide, NULL, NULL, NULL, NULL, NULL);
    if (!service) {
        DWORD error = GetLastError();
        CloseServiceHandle(scm);
        if (error == ERROR_SERVICE_EXISTS) {
            printf("service already installed\n");
            return 0;
        }
        printf("CreateService failed: %lu\n", error);
        return 1;
    }

    ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                         SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL,
                         L"Aegis anti-cheat control service");
    CloseServiceHandle(service);
    CloseServiceHandle(scm);

    printf("installed %ls\n", AEGIS_SERVICE_NAME);
    return 0;
}

static int AegisRemove(void)
{
    SC_HANDLE scm, service;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
        return 1;

    service = OpenServiceW(scm, AEGIS_SERVICE_NAME, DELETE | SERVICE_STOP);
    if (!service) {
        CloseServiceHandle(scm);
        printf("service not found\n");
        return 1;
    }

    SERVICE_STATUS status;
    ControlService(service, SERVICE_CONTROL_STOP, &status);

    if (!DeleteService(service))
        printf("DeleteService failed: %lu\n", GetLastError());
    else
        printf("removed %ls\n", AEGIS_SERVICE_NAME);

    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return 0;
}

static BOOL WINAPI AegisConsoleCtrl(DWORD type)
{
    UNREFERENCED_PARAMETER(type);
    if (g_stop_event)
        SetEvent(g_stop_event);
    return TRUE;
}

static int AegisConsole(void)
{
    char config[MAX_PATH];
    HANDLE pump;
    HANDLE pipe_thread;
    DWORD  console_mode = 0;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);

    AegisModuleDir(config, sizeof(config));
    strncat_s(config, sizeof(config), "aegis.ini", _TRUNCATE);

    AegisPolicyDefaults(&g_policy, config);
    AegisPolicyLoad(&g_policy);
    AegisPolicyReset();
    AegisEnsureDirectory(g_policy.ledger_path);

    printf("aegis-service (console)\n");
    printf("config : %s\n", config);
    printf("ledger : %s\n", g_policy.ledger_path);
    printf("targets: %d  action: %s\n", g_policy.target_count,
           g_policy.action == AE_ACTION_TERMINATE ? "terminate" : "log only");

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event)
        return 1;

    pump = CreateThread(NULL, 0, AegisPump, NULL, 0, NULL);
    if (!pump) {
        printf("pump thread failed: %lu\n", GetLastError());
        CloseHandle(g_stop_event);
        return 1;
    }

    pipe_thread = AegisPipeStart(g_stop_event, &g_link, &g_policy);

    SetConsoleCtrlHandler(AegisConsoleCtrl, TRUE);

    /* When standard input is a real console, Enter stops the run. Anywhere else
     * - a redirected log, a scheduler, a debugger - there is nothing to read, so
     * the stop event is the only exit and Ctrl+C or the service manager sets it. */
    if (input != INVALID_HANDLE_VALUE && GetConsoleMode(input, &console_mode)) {
        printf("running - press Enter to stop\n");
        (void)getchar();
    } else {
        printf("running - Ctrl+C to stop\n");
        fflush(stdout);
        WaitForSingleObject(g_stop_event, INFINITE);
    }

    SetEvent(g_stop_event);
    WaitForSingleObject(pump, 5000);
    if (pipe_thread) {
        WaitForSingleObject(pipe_thread, 3000);
        CloseHandle(pipe_thread);
    }
    CloseHandle(pump);
    CloseHandle(g_stop_event);
    g_stop_event = NULL;
    return 0;
}

int main(int argc, char **argv)
{
    g_link.device = INVALID_HANDLE_VALUE;

    if (argc > 1) {
        if (_stricmp(argv[1], "--install") == 0)
            return AegisInstall();
        if (_stricmp(argv[1], "--remove") == 0)
            return AegisRemove();
        if (_stricmp(argv[1], "--console") == 0)
            return AegisConsole();
        printf("usage: %s [--install|--remove|--console]\n", argv[0]);
        return 1;
    }

    {
        SERVICE_TABLE_ENTRYW table[2];
        memset(table, 0, sizeof(table));
        table[0].lpServiceName = (LPWSTR)AEGIS_SERVICE_NAME;
        table[0].lpServiceProc = (LPSERVICE_MAIN_FUNCTIONW)AegisServiceMain;

        if (!StartServiceCtrlDispatcherW(table)) {
            printf("not running as a service (%lu); use --console\n", GetLastError());
            return 1;
        }
    }
    return 0;
}
