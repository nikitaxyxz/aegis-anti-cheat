/*
 * policy.c - ini parsing, severity adjustment and the on-disk ledger.
 *
 * The driver already decides what happened; this layer decides what it means.
 * A single pattern hit in a heap page is noise, five inside the rolling window
 * is not, and the rule that turns the first into the second lives here rather
 * than in the kernel where it could not be tuned without a reload.
 */
#include "policy.h"
#include "driver_link.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static volatile LONG g_kick_count = 0;
static volatile LONG g_window_start = 0;

static DWORD AegisNowMs(void)
{
    return GetTickCount();
}

void AegisPolicyDefaults(AEGIS_POLICY *policy, const char *config_path)
{
    if (!policy)
        return;
    memset(policy, 0, sizeof(*policy));
    policy->flags           = AE_POLICY_DEFAULT;
    policy->action          = AE_ACTION_LOG;
    policy->heartbeat_ms    = 5000;
    policy->scan_interval_ms = 15000;
    policy->max_scan_bytes  = 0x800000;
    policy->kick_threshold  = 3;
    policy->window_seconds  = 60;
    policy->target_count    = 0;

    if (config_path)
        strncpy_s(policy->config_path, sizeof(policy->config_path),
                  config_path, _TRUNCATE);

    {
        char dir[MAX_PATH];
        char *slash;

        dir[0] = 0;
        if (config_path)
            strncpy_s(dir, sizeof(dir), config_path, _TRUNCATE);
        slash = strrchr(dir, '\\');
        if (slash)
            *slash = 0;
        _snprintf_s(policy->ledger_path, sizeof(policy->ledger_path), _TRUNCATE,
                    "%s\\aegis-events.log", dir[0] ? dir : ".");
    }
}

static DWORD AegisReadInt(const char *section, const char *key, DWORD fallback,
                          const char *path)
{
    return (DWORD)GetPrivateProfileIntA(section, key, (int)fallback, path);
}

int AegisPolicyLoad(AEGIS_POLICY *policy)
{
    char  value[64];
    char  logpath[MAX_PATH];
    DWORD flags = 0;
    DWORD got;

    if (!policy || !policy->config_path[0])
        return 0;

    /* The action is written as a word in the shipped ini because an operator
     * reads it far more often than a parser does; a numeric value is still
     * accepted so an old file keeps working. */
    got = GetPrivateProfileStringA("policy", "action", "", value, sizeof(value),
                                   policy->config_path);
    if (got > 0) {
        if (_stricmp(value, "terminate") == 0 || _stricmp(value, "kill") == 0)
            policy->action = AE_ACTION_TERMINATE;
        else if (_stricmp(value, "log") == 0 || _stricmp(value, "audit") == 0)
            policy->action = AE_ACTION_LOG;
        else
            policy->action = (DWORD)atoi(value) == AE_ACTION_TERMINATE
                             ? AE_ACTION_TERMINATE : AE_ACTION_LOG;
    }
    policy->heartbeat_ms = AegisReadInt("policy", "heartbeat_ms",
                                        policy->heartbeat_ms, policy->config_path);
    policy->scan_interval_ms = AegisReadInt("policy", "scan_interval_ms",
                                            policy->scan_interval_ms,
                                            policy->config_path);
    policy->max_scan_bytes = AegisReadInt("policy", "max_scan_bytes",
                                          policy->max_scan_bytes,
                                          policy->config_path);
    policy->kick_threshold = AegisReadInt("policy", "kick_threshold",
                                          policy->kick_threshold,
                                          policy->config_path);
    policy->window_seconds = AegisReadInt("policy", "window_seconds",
                                          policy->window_seconds,
                                          policy->config_path);

    if (AegisReadInt("guards", "handle", 1, policy->config_path))
        flags |= AE_POLICY_HANDLE_GUARD;
    if (AegisReadInt("guards", "image", 1, policy->config_path))
        flags |= AE_POLICY_IMAGE_GUARD;
    if (AegisReadInt("guards", "thread", 1, policy->config_path))
        flags |= AE_POLICY_THREAD_GUARD;
    if (AegisReadInt("guards", "memory", 1, policy->config_path))
        flags |= AE_POLICY_MEMORY_SCAN;
    if (AegisReadInt("guards", "integrity", 1, policy->config_path))
        flags |= AE_POLICY_INTEGRITY;
    if (AegisReadInt("guards", "debug", 1, policy->config_path))
        flags |= AE_POLICY_DEBUG_GUARD;
    policy->flags = flags;

    /* A log path is longer than an image name, and GetPrivateProfileStringA
     * truncates silently into a small buffer, which produces a file that cannot
     * be opened rather than an error. Only replace the default when the ini
     * actually supplied a value. */
    got = GetPrivateProfileStringA("log", "path", "", logpath,
                                   (DWORD)sizeof(logpath), policy->config_path);
    if (got > 0 && logpath[0])
        strncpy_s(policy->ledger_path, sizeof(policy->ledger_path), logpath,
                  _TRUNCATE);
    policy->target_count = 0;
    for (int i = 0; i < AEGIS_MAX_TARGETS; ++i) {
        char key[16];
        _snprintf_s(key, sizeof(key), _TRUNCATE, "target%d", i + 1);
        value[0] = 0;
        GetPrivateProfileStringA("targets", key, "", value, sizeof(value),
                                 policy->config_path);
        if (!value[0])
            continue;
        strncpy_s(policy->targets[policy->target_count].image,
                  sizeof(policy->targets[0].image), value, _TRUNCATE);
        policy->targets[policy->target_count].pid = 0;
        ++policy->target_count;
    }

    return 1;
}

void AegisPolicyToKernel(const AEGIS_POLICY *policy, AE_POLICY *out)
{
    if (!policy || !out)
        return;
    memset(out, 0, sizeof(*out));
    out->flags            = policy->flags;
    out->heartbeat_ms     = policy->heartbeat_ms;
    out->scan_interval_ms = policy->scan_interval_ms;
    out->action           = policy->action;
    out->max_scan_bytes   = policy->max_scan_bytes;
}

void AegisPolicyReset(void)
{
    InterlockedExchange(&g_kick_count, 0);
    InterlockedExchange(&g_window_start, (LONG)AegisNowMs());
}

DWORD AegisPolicyClassify(const AEGIS_POLICY *policy, const AE_EVENT *event)
{
    DWORD severity;
    DWORD window_ms;
    DWORD now;

    if (!policy || !event)
        return AeSevInfo;

    severity = event->severity;

    /* An unsigned image in a watched process is common enough to be a warning
     * on its own; it only escalates with repetition. */
    if (event->type == AeEventPatternHit || event->type == AeEventUnsignedImage) {
        DWORD start;
        DWORD count;
        DWORD window = policy->window_seconds ? policy->window_seconds : 60;

        window_ms = window * 1000u;
        now = AegisNowMs();
        start = (DWORD)InterlockedCompareExchange(&g_window_start, (LONG)now, 0);
        if (start == 0 || (now - start) > window_ms) {
            InterlockedExchange(&g_window_start, (LONG)now);
            InterlockedExchange(&g_kick_count, 0);
            start = now;
        }

        count = (DWORD)InterlockedIncrement(&g_kick_count);
        (void)start;

        if (count >= (policy->kick_threshold ? policy->kick_threshold : 3) &&
            policy->action == AE_ACTION_TERMINATE)
            severity = AeSevKick;
    }

    /* Integrity and remote-thread are never downgraded. */
    if (event->type == AeEventIntegrityFail || event->type == AeEventThreadAnomaly)
        severity = AeSevKick;

    return severity;
}

void AegisPolicyLedger(const AEGIS_POLICY *policy, const AE_EVENT *event)
{
    static int reported = 0;
    FILE *f;
    char  stamp[32];
    time_t now;
    struct tm local;

    if (!policy || !event || !policy->ledger_path[0])
        return;

    time(&now);
    if (localtime_s(&local, &now) != 0)
        strcpy_s(stamp, sizeof(stamp), "?");
    else
        strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &local);

    if (fopen_s(&f, policy->ledger_path, "ab") != 0 || !f) {
        if (!reported) {
            fprintf(stderr, "ledger unavailable: %s\n", policy->ledger_path);
            reported = 1;
        }
        return;
    }
    reported = 0;

    fprintf(f, "%s\t%s\t%s\tpid=%lu\ttid=%lu\taddr=0x%llx\taux=0x%llx\t%s\t%s\n",
            stamp, AegisSeverityName(event->severity), AegisEventName(event->type),
            (unsigned long)event->pid, (unsigned long)event->tid,
            (unsigned long long)event->address, (unsigned long long)event->aux,
            event->process, event->detail);
    fclose(f);
}
