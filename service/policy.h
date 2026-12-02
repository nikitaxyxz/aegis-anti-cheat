/*
 * policy.h - configuration and the ban ledger.
 */
#ifndef AEGIS_POLICY_H
#define AEGIS_POLICY_H

#include <windows.h>
#include "../common/aegis_shared.h"

#define AEGIS_MAX_TARGETS 8
#define AEGIS_LEDGER_LINES 4096

typedef struct _AEGIS_TARGET {
    char image[64];
    DWORD pid;
} AEGIS_TARGET;

typedef struct _AEGIS_POLICY {
    DWORD flags;
    DWORD action;              /* AE_ACTION_*                            */
    DWORD heartbeat_ms;
    DWORD scan_interval_ms;
    DWORD max_scan_bytes;
    DWORD kick_threshold;      /* kick-severity events tolerated first   */
    DWORD window_seconds;      /* rolling window for the threshold       */
    int   target_count;
    AEGIS_TARGET targets[AEGIS_MAX_TARGETS];
    char  ledger_path[MAX_PATH];
    char  config_path[MAX_PATH];
} AEGIS_POLICY;

void AegisPolicyDefaults(AEGIS_POLICY *policy, const char *config_path);
int  AegisPolicyLoad(AEGIS_POLICY *policy);
void AegisPolicyToKernel(const AEGIS_POLICY *policy, AE_POLICY *out);

/* Severity of an event after policy adjustment. */
DWORD AegisPolicyClassify(const AEGIS_POLICY *policy, const AE_EVENT *event);

/* Rolling counters used by Classify. */
void  AegisPolicyReset(void);

/* Appends one line per event. Never fails the caller; a log that cannot be
 * written is reported once on stderr and then ignored. */
void AegisPolicyLedger(const AEGIS_POLICY *policy, const AE_EVENT *event);

#endif
