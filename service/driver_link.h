/*
 * driver_link.h - user-mode side of the Aegis control channel.
 */
#ifndef AEGIS_DRIVER_LINK_H
#define AEGIS_DRIVER_LINK_H

#include <windows.h>
#include "../common/aegis_shared.h"

typedef struct _AEGIS_LINK {
    HANDLE device;
    ULONG  session;
    BOOL   ready;
    DWORD  last_heartbeat;
    DWORD  last_error;
} AEGIS_LINK;

/* Opens the device and performs the handshake. Returns 0 on success. */
int  AegisLinkOpen(AEGIS_LINK *link);
void AegisLinkClose(AEGIS_LINK *link);

/* Re-opens after the driver was reloaded or the channel broke. */
int  AegisLinkReopen(AEGIS_LINK *link);

int  AegisLinkHeartbeat(AEGIS_LINK *link);
int  AegisLinkSetPolicy(AEGIS_LINK *link, const AE_POLICY *policy);
int  AegisLinkProtect(AEGIS_LINK *link, DWORD pid, const char *image, int enable);
int  AegisLinkTerminate(AEGIS_LINK *link, DWORD pid);
int  AegisLinkScan(AEGIS_LINK *link, DWORD pid, DWORD mode);
int  AegisLinkStatus(AEGIS_LINK *link, AE_STATUS *out);

/* Returns the number of events written to `out`, 0 when the queue is empty,
 * -1 on transport failure. */
int  AegisLinkEvents(AEGIS_LINK *link, AE_EVENT *out, int max);

const char *AegisEventName(DWORD type);
const char *AegisSeverityName(DWORD severity);

#endif
