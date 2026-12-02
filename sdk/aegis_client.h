/*
 * aegis_client.h - game-side SDK.
 *
 * Link this into a title that ships with Aegis. It has no privileges and no
 * driver access: it reports what it can see about itself, and it accepts the
 * service's verdict. Everything expensive or privileged happens elsewhere.
 *
 *   AegisClientInit(NULL);            connect, no arguments needed
 *   while (running) {
 *       AegisClientTick();            call once a second
 *       if (AegisClientShouldExit()) break;
 *   }
 *   AegisClientShutdown();
 */
#ifndef AEGIS_CLIENT_H
#define AEGIS_CLIENT_H

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 on success, a Win32 error otherwise. A failed connect is not fatal:
 * AegisClientTick retries in the background. */
int  AegisClientInit(const char *image_name);

/* Sends a report at most once per second and applies any verdict. Cheap. */
void AegisClientTick(void);

/* Non-zero once the service has said this process must go. */
int  AegisClientShouldExit(void);

/* Last verdict, for the title's own logging. */
DWORD AegisClientVerdict(void);

void AegisClientShutdown(void);

#ifdef __cplusplus
}
#endif

#endif
