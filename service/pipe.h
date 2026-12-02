/*
 * pipe.h - the client pipe served by the service.
 */
#ifndef AEGIS_PIPE_H
#define AEGIS_PIPE_H

#include <windows.h>
#include "../common/aegis_shared.h"

struct _AEGIS_LINK;
struct _AEGIS_POLICY;

/* Start the accept loop on its own thread. Returns the thread handle, or NULL.
 * `stop` is signalled to end the loop; `link` may be NULL until the driver is
 * up, and is consulted only when a verdict needs to be enforced. */
HANDLE AegisPipeStart(HANDLE stop, void *link, const void *policy);

#endif
