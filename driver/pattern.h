/*
 * pattern.h - wildcard signature matching.
 *
 * A signature is a byte string plus a wildcard mask: a zero mask byte means
 * "any value". Matches are evaluated against a caller supplied buffer, so the
 * scanner decides what memory to feed in and this stays pure.
 */
#ifndef AEGIS_PATTERN_H
#define AEGIS_PATTERN_H

#include <ntddk.h>
#include "../common/aegis_shared.h"

typedef struct _AE_SIGNATURE {
    const char *name;
    const unsigned char *bytes;
    const unsigned char *mask;
    unsigned long length;
    unsigned long severity;
} AE_SIGNATURE;

/* Returns the offset of the first match, or -1. */
LONG AeFindPattern(const unsigned char *buf, unsigned long buf_len,
                   const AE_SIGNATURE *sig);

/* Compiled table handed to the scanner. */
const AE_SIGNATURE *AeSignatureTable(unsigned long *count);

#endif
