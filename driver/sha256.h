/*
 * sha256.h - SHA-256, used for module integrity and image blocklisting.
 */
#ifndef AEGIS_SHA256_H
#define AEGIS_SHA256_H

#include <ntddk.h>

#define AE_SHA256_LEN 32

typedef struct _AE_SHA256_CTX {
    unsigned long state[8];
    unsigned long long bitlen;
    unsigned char  buffer[64];
    unsigned long  used;
} AE_SHA256_CTX;

void AeSha256Init(AE_SHA256_CTX *ctx);
void AeSha256Update(AE_SHA256_CTX *ctx, const void *data, unsigned long len);
void AeSha256Final(AE_SHA256_CTX *ctx, unsigned char out[AE_SHA256_LEN]);

/* Convenience wrapper. Returns 0 on success. */
int  AeSha256(const void *data, unsigned long len, unsigned char out[AE_SHA256_LEN]);

/* Lowercase hex, 64 chars plus terminator. */
void AeSha256Hex(const unsigned char digest[AE_SHA256_LEN], char out[65]);

#endif
