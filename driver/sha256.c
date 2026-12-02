/*
 * sha256.c - FIPS 180-4 SHA-256.
 *
 * Straight implementation, no tables beyond the round constants. Only used on
 * module headers and image files, so throughput is irrelevant next to clarity.
 */
#include "sha256.h"

static const unsigned long K[64] = {
    0x428a2f98ul, 0x71374491ul, 0xb5c0fbcful, 0xe9b5dba5ul,
    0x3956c25bul, 0x59f111f1ul, 0x923f82a4ul, 0xab1c5ed5ul,
    0xd807aa98ul, 0x12835b01ul, 0x243185beul, 0x550c7dc3ul,
    0x72be5d74ul, 0x80deb1feul, 0x9bdc06a7ul, 0xc19bf174ul,
    0xe49b69c1ul, 0xefbe4786ul, 0x0fc19dc6ul, 0x240ca1ccul,
    0x2de92c6ful, 0x4a7484aaul, 0x5cb0a9dcul, 0x76f988daul,
    0x983e5152ul, 0xa831c66dul, 0xb00327c8ul, 0xbf597fc7ul,
    0xc6e00bf3ul, 0xd5a79147ul, 0x06ca6351ul, 0x14292967ul,
    0x27b70a85ul, 0x2e1b2138ul, 0x4d2c6dfcul, 0x53380d13ul,
    0x650a7354ul, 0x766a0abbul, 0x81c2c92eul, 0x92722c85ul,
    0xa2bfe8a1ul, 0xa81a664bul, 0xc24b8b70ul, 0xc76c51a3ul,
    0xd192e819ul, 0xd6990624ul, 0xf40e3585ul, 0x106aa070ul,
    0x19a4c116ul, 0x1e376c08ul, 0x2748774cul, 0x34b0bcb5ul,
    0x391c0cb3ul, 0x4ed8aa4aul, 0x5b9cca4ful, 0x682e6ff3ul,
    0x748f82eeul, 0x78a5636ful, 0x84c87814ul, 0x8cc70208ul,
    0x90befffaul, 0xa4506cebul, 0xbef9a3f7ul, 0xc67178f2ul
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z)   (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x)     (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x)     (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x)     (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x)     (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static void AeSha256Block(AE_SHA256_CTX *ctx, const unsigned char *p)
{
    unsigned long w[64];
    unsigned long a, b, c, d, e, f, g, h, t1, t2;
    int i;

    for (i = 0; i < 16; ++i) {
        w[i] = ((unsigned long)p[i * 4] << 24) |
               ((unsigned long)p[i * 4 + 1] << 16) |
               ((unsigned long)p[i * 4 + 2] << 8) |
               ((unsigned long)p[i * 4 + 3]);
    }
    for (i = 16; i < 64; ++i)
        w[i] = SSIG1(w[i - 2]) + w[i - 7] + SSIG0(w[i - 15]) + w[i - 16];

    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

    for (i = 0; i < 64; ++i) {
        t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + w[i];
        t2 = BSIG0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void AeSha256Init(AE_SHA256_CTX *ctx)
{
    ctx->state[0] = 0x6a09e667ul; ctx->state[1] = 0xbb67ae85ul;
    ctx->state[2] = 0x3c6ef372ul; ctx->state[3] = 0xa54ff53aul;
    ctx->state[4] = 0x510e527ful; ctx->state[5] = 0x9b05688cul;
    ctx->state[6] = 0x1f83d9abul; ctx->state[7] = 0x5be0cd19ul;
    ctx->bitlen = 0;
    ctx->used = 0;
}

void AeSha256Update(AE_SHA256_CTX *ctx, const void *data, unsigned long len)
{
    const unsigned char *p = (const unsigned char *)data;

    while (len--) {
        ctx->buffer[ctx->used++] = *p++;
        if (ctx->used == 64) {
            AeSha256Block(ctx, ctx->buffer);
            ctx->bitlen += 512;
            ctx->used = 0;
        }
    }
}

void AeSha256Final(AE_SHA256_CTX *ctx, unsigned char out[AE_SHA256_LEN])
{
    unsigned long i = ctx->used;
    unsigned long long bits = ctx->bitlen + (unsigned long long)ctx->used * 8ull;

    if (ctx->used < 56) {
        ctx->buffer[i++] = 0x80;
        while (i < 56)
            ctx->buffer[i++] = 0x00;
    } else {
        ctx->buffer[i++] = 0x80;
        while (i < 64)
            ctx->buffer[i++] = 0x00;
        AeSha256Block(ctx, ctx->buffer);
        RtlZeroMemory(ctx->buffer, 56);
    }

    for (i = 0; i < 8; ++i)
        ctx->buffer[56 + i] = (unsigned char)((bits >> (56 - 8 * i)) & 0xFF);

    AeSha256Block(ctx, ctx->buffer);

    for (i = 0; i < 4; ++i) {
        out[i]      = (unsigned char)(ctx->state[0] >> (24 - i * 8));
        out[i + 4]  = (unsigned char)(ctx->state[1] >> (24 - i * 8));
        out[i + 8]  = (unsigned char)(ctx->state[2] >> (24 - i * 8));
        out[i + 12] = (unsigned char)(ctx->state[3] >> (24 - i * 8));
        out[i + 16] = (unsigned char)(ctx->state[4] >> (24 - i * 8));
        out[i + 20] = (unsigned char)(ctx->state[5] >> (24 - i * 8));
        out[i + 24] = (unsigned char)(ctx->state[6] >> (24 - i * 8));
        out[i + 28] = (unsigned char)(ctx->state[7] >> (24 - i * 8));
    }
    RtlZeroMemory(ctx, sizeof(*ctx));
}

int AeSha256(const void *data, unsigned long len, unsigned char out[AE_SHA256_LEN])
{
    AE_SHA256_CTX ctx;

    if (!out)
        return STATUS_INVALID_PARAMETER;
    AeSha256Init(&ctx);
    if (data && len)
        AeSha256Update(&ctx, data, len);
    AeSha256Final(&ctx, out);
    return STATUS_SUCCESS;
}

void AeSha256Hex(const unsigned char digest[AE_SHA256_LEN], char out[65])
{
    static const char hex[] = "0123456789abcdef";
    int i;

    if (!digest || !out)
        return;
    for (i = 0; i < AE_SHA256_LEN; ++i) {
        out[i * 2]     = hex[(digest[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    out[64] = 0;
}
