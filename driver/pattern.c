/*
 * pattern.c - signature table and matcher.
 *
 * Each entry pairs a byte sequence with a mask of the same length. A mask byte
 * of 0xFF requires an exact match, 0x00 accepts anything. Signatures are kept
 * short and specific: a 4-byte hit in a loaded image is noise, a 16-byte hit
 * spanning a call target plus its argument is usually not.
 */
#include "pattern.h"

LONG AeFindPattern(const unsigned char *buf, unsigned long buf_len,
                   const AE_SIGNATURE *sig)
{
    unsigned long i, j;

    if (!buf || !sig || !sig->bytes || !sig->mask || sig->length == 0)
        return -1;
    if (sig->length > buf_len)
        return -1;

    for (i = 0; i + sig->length <= buf_len; ++i) {
        for (j = 0; j < sig->length; ++j) {
            unsigned char want = sig->mask[j];
            if (want != 0 && buf[i + j] != sig->bytes[j])
                break;
        }
        if (j == sig->length)
            return (LONG)i;
    }
    return -1;
}

/* ------------------------------------------------------------------ table */

#define M_ANY 0x00
#define M_ALL 0xFF

/*
 * Strings that only appear when an external overlay or a memory reader is
 * attached to the client. These are cheap to scan and have no legitimate use
 * inside a game process.
 */
static const unsigned char s_overlay_dbg[] =
    { 'o','v','e','r','l','a','y','_','d','e','b','u','g' };
static const unsigned char s_overlay_dbg_m[] =
    { M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL };

static const unsigned char s_w2s_exports[] =
    { 'W','o','r','l','d','T','o','S','c','r','e','e','n','I','n','t','e','r','n','a','l' };
static const unsigned char s_w2s_exports_m[] =
    { M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,
      M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL };

static const unsigned char s_aim_step[] =
    { 0xF3, 0x0F, 0x10, M_ANY, M_ANY, M_ANY, M_ANY,
      0xF3, 0x0F, 0x11, M_ANY, M_ANY, M_ANY, M_ANY,
      0xF3, 0x0F, 0x10, 0x0D };
static const unsigned char s_aim_step_m[] =
    { M_ALL, M_ALL, M_ALL, M_ANY, M_ANY, M_ANY, M_ANY,
      M_ALL, M_ALL, M_ALL, M_ANY, M_ANY, M_ANY, M_ANY,
      M_ALL, M_ALL, M_ALL, M_ALL };

static const unsigned char s_kdmapper_cave[] =
    { 0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x68,
      0x10, 0x48, 0x89, 0x70, 0x18, 0x48, 0x89, 0x78, 0x20, 0x41 };
static const unsigned char s_kdmapper_cave_m[] =
    { M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL,
      M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL, M_ALL };

static const unsigned char s_net_cmd[] =
    { 'h','t','t','p',':','/','/','1','2','7','.','0','.','0','.','1',':' };
static const unsigned char s_net_cmd_m[] =
    { M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,
      M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL };

static const unsigned char s_hwid_spoof[] =
    { 's','p','o','o','f','_','h','w','i','d' };
static const unsigned char s_hwid_spoof_m[] =
    { M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL };

static const unsigned char s_triggerbot[] =
    { 't','r','i','g','g','e','r','b','o','t','.','d','l','l' };
static const unsigned char s_triggerbot_m[] =
    { M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL,M_ALL };

static const AE_SIGNATURE s_signatures[] = {
    { "overlay_debug",     s_overlay_dbg,     s_overlay_dbg_m,     sizeof(s_overlay_dbg),     AeSevFlag },
    { "overlay_w2s",       s_w2s_exports,     s_w2s_exports_m,     sizeof(s_w2s_exports),     AeSevFlag },
    { "aim_write_chain",   s_aim_step,        s_aim_step_m,        sizeof(s_aim_step),        AeSevWarn },
    { "kdmapper_stub",     s_kdmapper_cave,   s_kdmapper_cave_m,   sizeof(s_kdmapper_cave),   AeSevKick },
    { "loopback_c2",       s_net_cmd,         s_net_cmd_m,         sizeof(s_net_cmd),         AeSevWarn },
    { "hwid_spoof",        s_hwid_spoof,      s_hwid_spoof_m,      sizeof(s_hwid_spoof),      AeSevFlag },
    { "triggerbot_module", s_triggerbot,      s_triggerbot_m,      sizeof(s_triggerbot),      AeSevKick },
};

const AE_SIGNATURE *AeSignatureTable(unsigned long *count)
{
    if (count)
        *count = sizeof(s_signatures) / sizeof(s_signatures[0]);
    return s_signatures;
}
