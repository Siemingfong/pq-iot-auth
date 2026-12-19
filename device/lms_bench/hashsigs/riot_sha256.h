/* lms_bench: optional SHA-256 backend for hash-sigs using RIOT's sys/hashes
 * (selected with `make SHA=riot`, through hash-sigs' EXT_SHA256_H hook). */
#ifndef RIOT_SHA256_ADAPTER_H
#define RIOT_SHA256_ADAPTER_H
#include "hashes/sha256.h"
typedef sha256_context_t SHA256_CTX;
#define SHA256_Init(c)          sha256_init(c)
#define SHA256_Update(c, d, l)  sha256_update((c), (d), (l))
#define SHA256_Final(out, c)    sha256_final((c), (out))
#endif
