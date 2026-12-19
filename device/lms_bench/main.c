/*
 * lms_bench: time, memory and signature sizes of LMS/HSS (RFC 8554, SHA-256, n = 32)
 * on a FIT IoT-LAB M3 node, using the Cisco hash-sigs reference implementation.
 * Output: one CSV line per measurement, prefixed "R," (see README).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cpu.h"
#include "periph_conf.h"
#include "random.h"
#include "shell.h"
#include "thread.h"
#include "ztimer.h"
#include "malloc_monitor.h"

#include "hashsigs/hss.h"   /* not on the include path: hash-sigs ships its own endian.h */
#include "hashsigs/hss_verify.h"
#include "hashsigs/sha256.h"     /* the SHA-256 backend hash-sigs was built with */
#include "hashes/sha256.h"       /* RIOT sys/hashes, for comparison */

typedef struct {
    const char *name;
    unsigned levels;
    param_set_t lm[2];
    param_set_t ots;
    unsigned nsig;          /* signatures to time */
    unsigned aux;           /* maximum aux data kept from key generation (0: AUX_LEN) */
} cfg_t;

#define H5  LMS_SHA256_N32_H5
#define H10 LMS_SHA256_N32_H10
#define W1  LMOTS_SHA256_N32_W1
#define W2  LMOTS_SHA256_N32_W2
#define W4  LMOTS_SHA256_N32_W4
#define W8  LMOTS_SHA256_N32_W8

static const cfg_t cfgs[] = {
    { "LMS-H5-W1",       1, { H5,  0 },  W1, 8, 0 },
    { "LMS-H5-W2",       1, { H5,  0 },  W2, 8, 0 },
    { "LMS-H5-W4",       1, { H5,  0 },  W4, 8, 0 },
    { "LMS-H5-W8",       1, { H5,  0 },  W8, 8, 0 },
    { "LMS-H10-W2",      1, { H10, 0 },  W2, 8, 0 },
    { "LMS-H10-W4",      1, { H10, 0 },  W4, 8, 0 },
    { "HSS-H5/H5-W4",    2, { H5,  H5 }, W4, 40, 0 },   /* crosses one bottom-tree boundary */
    { "HSS-H10/H5-W4",   2, { H10, H5 }, W4, 40, 0 },
    { "HSS-H10/H10-W4",  2, { H10, H10 }, W4, 8, 0 },
    /* v3: reload time against aux data size (what a device pays after every reboot) */
    { "LMS-H10-W4-aux0",      1, { H10, 0 },   W4, 4, 1 },
    { "LMS-H10-W4-aux4k",     1, { H10, 0 },   W4, 4, 4096 },
    { "LMS-H10-W4-aux12k",    1, { H10, 0 },   W4, 4, 12288 },
    { "HSS-H10/H10-W4-aux4k", 2, { H10, H10 }, W4, 4, 4096 },
    { "HSS-H10/H10-W4-aux12k",2, { H10, H10 }, W4, 4, 12288 },
    { "LMS-H10-W8",      1, { H10, 0 },  W8, 4, 0 },    /* slow key generation: last */
};
#define NCFG (sizeof(cfgs) / sizeof(cfgs[0]))
#define SWEEP_FROM 9      /* v3 boot sweep: the aux configurations (v2 ones: run <index>) */
#define SWEEP_TO   14

/* ---------------------------------------------------------------- timing */
#if defined(DWT)                       /* Cortex-M3/M4: DWT cycle counter */
static inline void cyc_init(void)
{
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
}
static inline uint32_t cyc_now(void) { return DWT->CYCCNT; }
#else                                  /* e.g. BOARD=native64 for functional tests */
static inline void cyc_init(void) { }
static inline uint32_t cyc_now(void) { return 0; }
#endif
#ifndef CLOCK_CORECLOCK
#define CLOCK_CORECLOCK 1000000000UL
#endif
typedef struct { uint32_t us, cyc; } stamp_t;
static inline stamp_t now(void) { stamp_t s = { ztimer_now(ZTIMER_USEC), cyc_now() }; return s; }
/* cycles are reported only when the 32-bit counter cannot have wrapped (< 2^32 / f) */
static void report(const char *cfg, const char *phase, int idx, stamp_t a, stamp_t b, long extra)
{
    uint32_t us = b.us - a.us, cyc = b.cyc - a.cyc;
    uint64_t wrap_us = ((uint64_t)1 << 32) * 1000000u / CLOCK_CORECLOCK;
    if ((uint64_t)us >= wrap_us) {
        printf("R,%s,%s,%d,%lu,,%ld\n", cfg, phase, idx, (unsigned long)us, extra);
    }
    else {
        printf("R,%s,%s,%d,%lu,%lu,%ld\n", cfg, phase, idx, (unsigned long)us, (unsigned long)cyc, extra);
    }
}

/* ---------------------------------------------------------------- hash-sigs glue */
static bool rng(void *out, size_t len)
{
    /* RIOT's PRNG (the STM32F103 has no hardware RNG); adequate for benchmarking,
     * a deployment would draw seeds from a hardware RNG or secure element */
    random_bytes(out, len);
    return true;
}

static uint32_t leaf_index(const cfg_t *c, const unsigned char *sig)
{
    /* HSS signature: u32 Nspk || (LMS sig, child pubkey)* || LMS sig; LMS sig starts with u32 q */
    uint32_t q0 = ((uint32_t)sig[4] << 24) | (sig[5] << 16) | (sig[6] << 8) | sig[7];
    if (c->levels == 1) return q0;
    static const unsigned p_of[] = { 0, 265, 133, 67, 34 };
    unsigned p = p_of[c->ots], ht = (c->lm[0] - 4) * 5, hb = (c->lm[1] - 4) * 5;
    size_t child = 4 + 8 + 32 + p * 32 + 4 + ht * 32;
    size_t bot = child + 24 + 32;
    uint32_t q1 = ((uint32_t)sig[bot] << 24) | (sig[bot + 1] << 16) | (sig[bot + 2] << 8) | sig[bot + 3];
    return (q0 << hb) | q1;
}

static int run_cfg(const cfg_t *c)
{
    struct hss_extra_info info;
    unsigned char priv[HSS_MAX_PRIVATE_KEY_LEN];
    param_set_t ots[2] = { c->ots, c->ots };
    size_t publen = hss_get_public_key_len(c->levels, c->lm, ots);
    size_t siglen = hss_get_signature_len(c->levels, c->lm, ots);
    size_t auxlen = c->aux == 1 ? 0 : hss_get_aux_data_len(c->aux ? c->aux : AUX_LEN, c->levels, c->lm, ots);
    unsigned char *pub = malloc(publen), *sig = malloc(siglen), *aux = auxlen ? malloc(auxlen) : NULL;
    unsigned char msg[32];
    stamp_t a, b;
    int ok = 1;

    printf("R,%s,sizes,0,%u,%u,%u\n", c->name, (unsigned)publen, (unsigned)siglen, (unsigned)auxlen);
    printf("R,%s,auxlen,0,%u,,0\n", c->name, (unsigned)auxlen);
    if (!pub || !sig || (auxlen && !aux)) { printf("R,%s,error,0,0,,malloc\n", c->name); ok = 0; goto out; }

    /* key generation (builds every tree once) */
    hss_init_extra_info(&info);
    malloc_monitor_reset_high_watermark();
    puts("# keygen");
    a = now();
    if (!hss_generate_private_key(rng, c->levels, c->lm, ots, NULL, priv, pub, publen, aux, auxlen, &info)) {
        printf("R,%s,error,0,0,,keygen-%d\n", c->name, (int)info.error_code); ok = 0; goto out;
    }
    b = now();
    report(c->name, "keygen", 0, a, b, (long)malloc_monitor_get_usage_high_watermark());

    /* load the working key (what a device does after every reboot) */
    malloc_monitor_reset_high_watermark();
    puts("# load");
    a = now();
    struct hss_working_key *w = hss_load_private_key(NULL, priv, MEM_TARGET, aux, auxlen, &info);
    b = now();
    if (!w) { printf("R,%s,error,0,0,,load-%d\n", c->name, (int)info.error_code); ok = 0; goto out; }
    report(c->name, "load", 0, a, b, (long)malloc_monitor_get_usage_high_watermark());

    for (unsigned i = 0; i < c->nsig; i++) {
        random_bytes(msg, sizeof(msg));
        a = now();
        if (!hss_generate_signature(w, NULL, priv, msg, sizeof(msg), sig, siglen, &info)) {
            printf("R,%s,error,%u,0,,sign-%d\n", c->name, i, (int)info.error_code); ok = 0; break;
        }
        b = now();
        report(c->name, "sign", (int)i, a, b, (long)leaf_index(c, sig));
        a = now();
        bool v = hss_validate_signature(pub, msg, sizeof(msg), sig, siglen, &info);
        b = now();
        report(c->name, "verify", (int)i, a, b, v ? 1 : 0);
        if (!v) ok = 0;
    }
    printf("R,%s,heap_hw,0,%u,,0\n", c->name, (unsigned)malloc_monitor_get_usage_high_watermark());
    hss_free_working_key(w);
out:
    free(pub); free(sig); free(aux);
    printf("R,%s,stack_free,0,%u,,0\n", c->name, (unsigned)thread_measure_stack_free(thread_get_active()));
    printf("R,%s,stack_size,0,%u,,0\n", c->name, (unsigned)THREAD_STACKSIZE_MAIN);
    return ok;
}

/* cost of one hash as LM-OTS uses it: 55-byte input (I || q || i || j || tmp), one compression */
static void shabench(void)
{
    unsigned char in[55], out[32];
    random_bytes(in, sizeof(in));
    const unsigned N = 2000;
    stamp_t a = now();
    for (unsigned i = 0; i < N; i++) { SHA256_CTX c; SHA256_Init(&c); SHA256_Update(&c, in, sizeof(in)); SHA256_Final(out, &c); in[0] = out[0]; }
    stamp_t b = now();
    report("SHA256-" SHA_NAME, "hash55", (int)N, a, b, (long)N);
    a = now();
    for (unsigned i = 0; i < N; i++) { sha256(in, sizeof(in), out); in[0] = out[0]; }
    b = now();
    report("SHA256-riot-direct", "hash55", (int)N, a, b, (long)N);
}

static void sweep(unsigned from, unsigned to)
{
    for (unsigned i = from; i < to && i < NCFG; i++) {
        printf("# config %u/%u %s\n", i, (unsigned)NCFG, cfgs[i].name);
        int ok = run_cfg(&cfgs[i]);
        printf("# done %s %s\n", cfgs[i].name, ok ? "ok" : "FAILED");
        ztimer_sleep(ZTIMER_USEC, 1000000);   /* idle gap: power baseline between configurations */
    }
    puts("# sweep done");
}

static int cmd_sha(int argc, char **argv) { (void)argc; (void)argv; shabench(); return 0; }
static int cmd_list(int argc, char **argv)
{
    (void)argc; (void)argv;
    for (unsigned i = 0; i < NCFG; i++) printf("%u %s\n", i, cfgs[i].name);
    return 0;
}
static int cmd_run(int argc, char **argv)
{
    if (argc < 2) { puts("usage: run <index> | run all"); return 1; }
    if (!strcmp(argv[1], "all")) sweep(0, NCFG);
    else { unsigned i = (unsigned)atoi(argv[1]); sweep(i, i + 1); }
    return 0;
}
static const shell_command_t cmds[] __attribute__((unused)) = {
    { "list", "list configurations", cmd_list },
    { "run", "run <index>|all", cmd_run },
    { "sha", "SHA-256 micro-benchmark", cmd_sha },
    { NULL, NULL, NULL }
};

#ifndef MODE_CRASH
int main(void)
{
    cyc_init();
    ztimer_sleep(ZTIMER_USEC, 2000000);   /* time to attach the serial reader */
    printf("# lms_bench v3 bench hash-sigs 7768828 sha=%s board=%s clock=%lu Hz mem_target=%u aux_max=%u stack=%u\n",
           SHA_NAME, RIOT_BOARD, (unsigned long)CLOCK_CORECLOCK, (unsigned)MEM_TARGET, (unsigned)AUX_LEN,
           (unsigned)THREAD_STACKSIZE_MAIN);
    puts("# R,config,phase,index,usec,cycles,extra   (extra: heap high-water bytes, leaf index or verify result)");
    shabench();
    sweep(SWEEP_FROM, SWEEP_TO);
    char line[SHELL_DEFAULT_BUFSIZE];
    shell_run(cmds, line, SHELL_DEFAULT_BUFSIZE);
    return 0;
}
#endif /* !MODE_CRASH */

#ifdef MODE_CRASH
/* ------------------------------------------------------------------------------------------
 * Crash mode: a device that signs continuously with an HSS key kept in flash, while the test
 * script cuts its power at random moments. Two ways to keep the leaf counter:
 *   STRATEGY_AHEAD  write-ahead: hash-sigs reserves EVERY leaves and persists the reserved bound
 *                   *before* releasing a signature from it (autoreserve = EVERY - 1)
 *   otherwise       write-behind: the counter is persisted after every EVERY released signatures
 * Both write the flash once per EVERY signatures. Output (one line each):
 *   B,boot,counter_loaded     L,load_us     K,keygen_us     S,boot,leaf,msg8,sign_us
 *   P,counter,writes,erases,log_seq   (a persisted counter)   E,... (error)
 * ------------------------------------------------------------------------------------------ */
#include "storage.h"
#ifndef EVERY
#define EVERY 16
#endif
#define CRASH_CFG_ID 0x10A5u
static const cfg_t crash_cfg = { "HSS-H10/H5-W4", 2, { H10, H5 }, W4, 0, 0 };
static key_blob_t key;
static unsigned char priv_ram[HSS_MAX_PRIVATE_KEY_LEN];

static unsigned long ctr_low(const unsigned char *c)
{
    return ((unsigned long)c[4] << 24) | ((unsigned long)c[5] << 16) | ((unsigned long)c[6] << 8) | c[7];
}
static void persisted(const unsigned char *c)
{
    const log_stats_t *s = log_stats();
    printf("P,%lu,%lu,%lu,%lu\n", ctr_low(c), (unsigned long)s->writes, (unsigned long)s->erases, (unsigned long)s->seq);
}
static bool update_cb(unsigned char *pk, size_t len, void *ctx)
{
    (void)ctx;
    memcpy(priv_ram, pk, len);
#if STRATEGY_AHEAD
    log_append(pk);                 /* before the signature leaves hash-sigs */
    persisted(pk);
#endif
    return true;
}

int main(void)
{
    struct hss_extra_info info;
    param_set_t ots[2] = { W4, W4 };
    stamp_t a, b;
    cyc_init();
    storage_init();
    uint32_t boot = boot_next();
    random_init(boot * 2654435761u + 0x5EEDu);     /* distinct messages on every boot */
    printf("# lms_bench v3 crash strategy=%s every=%u cfg=%s boot=%lu\n",
           STRATEGY_AHEAD ? "write-ahead" : "write-behind", EVERY, crash_cfg.name, (unsigned long)boot);

    size_t siglen = hss_get_signature_len(2, crash_cfg.lm, ots);
    unsigned char *sig = malloc(siglen), msg[32];
    hss_init_extra_info(&info);
    if (!key_load(&key, CRASH_CFG_ID)) {
        memset(&key, 0, sizeof(key));
        key.cfg = CRASH_CFG_ID;
        key.publen = hss_get_public_key_len(2, crash_cfg.lm, ots);
        key.auxlen = hss_get_aux_data_len(1024, 2, crash_cfg.lm, ots);
        a = now();
        if (!hss_generate_private_key(rng, 2, crash_cfg.lm, ots, NULL, key.priv, key.pub, key.publen,
                                      key.aux, key.auxlen, &info)) { printf("E,keygen,%d\n", (int)info.error_code); return 1; }
        b = now();
        key_save(&key);
        log_reset(key.priv);
        printf("K,%lu\n", (unsigned long)(b.us - a.us));
    }
    unsigned char ctr[8];
    if (!log_read(ctr)) { puts("E,no counter"); return 1; }
    memcpy(priv_ram, key.priv, sizeof(key.priv));
    memcpy(priv_ram, ctr, 8);
    printf("B,%lu,%lu\n", (unsigned long)boot, ctr_low(ctr));
    a = now();
    struct hss_working_key *w = hss_load_private_key(NULL, priv_ram, MEM_TARGET, key.aux, key.auxlen, &info);
    b = now();
    if (!w) { printf("E,load,%d\n", (int)info.error_code); return 1; }
    printf("L,%lu\n", (unsigned long)(b.us - a.us));
#if STRATEGY_AHEAD
    hss_set_autoreserve(w, EVERY - 1, &info);
#endif
    unsigned since = 0;
    (void)since;
    for (;;) {
        random_bytes(msg, sizeof(msg));
        a = now();
        if (!hss_generate_signature(w, update_cb, NULL, msg, sizeof(msg), sig, siglen, &info)) {
            printf("E,sign,%d\n", (int)info.error_code); break;
        }
        b = now();
        printf("S,%lu,%lu,%02x%02x%02x%02x%02x%02x%02x%02x,%lu\n", (unsigned long)boot,
               (unsigned long)leaf_index(&crash_cfg, sig), msg[0], msg[1], msg[2], msg[3], msg[4], msg[5],
               msg[6], msg[7], (unsigned long)(b.us - a.us));
#if !STRATEGY_AHEAD
        if (++since >= EVERY) { log_append(priv_ram); persisted(priv_ram); since = 0; }   /* after release */
#endif
    }
    return 0;
}
#endif /* MODE_CRASH */
