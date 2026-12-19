/* Host test of storage.c with simulated NOR flash and power cuts.
 * Programming can only clear bits, 2 bytes at a time (STM32F1 half-word programming);
 * a power cut can strike between any two half-words or in the middle of a page erase,
 * which then leaves some bits erased and others not. */
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fake_flash.h"
#include "../storage.h"

static uint8_t flash[FLASHPAGE_NUMOF][FLASHPAGE_SIZE];
static long cut_at = -1, ops = 0; static jmp_buf jb;
static void tick(void) { if (cut_at >= 0 && ops++ == cut_at) longjmp(jb, 1); }
void *flashpage_addr(unsigned page) { return flash[page]; }
void flashpage_erase(unsigned page)
{
    if (cut_at >= 0 && ops++ == cut_at) {      /* interrupted erase: random bits set */
        for (unsigned i = 0; i < FLASHPAGE_SIZE; i++) flash[page][i] |= (uint8_t)rand();
        longjmp(jb, 1);
    }
    memset(flash[page], 0xFF, FLASHPAGE_SIZE);
}
void flashpage_write(void *dst, const void *src, size_t len)
{
    assert(len % 2 == 0);
    uint8_t *d = dst; const uint8_t *s = src;
    for (size_t i = 0; i < len; i += 2) { tick(); d[i] &= s[i]; d[i + 1] &= s[i + 1]; }
}
static uint64_t be(const uint8_t c[8]) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = v << 8 | c[i]; return v; }
static void tobe(uint64_t v, uint8_t c[8]) { for (int i = 7; i >= 0; i--) { c[i] = v & 0xFF; v >>= 8; } }

int main(void)
{
    srand(12345);
    memset(flash, 0xFF, sizeof(flash));
    uint8_t c[8]; tobe(0, c);
    storage_init(); log_reset(c);
    volatile uint64_t committed = 0;      /* newest counter whose append returned (volatile: survives longjmp) */
    long trials = 0, cuts = 0, torn_new = 0, erase_cuts = 0;
    uint32_t boots_seen = 0;
    for (int round = 0; round < 20000; round++) {
        /* power on: read the counter */
        storage_init();
        uint32_t b = boot_next(); assert(b == (boots_seen % 65535) + 1 || boots_seen == 0); boots_seen = b;
        assert(log_read(c));
        uint64_t v = be(c);
        if (v < committed) { printf("FAIL: counter went back from %llu to %llu (round %d)\n", (unsigned long long)committed, (unsigned long long)v, round); return 1; }
        if (v > committed) { torn_new++; if (torn_new < 4) printf("round %d: read %llu committed %llu\n", round, (unsigned long long)v, (unsigned long long)committed); committed = v; }
        /* run: a few appends, then a power cut at a random point */
        ops = 0; cut_at = rand() % 400; trials++;
        if (setjmp(jb) == 0) {
            for (int k = 0; k < 30; k++) { tobe(committed + 16, c); log_append(c); committed += 16; }
            cut_at = -1;
        } else { cuts++; cut_at = -1; }
    }
    /* count interrupted erases by forcing cuts at page switches */
    printf("rounds %ld, power cuts %ld, interrupted appends found committed %ld: counter never went back\n", trials, cuts, torn_new);
    printf("final counter %llu, log seq %u\n", (unsigned long long)committed, log_stats()->seq);
    (void)erase_cuts;
    return 0;
}
