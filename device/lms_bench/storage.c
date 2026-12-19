#include <string.h>
#include "storage.h"
#include "periph/flashpage.h"

#define REC_MAGIC  0x4C434E54u      /* "LCNT" */
#define KEY_MAGIC  0x4C4B4559u      /* "LKEY" */
/* 24 bytes; the check word makes a record damaged by an interrupted erase invalid */
typedef struct { uint32_t magic, seq; uint8_t ctr[8]; uint32_t check, pad; } rec_t;
#define SLOTS (FLASHPAGE_SIZE / sizeof(rec_t))

static unsigned pg_key, pg_log[2], pg_boot;
static unsigned cur, slot;               /* page index (0/1) and next free slot for appends */
static log_stats_t st;
static union { uint8_t b[FLASHPAGE_SIZE]; key_blob_t k; uint64_t align; } pagebuf;

static uint32_t fnv(const void *p, size_t n)
{
    const uint8_t *b = p; uint32_t h = 2166136261u;
    while (n--) { h ^= *b++; h *= 16777619u; }
    return h;
}
static const rec_t *recp(unsigned page, unsigned i) { return (const rec_t *)flashpage_addr(page) + i; }
static uint32_t rec_check(uint32_t seq, const uint8_t ctr[8])
{
    uint8_t b[12]; memcpy(b, &seq, 4); memcpy(b + 4, ctr, 8); return fnv(b, sizeof(b)) ^ 0x5A5A5A5Au;
}
static bool valid(const rec_t *r) { return r->magic == REC_MAGIC && r->check == rec_check(r->seq, r->ctr); }
static bool erased(const void *p, size_t n) { const uint8_t *b = p; while (n--) if (*b++ != 0xFF) return false; return true; }

static void scan(void)
{
    bool found = false; uint32_t best = 0;
    for (unsigned k = 0; k < 2; k++) {
        for (unsigned i = 0; i < SLOTS; i++) {
            const rec_t *r = recp(pg_log[k], i);
            if (valid(r) && (!found || r->seq > best)) { found = true; best = r->seq; cur = k; }
        }
    }
    st.seq = found ? best : 0;
    if (!found) { cur = 0; slot = SLOTS; return; }          /* no log: next append erases page 0 */
    unsigned last = 0;                                       /* first slot after the last used one */
    for (unsigned i = 0; i < SLOTS; i++) if (!erased(recp(pg_log[cur], i), sizeof(rec_t))) last = i + 1;
    slot = last;
}

void storage_init(void)
{
    pg_key = FLASHPAGE_NUMOF - 1; pg_log[0] = FLASHPAGE_NUMOF - 2; pg_log[1] = FLASHPAGE_NUMOF - 3;
    pg_boot = FLASHPAGE_NUMOF - 4;
    memset(&st, 0, sizeof(st));
    scan();
}

bool key_load(key_blob_t *k, uint32_t cfg)
{
    memcpy(k, flashpage_addr(pg_key), sizeof(*k));
    return k->magic == KEY_MAGIC && k->cfg == cfg && k->publen <= KEY_PUB_MAX && k->auxlen <= KEY_AUX_MAX
        && k->check == fnv(k, offsetof(key_blob_t, check));
}

void key_save(const key_blob_t *k)
{
    _Static_assert(sizeof(key_blob_t) <= FLASHPAGE_SIZE, "key blob larger than a page");
    memset(pagebuf.b, 0xFF, sizeof(pagebuf.b));
    key_blob_t *t = &pagebuf.k;
    memcpy(t, k, sizeof(*k)); t->magic = KEY_MAGIC; t->check = fnv(t, offsetof(key_blob_t, check));
    flashpage_erase(pg_key); st.erases++;
    flashpage_write(flashpage_addr(pg_key), pagebuf.b, FLASHPAGE_SIZE); st.writes++;
}

bool log_read(uint8_t ctr[8])
{
    bool found = false; uint32_t best = 0;
    for (unsigned k = 0; k < 2; k++)
        for (unsigned i = 0; i < SLOTS; i++) {
            const rec_t *r = recp(pg_log[k], i);
            if (valid(r) && (!found || r->seq > best)) { found = true; best = r->seq; memcpy(ctr, r->ctr, 8); }
        }
    return found;
}

static void write_rec(unsigned page, unsigned i, uint32_t seq, const uint8_t ctr[8])
{
    rec_t r __attribute__((aligned(8)));
    r.magic = REC_MAGIC; r.seq = seq; memcpy(r.ctr, ctr, 8); r.check = rec_check(seq, ctr); r.pad = 0xFFFFFFFFu;
    uint8_t *dst = (uint8_t *)flashpage_addr(page) + i * sizeof(rec_t);
    flashpage_write(dst + 4, (uint8_t *)&r + 4, sizeof(r) - 4);   /* body first */
    flashpage_write(dst, &r.magic, 4);                             /* magic last: commits the record */
    st.writes++;
}

void log_reset(const uint8_t ctr[8])
{
    flashpage_erase(pg_log[1]); flashpage_erase(pg_log[0]); st.erases += 2;
    cur = 0; slot = 0; st.seq = 1;
    write_rec(pg_log[0], slot++, st.seq, ctr);
}

void log_append(const uint8_t ctr[8])
{
    if (slot >= SLOTS) {                     /* page full: move to the other page */
        cur ^= 1u; flashpage_erase(pg_log[cur]); st.erases++; slot = 0;
    }
    write_rec(pg_log[cur], slot++, ++st.seq, ctr);
}

const log_stats_t *log_stats(void) { return &st; }

uint32_t boot_next(void)
{
    const uint32_t *w = flashpage_addr(pg_boot);
    const unsigned n = FLASHPAGE_SIZE / 4;
    unsigned free_i = 0; uint32_t id = 0;
    for (unsigned i = 0; i < n; i++) {
        uint32_t v = w[i];
        if (v == 0xFFFFFFFFu) continue;
        free_i = i + 1;                                   /* append after the last used word */
        if ((v >> 16) == (~v & 0xFFFFu) && (v & 0xFFFFu) > id) id = v & 0xFFFFu;
    }
    id = (id + 1) & 0xFFFFu;
    if (free_i >= n) { flashpage_erase(pg_boot); free_i = 0; }
    uint32_t v __attribute__((aligned(8))) = ((~id & 0xFFFFu) << 16) | id;
    flashpage_write((uint8_t *)flashpage_addr(pg_boot) + free_i * 4, &v, 4);
    return id;
}
