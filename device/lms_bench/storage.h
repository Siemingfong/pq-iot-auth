/*
 * Persistent state for stateful signatures on internal flash (lms_bench v3).
 *  - key page:   public key, full private key as generated, aux data (written once)
 *  - two log pages: append-only records of the 8-byte LMS/HSS counter; the newest valid
 *    record wins. A record is written body first and magic last, so a write torn by power
 *    loss is never valid. When a page fills up, the other page (holding only older
 *    records) is erased and the record goes there: the newest record survives any cut.
 *  - boot page:  one self-checking word per boot, giving a boot id.
 */
#ifndef STORAGE_H
#define STORAGE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KEY_PUB_MAX   64
#define KEY_PRIV_LEN  48
#define KEY_AUX_MAX   1536

typedef struct {
    uint32_t magic, cfg, publen, auxlen;
    uint8_t pub[KEY_PUB_MAX];
    uint8_t priv[KEY_PRIV_LEN];
    uint8_t aux[KEY_AUX_MAX];
    uint32_t check;
} key_blob_t;

typedef struct {
    uint32_t writes, erases;      /* since boot */
    uint32_t seq;                 /* sequence number of the newest record */
} log_stats_t;

void storage_init(void);                          /* pick the pages, scan the logs */
bool key_load(key_blob_t *k, uint32_t cfg);       /* valid key blob for this configuration? */
void key_save(const key_blob_t *k);               /* erase the key page and write the blob */
bool log_read(uint8_t ctr[8]);                    /* newest valid counter record */
void log_reset(const uint8_t ctr[8]);             /* erase both log pages, write one record */
void log_append(const uint8_t ctr[8]);            /* persist a counter */
const log_stats_t *log_stats(void);
uint32_t boot_next(void);                         /* record this boot, return its id */
#endif
