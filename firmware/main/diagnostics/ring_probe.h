/* Bounded ring-mode investigation, never enabled in distributed firmware.
 * Uses only the existing reserved capture aperture. Tests whether the C3
 * dump engine supports the same circular 16384-pair mode as the S3. The CPU
 * never reads the SRAM bank while the engine owns it, and the writer is
 * always stopped before returning to the scheduler. */
#ifdef RING_PROBE
#include "esp_cpu.h"

#define RING_SENTINEL 0xa5c33c5au
#define RING_PAIRS    16384u
#define RING_MASK     (RING_PAIRS - 1u)
#define RING_CTRL_REG 0x60033d5cu
#define RING_INDEX_REG 0x60033d60u
#define RING_CFG_REG  0x60033d90u

static bool ring_probe_command(const char *line) {
    unsigned rate_hz;
    char extra;
    if (strncmp(line, "RINGPROBE ", 10)) return false;
    if (sscanf(line, "RINGPROBE %u %c", &rate_hz, &extra) != 1) {
        reply("ERR args\n");
        return true;
    }
    uint32_t rate_bits;
    if (rate_hz == 80000000u) {
        rate_bits = 0;
    } else if (rate_hz == 40000000u) {
        rate_bits = 1u << 15;
    } else if (rate_hz == 16000000u) {
        rate_bits = 1u << 16;
    } else {
        reply("ERR rate\n");
        return true;
    }

    prepare_rx();
    if (!gain_applied) {
        reply("ERR gain\n");
        return true;
    }
    volatile uint32_t *bank = IQ_BUFFER;
    for (unsigned j = 0; j < RING_PAIRS; j++) bank[j] = RING_SENTINEL;
    rx_filter_apply();
    const uint32_t owner = REG_READ(SRAM_OWNER_REG);
    /* Match the S3 ring start sequence: config, control, bank handoff, run. */
    REG_WRITE(RING_CTRL_REG, 0);
    REG_WRITE(RING_CFG_REG, 0x000c2040u);
    const uint32_t ctrl = 0x00024000u | rate_bits; /* bit14 | bit17 */
    REG_WRITE(RING_CTRL_REG, ctrl | (1u << 18));
    REG_WRITE(RING_CTRL_REG, ctrl);
    REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u | 8u);
    __asm__ volatile("fence rw,rw" ::: "memory");
    REG_WRITE(RING_CTRL_REG, ctrl | 0x80000000u);

    uint32_t first = REG_READ(RING_INDEX_REG);
    uint32_t prev = first;
    uint32_t changes = 0, wraps = 0;
    uint32_t min = first & RING_MASK, max = first & RING_MASK;
    int64_t start = esp_timer_get_time();
    while (esp_timer_get_time() - start < 20000) {
        for (unsigned j = 0; j < 64; j++) {
            uint32_t cur = REG_READ(RING_INDEX_REG);
            if (cur != prev) changes++;
            uint32_t lo = cur & RING_MASK, prev_lo = prev & RING_MASK;
            if (lo < prev_lo) wraps++;
            if (lo < min) min = lo;
            if (lo > max) max = lo;
            prev = cur;
        }
    }
    uint32_t last = REG_READ(RING_INDEX_REG);

    /* Stop the writer first, then hand the bank back before any CPU read. */
    REG_WRITE(RING_CTRL_REG, ctrl);
    REG_WRITE(RING_CTRL_REG, 0);
    REG_WRITE(SRAM_OWNER_REG, owner);
    __asm__ volatile("fence rw,rw" ::: "memory");
    rx_filter_restore();

    unsigned written = 0, untouched = 0;
    unsigned first_written = RING_PAIRS, last_written = 0, distinct_bits = 0;
    uint32_t seen = 0;
    for (unsigned j = 0; j < RING_PAIRS; j++) {
        uint32_t w = bank[j];
        if (w == RING_SENTINEL) {
            untouched++;
        } else {
            written++;
            if (first_written == RING_PAIRS) first_written = j;
            last_written = j;
            uint32_t key = w & 0xfffffu;
            unsigned bit = (key ^ (key >> 10) ^ (key >> 5)) & 31u;
            if (!(seen & (1u << bit))) {
                seen |= 1u << bit;
                distinct_bits++;
            }
        }
    }
    uint32_t w0 = bank[0], w1 = bank[1], w2 = bank[2], w3 = bank[3];
    char text[260];
    snprintf(text, sizeof(text),
             "RINGPROBE %u first=%" PRIu32 " last=%" PRIu32 " changes=%" PRIu32 " wraps=%" PRIu32
             " range=%" PRIu32 "-%" PRIu32 " written=%u untouched=%u span=%u-%u dist=%u\n",
             rate_hz, first, last, changes, wraps, min, max, written, untouched, first_written,
             last_written, distinct_bits);
    reply(text);
    snprintf(text, sizeof(text), "RINGWORDS %08" PRIx32 " %08" PRIx32 " %08" PRIx32 " %08" PRIx32 "\n",
             w0, w1, w2, w3);
    reply(text);
    return true;
}
static bool ring_bank_command(const char *line) {
    unsigned rate_hz = 16000000u;
    char extra;
    if (strncmp(line, "RINGBANK", 8)) return false;
    if (line[8] == ' ') {
        if (sscanf(line, "RINGBANK %u %c", &rate_hz, &extra) != 1) {
            reply("ERR args\n");
            return true;
        }
    }
    uint32_t rate_bits;
    if (rate_hz == 80000000u) {
        rate_bits = 0;
    } else if (rate_hz == 40000000u) {
        rate_bits = 1u << 15;
    } else if (rate_hz == 16000000u) {
        rate_bits = 1u << 16;
    } else {
        reply("ERR rate\n");
        return true;
    }
    prepare_rx();
    if (!gain_applied) {
        reply("ERR gain\n");
        return true;
    }
    volatile uint32_t *lo = (volatile uint32_t *)0x3fca0000u;
    volatile uint32_t *hi = (volatile uint32_t *)0x3fcb0000u;
    for (unsigned j = 0; j < RING_PAIRS; j++) {
        lo[j] = RING_SENTINEL;
        hi[j] = RING_SENTINEL;
    }
    rx_filter_apply();
    const uint32_t owner = REG_READ(SRAM_OWNER_REG);
    const uint32_t ctrl = 0x00024000u | rate_bits;
    REG_WRITE(RING_CTRL_REG, 0);
    REG_WRITE(RING_CFG_REG, 0x000c2040u);
    REG_WRITE(RING_CTRL_REG, ctrl | (1u << 18));
    REG_WRITE(RING_CTRL_REG, ctrl);
    REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u | 8u); /* upper half */
    __asm__ volatile("fence rw,rw" ::: "memory");
    REG_WRITE(RING_CTRL_REG, ctrl | 0x80000000u);
    int64_t t0 = esp_timer_get_time();
    while (esp_timer_get_time() - t0 < 5000) {}
    uint32_t idx1 = REG_READ(RING_INDEX_REG);
    REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u); /* lower half */
    __asm__ volatile("fence rw,rw" ::: "memory");
    uint32_t hi_a = hi[0], hi_b = hi[100];
    t0 = esp_timer_get_time();
    while (esp_timer_get_time() - t0 < 5000) {}
    uint32_t idx2 = REG_READ(RING_INDEX_REG);
    uint32_t hi_c = hi[0], hi_d = hi[100];
    REG_WRITE(RING_CTRL_REG, ctrl);
    REG_WRITE(RING_CTRL_REG, 0);
    REG_WRITE(SRAM_OWNER_REG, owner);
    __asm__ volatile("fence rw,rw" ::: "memory");
    rx_filter_restore();
    unsigned hi_changed = 0, lo_changed = 0;
    uint32_t seen = 0;
    for (unsigned j = 0; j < RING_PAIRS; j++) {
        if (hi[j] != RING_SENTINEL) hi_changed++;
        if (lo[j] != RING_SENTINEL) lo_changed++;
        uint32_t key = lo[j] & 0xfffffu;
        unsigned bit = (key ^ (key >> 10) ^ (key >> 5)) & 31u;
        seen |= 1u << bit;
    }
    char text[256];
    snprintf(text, sizeof(text),
             "RINGBANK %u idx1=%" PRIu32 " idx2=%" PRIu32 " hi_stable=%u lo_changed=%u hi_changed=%u"
             " lo_words=%08" PRIx32 " %08" PRIx32 " %08" PRIx32 " %08" PRIx32 " lo_bits=%u\n",
             rate_hz, idx1, idx2, (hi_a == hi_c && hi_b == hi_d), lo_changed, hi_changed, lo[0], lo[1],
             lo[2], lo[3], __builtin_popcount(seen));
    reply(text);
    return true;
}
#endif
