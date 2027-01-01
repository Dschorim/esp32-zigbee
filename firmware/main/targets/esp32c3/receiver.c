/* ESP32-C3 burst SDR over native USB Serial/JTAG and UART0. */
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/usb_serial_jtag.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_rom_crc.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_phy_init.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "heap_memory_layout.h"
#include "nvs_flash.h"
#include "soc/soc.h"
#include "esp_heap_caps.h"
#include "esp_cpu.h"

#include "burst_serial.h"
#include "burst_gpio.h"
#include "burst_version.h"
#include "spectrum.h"
#include "rx_recalibration.h"
#include "rx_tuning.h"
#include "rx_lo.h"
#include "esp_rom_sys.h"
#include "esp_phy_cert_test.h"
#include "zb_onchip.h"
#include "soc/rtc.h"
#include "esp_private/rtc_clk.h"

/* Pinned C3 librftest adctrig: 64 KiB at 0x3fcb0000, usage=2,
 * allocation bit 3. Reserve the FULL 128 KiB bank and its IRAM alias:
 * allowing heap/DMA traffic in the lower half leaves holes in RF dumps. */
SOC_RESERVE_MEMORY_REGION(0x3fca0000, 0x3fcc0000, c3_rf_dump);
/* Third capture bank: lower 64 KiB of the next 128 KiB D/IRAM block. The
 * upper half stays available to the heap/ROM stack. */
SOC_RESERVE_MEMORY_REGION(0x3fcc0000, 0x3fcd0000, c3_rf_dump3);
/* Fourth capture bank: first 32 KiB of block 2 upper half. The rest of the
 * retention RAM up to the ROM stack (0x3fcdc710) and the ROM/WiFi globals at
 * 0x3fcdf830..0x3fce0000 stay untouched. */
SOC_RESERVE_MEMORY_REGION(0x3fcd0000, 0x3fcd8000, c3_rf_dump4);
#define IQ_WORDS       16380u
#define IQ_BUFFER      ((uint32_t *)0x3fcb0000)
#define SRAM_OWNER_REG 0x600c1020u
static bool zback_tab_valid;
static int16_t zback_tab_amp;
extern void stop_tx_tone(unsigned);
extern void rom_pbus_workmode(void);
extern void rom_pbus_xpd_rx_on(unsigned);
extern void rom_pbus_xpd_tx_off(void);
extern void rom_set_rxclk_en(unsigned);
extern void set_chanfreq(unsigned, unsigned);
extern void txcal_debuge_mode(void);
extern void txcal_work_mode(void);
extern void force_txon_mode(unsigned, unsigned, unsigned);
extern void start_tx_tone_step(unsigned, unsigned, unsigned, unsigned, unsigned, unsigned);
extern void rom_pbus_debugmode(void);
extern void rom_pbus_xpd_tx_on(unsigned, unsigned);
extern void rom_pbus_xpd_rx_off(void);
extern unsigned rom_pbus_rd(unsigned, unsigned);
extern void rom_set_txclk_en(unsigned);
extern void rom_dac_rate_set(unsigned);
extern void rom_loopback_mode_en(unsigned);
extern void rom_set_loopback_gain(unsigned, unsigned, unsigned);
extern void phy_set_freq(unsigned, int);
extern int phy_get_rssi(void);
extern int phy_get_cca(void);
extern unsigned rom1_chip_i2c_readReg(unsigned, unsigned, unsigned);
extern void rom1_chip_i2c_writeReg(unsigned, unsigned, unsigned, unsigned);
extern void phy_enable_low_rate(void);
extern void phy_disable_low_rate(void);
extern void rom_force_txon(unsigned on);
extern void force_txrx_off(unsigned);
extern void force_rx_gain(unsigned, unsigned, unsigned);
static int rx_filter = -1;
static unsigned rx_filter_saved[2];
/* BBTOP I/Q CBW20 capacitor codes. Preserve calibration and upper bits. */
static void rx_filter_apply(void) {
    if (rx_filter < 0) return;
    for (unsigned j = 0; j < 2; j++) {
        rx_filter_saved[j] = rom1_chip_i2c_readReg(0x67, 1, 4 + j);
        rom1_chip_i2c_writeReg(0x67, 1, 4 + j, (rx_filter_saved[j] & ~63u) | (unsigned)rx_filter);
    }
}
static void rx_filter_restore(void) {
    if (rx_filter < 0) return;
    for (unsigned j = 0; j < 2; j++) rom1_chip_i2c_writeReg(0x67, 1, 4 + j, rx_filter_saved[j]);
}
static unsigned frequency_mhz = 2412;
static bool rx_ready;
#define C3_FREQ_MIN RX_FREQ_MIN
#define C3_FREQ_MAX RX_FREQ_MAX
static bool frequency_valid(unsigned mhz) {
    return mhz >= C3_FREQ_MIN && mhz <= C3_FREQ_MAX;
}
static void tune_rx(unsigned mhz) {
    static unsigned calibrated_mhz;
    if (calibrated_mhz != mhz || rx_recalibration_stale()) {
        rx_recalibrate(mhz);
        calibrated_mhz = mhz;
    }
    rx_lo_plan_t plan = rx_lo_plan(mhz);
    bool channel = (mhz >= 2412 && mhz <= 2472 && (mhz - 2412) % 5 == 0) || mhz == 2484;
    rx_lo_select(false);
    set_chanfreq(channel ? mhz : 2412, 0);
    if (!channel) phy_set_freq(plan.mhz, plan.offset_khz);
}
#define send_bytes burst_serial_send
static void reply(const char *s) {
    (void)send_bytes(s, strlen(s));
}
#include "burst_gain.h"
#include "burst_limits.h"

static void prepare_rx(void) {
    if (rx_ready && !rx_recalibration_stale()) {
        if (gain_mode == GAIN_MANUAL) gain_applied = rx_gain_verified_check(gain_code);
        return;
    }
    tune_rx(frequency_mhz);
    stop_tx_tone(1);
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    rx_lo_select(rx_lo_plan(frequency_mhz).alternate);
    esp_rom_delay_us(3000);
    gain_apply();
    rx_ready = true;
}

/* Fast RX front-end restore after a short TX burst.  The PBUS must be put
 * back into RX work mode before forcing the calibrated AGC index; otherwise
 * the gain write does not latch and weak frames are lost right after TX. */
static void fast_rx_restore(void) {
    stop_tx_tone(1);
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    rx_lo_select(rx_lo_plan(frequency_mhz).alternate);
    force_rx_gain(0, 40, 0);
    rx_ready = true;
}

#include "burst_capture.h"
static portMUX_TYPE capture_mux = portMUX_INITIALIZER_UNLOCKED;
#ifdef SAMPLE_RATE_PROBE
/* Volatile dump-clock/ADC-clock investigation; excluded from releases. */
static unsigned probe_adc = 4;
static bool bank_probe_command(char *line) {
    unsigned n, half;
    char extra;
    if (strncmp(line, "BANKPROBE ", 10)) return false;
    if (sscanf(line, "BANKPROBE %u %u %c", &n, &half, &extra) != 2 || n < 256 || n > 32767 || half > 1) {
        reply("ERR args\n");
        return true;
    }
    prepare_rx();
    if (!gain_applied) {
        reply("ERR gain\n");
        return true;
    }
    volatile uint32_t *buf = (volatile uint32_t *)0x3fca0000u;
    for (unsigned j = 0; j < 32768u; j++) buf[j] = 0xa5a0055au;
    rx_filter_apply();
    taskENTER_CRITICAL(&capture_mux);
    uint32_t owner = REG_READ(SRAM_OWNER_REG);
    int64_t start = esp_timer_get_time();
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(0x60033d90, (1u << 6) | (2u << 12) | (3u << 18));
    REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u | (half ? 8u : 0u));
    __asm__ volatile("fence rw,rw" ::: "memory");
    uint32_t ctrl = 0x80000000u | n;
    REG_WRITE(0x60033d5c, ctrl);
    REG_WRITE(0x60033d5c, ctrl | (1u << 19));
    REG_WRITE(0x60033d5c, ctrl);
    while (!(REG_READ(0x60033d5c) & (1u << 18)) && esp_timer_get_time() - start < 20000) {}
    bool done = (REG_READ(0x60033d5c) & (1u << 18)) != 0;
    unsigned elapsed = (unsigned)(esp_timer_get_time() - start);
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(SRAM_OWNER_REG, owner);
    __asm__ volatile("fence rw,rw" ::: "memory");
    taskEXIT_CRITICAL(&capture_mux);
    rx_filter_restore();
    unsigned lo_n = 0, hi_n = 0, lo_first = 0xffffu, lo_last = 0, hi_first = 0xffffu, hi_last = 0;
    for (unsigned j = 0; j < 16384u; j++) {
        if (buf[j] != 0xa5a0055au) {
            if (lo_first == 0xffffu) lo_first = j;
            lo_last = j;
            lo_n++;
        }
    }
    for (unsigned j = 0; j < 16384u; j++) {
        if (buf[16384u + j] != 0xa5a0055au) {
            if (hi_first == 0xffffu) hi_first = j;
            hi_last = j;
            hi_n++;
        }
    }
    char answer[180];
    snprintf(answer, sizeof(answer),
             "BANKPROBE %u %u done=%u us=%u lo=%u/%u-%u hi=%u/%u-%u\n", n, half, done, elapsed,
             lo_n, lo_first, lo_last, hi_n, hi_first, hi_last);
    reply(answer);
    return true;
}
#endif
static bool acquire_iq(unsigned n, unsigned divider, unsigned *capture_us) {
    if (divider != 0 && divider != 1 && divider != 6 && divider != 7) {
        reply("ERR rate\n");
        return false;
    }
    prepare_rx();
    if (!gain_applied) return false;

    for (unsigned j = 0; j < n; j++) IQ_BUFFER[j] = 0xa5a0055au;
    rx_filter_apply();
#ifdef SAMPLE_RATE_PROBE
    /* Match C3 librftest test_div_adc: block 0x66 host 0 register 4
     * bits 3:2 select the ADC clock divider. Restore it after the snapshot. */
    unsigned adc_saved = rom1_chip_i2c_readReg(0x66, 0, 4);
    if (probe_adc < 4)
        rom1_chip_i2c_writeReg(0x66, 0, 4, (adc_saved & ~12u) | (probe_adc << 2));
#endif
    /* Prevent task/interrupt interleaving during the bank handoff and
     * bounded snapshot (at the maximum sample count about 205 us at 80 MS/s,
     * 410 us at 40 MS/s and 1 ms at 16 MS/s). */
    taskENTER_CRITICAL(&capture_mux);
    uint32_t owner = REG_READ(SRAM_OWNER_REG);
    int64_t start = esp_timer_get_time();
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(0x60033d90, (1u << 6) | (2u << 12) | (3u << 18));
    REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u | 8u);
    __asm__ volatile("fence rw,rw" ::: "memory");
    /* Like the S3: bit 15 halves the 80 MS/s dump clock, bit 16 divides it by five.
     * Divider code 7 is a diagnostic for both bits at once. */
    uint32_t rate_bits =
        divider == 1 ? (1u << 15) : divider == 6 ? (1u << 16) : divider == 7 ? (3u << 15) : 0;
    uint32_t ctrl = 0x80000000u | n | rate_bits;
    REG_WRITE(0x60033d5c, ctrl);
    REG_WRITE(0x60033d5c, ctrl | (1u << 19));
    REG_WRITE(0x60033d5c, ctrl);
    while (!(REG_READ(0x60033d5c) & (1u << 18)) && esp_timer_get_time() - start < 20000) {}
    bool done = (REG_READ(0x60033d5c) & (1u << 18)) != 0;
    uint32_t elapsed = esp_timer_get_time() - start;
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(SRAM_OWNER_REG, owner);
    __asm__ volatile("fence rw,rw" ::: "memory");
    taskEXIT_CRITICAL(&capture_mux);
    rx_filter_restore();
#ifdef SAMPLE_RATE_PROBE
    if (probe_adc < 4) rom1_chip_i2c_writeReg(0x66, 0, 4, adc_saved);
#endif
    if (!done) {
        reply("ERR capture_timeout\n");
        return false;
    }
    for (unsigned j = 0; j < n; j++) {
        if (IQ_BUFFER[j] == 0xa5a0055au) {
            reply("ERR capture_incomplete\n");
            return false;
        }
    }
    *capture_us = elapsed;
    return true;
}

static bool spectrum_acquire(unsigned n, unsigned rate, const uint32_t **data, unsigned *elapsed) {
    bool ok = acquire_iq(n, rate, elapsed);
    *data = IQ_BUFFER;
    return ok;
}

#include "ring_probe.h"

static bool capture(unsigned n, unsigned divider, unsigned format) {
    unsigned elapsed;
    if (!acquire_iq(n, divider, &elapsed)) {
        if (!gain_applied) reply("ERR gain\n");
        return false;
    }
    return burst_send_capture(n, format, elapsed);
}

#define BURST_ID       "C3SDR"
#define BURST_MAX_RATE 6
#include "burst_commands.h"

static void zb_emit_line(const char *line, void *user) {
    (void)user;
    reply(line);
}

struct zb_scan_rate {
    unsigned rate_hz;
    unsigned divider;
};

/* At 160 MHz CPU / 80 MHz APB the C3 RF dump engine's divider bits give
 * 80, 40 and 16 MS/s. The APB clock cannot be lowered without starving the
 * modem (which requires >= 80 MHz), so 16 MS/s is the minimum valid rate. */
static const struct zb_scan_rate zb_scan_rates[] = {
    { .rate_hz = 16000000u, .divider = 6 },
    { .rate_hz = 40000000u, .divider = 1 },
    { .rate_hz = 80000000u, .divider = 0 },
};

static const struct zb_scan_rate *zb_rate_plan(unsigned rate_hz) {
    for (unsigned i = 0; i < sizeof(zb_scan_rates) / sizeof(zb_scan_rates[0]); i++) {
        if (zb_scan_rates[i].rate_hz == rate_hz) return &zb_scan_rates[i];
    }
    return NULL;
}

static void zb_stats_reply(void) {
    struct zb_onchip_stats st;
    zb_onchip_get_stats(&st);
    char answer[256];
    snprintf(answer, sizeof(answer),
             "ZBSTAT snaps=%" PRIu32 " good=%" PRIu32 " bad=%" PRIu32
             " preamble=%" PRIu32 " sfd=%" PRIu32 " psdu=%" PRIu32
             " drop_shr=%" PRIu32 " drop_frame=%" PRIu32 " short_phr=%" PRIu32
             " fcs_good=%" PRIu32 " fcs_bad=%" PRIu32
             " dec_cyc=%" PRIu32 " phy_cyc=%" PRIu32 "\n",
             st.snapshots, st.frames_good, st.frames_bad, st.phy.preamble, st.phy.sfd,
             st.phy.psdu, st.phy.drop_shr, st.phy.drop_frame, st.phy.short_phr,
             st.phy.fcs_good, st.phy.fcs_bad, st.dec_cycles, st.phy_cycles);
    reply(answer);
}

/* DUMPPROBE <samples> <divider_code>: time a raw capture with divider codes
 * 0 (80 MS/s), 1 (40 MS/s), 6 (16 MS/s) or 7 (both clock bits). */
static bool dump_probe_command(char *line) {
    unsigned n, mode;
    char extra;
    if (strncmp(line, "DUMPPROBE ", 10)) return false;
    if (sscanf(line, "DUMPPROBE %u %u %c", &n, &mode, &extra) != 2 || n < 256 || n > IQ_WORDS ||
        (mode != 0 && mode != 1 && mode != 6 && mode != 7)) {
        reply("ERR args\n");
        return true;
    }
    unsigned elapsed;
    if (!acquire_iq(n, mode, &elapsed)) return true;
    char answer[80];
    snprintf(answer, sizeof(answer), "DUMPPROBE %u %u %u\n", n, mode, elapsed);
    reply(answer);
    return true;
}

struct zb_ring2_info {
    uint32_t k;           /* corrected stream start index (k1 + delay) */
    uint32_t e;           /* final ring index when the engine stopped */
    unsigned lower_n;     /* valid samples in lower half (second segment) */
    unsigned delay;       /* samples written to upper between index read and switch */
    uint32_t third_start; /* corrected ring start index for the third bank */
    unsigned third_n;     /* valid samples in the third bank */
    unsigned delay2;      /* samples written to lower between index read and switch */
    uint32_t fourth_start;/* corrected ring start index for the fourth bank */
    unsigned fourth_n;    /* valid samples in the fourth bank */
    unsigned delay3;      /* samples written to third between index read and switch */
    unsigned max_rssi;    /* peak PHY RSSI status byte seen while capturing */
    unsigned rate_hz;     /* capture sample rate (16 or 8 MS/s) */
    bool aborted;         /* capture stopped early because the channel fell quiet */
};

static void zb_ring2_decode(const struct zb_ring2_info *info, bool show_bad,
                            zb_onchip_emit_t emit, void *user);
#define ZB_RING_SENTINEL 0xa5c33c5au
#define ZB_RING_PAIRS 16384u
#define ZB_RING_MASK (ZB_RING_PAIRS - 1u)
/* The fourth bank is the reserved 32 KiB at 0x3fcd0000..0x3fcd8000. Its
 * segment starts near ring index 512..640 and captures ~7000 samples, so
 * start + length stays below 8192 words and never reaches the heap, ROM stack
 * (0x3fcdc710) or ROM/WiFi globals (0x3fcdf830). */
#define ZB_RING4_WORDS 8192u
#define ZB_RING4_WANT 7000u
#define ZB_RING4_START_LO 512u
#define ZB_RING4_START_HI 640u
/* Compact window: switch to the second bank just after the first ring wrap,
 * giving a ~2.55 ms window that starts almost immediately while keeping the
 * capture duty cycle near 100%. Fits frames up to a 73-byte PSDU (incl FCS). */
#define ZB_RINGC_K_LO 8u
#define ZB_RINGC_K_HI 128u
#define ZB_RINGC_END 8080u
/* Ring-index window for the upper->lower switch. Starting the lower bank
 * here makes the third-bank run to the fourth-bank window about 12.4k..13.3k
 * samples, so the total window is >= ~51.8k samples without wrapping. */
#define ZB_RING3_ALIGN_LO 4000u
#define ZB_RING3_ALIGN_HI 4600u
/* Sentinel window needed to locate the lower->third switch delay. With the
 * upper->lower alignment above, k2 is always around 3616..4471, so marking
 * 3584..4608 in the third bank covers every k2..k2+255. Marking only this
 * small window keeps the per-capture dead time short. */
#define ZB_RING3_MARK_LO 3584u
#define ZB_RING3_MARK_HI 4608u

/* Four-bank contiguous capture: the C3 ring engine runs on the upper 64 KiB
 * half of the reserved RF block for >one ring period (1.024 ms at 16 MS/s),
 * then the SRAM half-select bit moves the writer to the lower half of that
 * block, then the block-select moves it to the lower half of the next 128 KiB
 * D/IRAM block (0x3fcc0000), and finally to the reserved 32 KiB fourth bank
 * at 0x3fcd0000, always continuing the ring index. Stitching the four banks
 * gives a gapless >3.2 ms window, enough for a full 90-byte Transport Key
 * frame (49152 samples at 16 MS/s). The engine is always stopped and the SRAM
 * owner restored before returning. */
static bool zb_ring2_capture_impl(struct zb_ring2_info *info, bool prepare, bool compact)
{
    if (prepare) {
        prepare_rx();
        if (!gain_applied) {
            reply("ERR gain\n");
            return false;
        }
    }
    rx_filter_apply();
    const uint32_t ctrl = 0x00024000u | (1u << 16); /* circular, 16 MS/s */
    uint32_t owner, k = 0, k2 = 0, k3 = 0, e = 0;
    uint32_t t0;
    unsigned rssi_max = 0;

    bool ok = true;
    taskENTER_CRITICAL(&capture_mux);
    owner = REG_READ(SRAM_OWNER_REG);
    /* Mark only the small windows where each bank's first sample can land so
     * the exact first sample written after each switch can be located despite
     * the CPU/MMIO race. The fourth bank only uses its reserved 32 KiB. */
    volatile uint32_t *lower_mark = (volatile uint32_t *)0x3fca0000u;
    volatile uint32_t *third_mark = (volatile uint32_t *)0x3fcc0000u;
    volatile uint32_t *fourth_mark = (volatile uint32_t *)0x3fcd0000u;
    if (compact) {
        for (unsigned j = 0; j < 1024u; j++) {
            lower_mark[j] = ZB_RING_SENTINEL;
            third_mark[j] = ZB_RING_SENTINEL;
        }
        for (unsigned j = 15600u; j < ZB_RING_PAIRS; j++) {
            third_mark[j] = ZB_RING_SENTINEL;
        }
        for (unsigned j = ZB_RING4_START_LO; j < 1024u; j++) {
            fourth_mark[j] = ZB_RING_SENTINEL;
        }
    } else {
        for (unsigned j = ZB_RING3_ALIGN_LO; j <= ZB_RING3_ALIGN_HI + 256u; j++) {
            lower_mark[j & ZB_RING_MASK] = ZB_RING_SENTINEL;
        }
        for (unsigned j = ZB_RING3_MARK_LO; j < ZB_RING3_MARK_HI; j++) {
            third_mark[j & ZB_RING_MASK] = ZB_RING_SENTINEL;
        }
        for (unsigned j = ZB_RING4_START_LO; j <= ZB_RING4_START_HI + 256u; j++) {
            fourth_mark[j & ZB_RING_MASK] = ZB_RING_SENTINEL;
        }
    }
    __asm__ volatile("fence rw,rw" ::: "memory");
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(0x60033d90, 0x000c2040u);
    REG_WRITE(0x60033d5c, ctrl | (1u << 18));
    REG_WRITE(0x60033d5c, ctrl);
    /* Start on the upper half (owner bit3=1). */
    REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u | 8u);
    __asm__ volatile("fence rw,rw" ::: "memory");
    REG_WRITE(0x60033d5c, ctrl | 0x80000000u);
    if (compact) {
        /* Reach the end of the first ring pass, then switch just after wrap. */
        t0 = esp_cpu_get_cycle_count();
        while (esp_cpu_get_cycle_count() - t0 < 150000u) {
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
        }
        t0 = esp_cpu_get_cycle_count();
        do {
            k = REG_READ(0x60033d60) & 0x3fffu;
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
        } while ((k < ZB_RINGC_K_LO || k > ZB_RINGC_K_HI) &&
                 esp_cpu_get_cycle_count() - t0 < 400000u);
        if (k < ZB_RINGC_K_LO || k > ZB_RINGC_K_HI) ok = false;
    } else {
        /* Let the ring wrap once so the whole upper half is valid: 1.125 ms. */
        t0 = esp_cpu_get_cycle_count();
        while (esp_cpu_get_cycle_count() - t0 < 180000u) {
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
        }
        /* Wait for the ring index to reach the alignment window before switching
         * to the lower bank. The upper half keeps wrapping meanwhile and stays
         * fully valid as the preceding 16384 samples. */
        t0 = esp_cpu_get_cycle_count();
        do {
            k = REG_READ(0x60033d60) & 0x3fffu;
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
        } while ((k < ZB_RING3_ALIGN_LO || k > ZB_RING3_ALIGN_HI) &&
                 esp_cpu_get_cycle_count() - t0 < 400000u);
        if (k < ZB_RING3_ALIGN_LO || k > ZB_RING3_ALIGN_HI) ok = false;
    }

    if (ok) {
        /* Move the writer to the lower half (bit3=0); ring index continues. */
        REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u);
        __asm__ volatile("fence rw,rw" ::: "memory");
        /* Capture about 16000 samples into the lower half. */
        const uint32_t want = 16000u;
        t0 = esp_cpu_get_cycle_count();
        do {
            e = REG_READ(0x60033d60) & 0x3fffu;
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
        } while (((e - k) & 0x3fffu) < want && esp_cpu_get_cycle_count() - t0 < 480000u);
        k2 = REG_READ(0x60033d60) & 0x3fffu;
        if (((e - k) & 0x3fffu) < want) ok = false;
    }
    if (ok) {
        /* Move the writer to the third bank (block 2 lower half: bit2=1,
         * bit3=0). While owned, the CPU must not touch block 2 (no heap/ROM
         * calls). */
        REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 4u);
        __asm__ volatile("fence rw,rw" ::: "memory");
        /* Run in the third bank until the ring index reaches the safe fourth
         * bank window. With the upper alignment this is ~12.4k..13.3k
         * samples, safely below one ring period. */
        t0 = esp_cpu_get_cycle_count();
        do {
            k3 = REG_READ(0x60033d60) & 0x3fffu;
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
        } while ((k3 < ZB_RING4_START_LO || k3 > ZB_RING4_START_HI) &&
                 esp_cpu_get_cycle_count() - t0 < 160000u);
        if (k3 < ZB_RING4_START_LO || k3 > ZB_RING4_START_HI) ok = false;
    }
    if (ok) {
        /* Move the writer to the fourth bank (block 2 upper half: bit2=1,
         * bit3=1), the reserved 32 KiB at 0x3fcd0000..0x3fcd8000. */
        REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 4u | 8u);
        __asm__ volatile("fence rw,rw" ::: "memory");
        /* Capture the safe fourth-bank portion: full mode ~7000 samples;
         * compact mode runs to ring index 8080, still below the 8192-word
         * reserved area and adding ~180 samples to the window. */
        t0 = esp_cpu_get_cycle_count();
        if (compact) {
            do {
                e = REG_READ(0x60033d60) & 0x3fffu;
                unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
                if (r > rssi_max) rssi_max = r;
            } while (e < ZB_RINGC_END && esp_cpu_get_cycle_count() - t0 < 480000u);
            e = REG_READ(0x60033d60) & 0x3fffu;
            if (e < ZB_RINGC_END || e >= ZB_RING4_WORDS) ok = false;
        } else {
            do {
                e = REG_READ(0x60033d60) & 0x3fffu;
                unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
                if (r > rssi_max) rssi_max = r;
            } while (((e - k3) & 0x3fffu) < ZB_RING4_WANT &&
                     esp_cpu_get_cycle_count() - t0 < 480000u);
            e = REG_READ(0x60033d60) & 0x3fffu;
            if (((e - k3) & 0x3fffu) < ZB_RING4_WANT) ok = false;
        }
    }
    REG_WRITE(0x60033d5c, ctrl);
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(SRAM_OWNER_REG, owner);
    __asm__ volatile("fence rw,rw" ::: "memory");
    taskEXIT_CRITICAL(&capture_mux);
    rx_filter_restore();
    zback_tab_valid = false;
    if (!ok) {
        reply("ERR ring_timeout\n");
        return false;
    }

    /* Locate the first word overwritten after each owner switch. Between
     * reading RING_INDEX and the SRAM owner write taking effect the engine
     * advances an unknown small number of samples (delay) that land at the
     * end of the previous bank instead. */
    const uint32_t *lower = (const uint32_t *)0x3fca0000u;
    const uint32_t *third = (const uint32_t *)0x3fcc0000u;
    const uint32_t *fourth = (const uint32_t *)0x3fcd0000u;
    unsigned delay = 0;
    while (delay < 256u && lower[(k + delay) & ZB_RING_MASK] == ZB_RING_SENTINEL) delay++;
    if (delay >= 256u) {
        reply("ERR ring_index\n");
        return false;
    }
    unsigned delay2 = 0;
    while (delay2 < 256u && third[(k2 + delay2) & ZB_RING_MASK] == ZB_RING_SENTINEL) delay2++;
    if (delay2 >= 256u) {
        reply("ERR ring_index2\n");
        return false;
    }
    unsigned delay3 = 0;
    while (delay3 < 256u && (k3 + delay3) < ZB_RING4_WORDS &&
           fourth[(k3 + delay3) & ZB_RING_MASK] == ZB_RING_SENTINEL) {
        delay3++;
    }
    if (delay3 >= 256u || (k3 + delay3) >= ZB_RING4_WORDS) {
        reply("ERR ring_index3\n");
        return false;
    }
    uint32_t start1 = (k + delay) & ZB_RING_MASK;
    uint32_t start2 = (k2 + delay2) & ZB_RING_MASK;
    uint32_t start3 = (k3 + delay3) & ZB_RING_MASK;
    unsigned lower_n = (start2 - start1) & ZB_RING_MASK;
    unsigned third_n = (start3 - start2) & ZB_RING_MASK;
    unsigned fourth_n = (e - start3) & ZB_RING_MASK;
    if (lower_n == 0u || lower_n >= ZB_RING_PAIRS ||
        third_n == 0u || third_n >= ZB_RING_PAIRS ||
        fourth_n == 0u || fourth_n > ZB_RING4_WORDS ||
        start3 >= ZB_RING4_WORDS || start3 + fourth_n > ZB_RING4_WORDS) {
        reply("ERR ring_index\n");
        return false;
    }
    info->k = start1;
    info->e = e;
    info->delay = delay;
    info->lower_n = lower_n;
    info->third_start = start2;
    info->third_n = third_n;
    info->delay2 = delay2;
    info->fourth_start = start3;
    info->fourth_n = fourth_n;
    info->delay3 = delay3;
    info->max_rssi = rssi_max;
    info->rate_hz = 16000000u;
    return true;
}

static bool zb_ring2_capture(struct zb_ring2_info *info)
{
    return zb_ring2_capture_impl(info, true, false);
}

static bool zb_ring2_capture_fast(struct zb_ring2_info *info)
{
    return zb_ring2_capture_impl(info, false, false);
}

static bool zb_ring2_capture_compact(struct zb_ring2_info *info)
{
    return zb_ring2_capture_impl(info, true, true);
}

/* Pre-mark the windows where the first sample of the second/third/fourth
 * triggered-capture banks can land, so owner-switch delays are measurable. */
static void zb_ring_mark_triggered_sentinels(void)
{
    volatile uint32_t *lower = (volatile uint32_t *)0x3fca0000u;
    volatile uint32_t *third = (volatile uint32_t *)0x3fcc0000u;
    volatile uint32_t *fourth = (volatile uint32_t *)0x3fcd0000u;
    for (unsigned j = 0; j < 768u; j++) {
        lower[j] = ZB_RING_SENTINEL;
    }
    for (unsigned j = 0; j < 512u; j++) {
        third[j] = ZB_RING_SENTINEL;
        fourth[j] = ZB_RING_SENTINEL;
    }
    __asm__ volatile("fence rw,rw" ::: "memory");
}

/* Four-bank ring capture started directly by an energy detect.  Unlike the
 * periodic capture above, the first switch happens just after the first ring
 * wrap (ring index 384..512), the second switch just after the next wrap
 * (~index 128), and the third when the index reaches 0 again.  That yields a
 * ~3.55 ms window starting within tens of microseconds of the trigger, enough
 * for stock 90-byte Transport Key frames.  The caller has marked the sentinel
 * windows and configured RX/filter. */
static bool zb_ring2_capture_triggered_rate(struct zb_ring2_info *info, unsigned rate_hz,
                                             unsigned abort_low_thr,
                                             uint32_t abort_low_cycles)
{
    /* The C3 dump engine only supports 80/40/16 MS/s; adding bit 15 to the
     * 16 MS/s bit does not halve the rate and corrupts ring captures. */
    (void)rate_hz;
    const uint32_t ctrl = 0x00024000u | (1u << 16); /* circular, 16 MS/s */
    uint32_t owner, k = 0, k2 = 0, k3 = 0, e = 0;
    uint32_t t0;
    unsigned rssi_max = 0;
    bool ok = true;
    bool aborted = false;
    bool low_active = false;
    uint32_t low_start = 0;
    uint32_t capture_start_cyc = 0;
    info->aborted = false;

    /* If abort_low_thr is non-zero, stop the capture as soon as the channel
     * has stayed below that threshold for abort_low_cycles.  ZBTXRX uses
     * this to abort a capture triggered by a short MAC ACK (after ~0.35 ms
     * of energy) so it can re-arm in time to catch a queued key frame that
     * follows later, without wasting the whole 3.55 ms window on the ACK.
     * Only check during the first 1.5 ms: a real long frame keeps RSSI high
     * for that whole span, while its quiet tail after the frame ends must
     * not abort an otherwise complete capture. */
#define ZB_RING_ABORT_CHECK(r) do { \
        if (abort_low_thr && \
            (uint32_t)(esp_cpu_get_cycle_count() - capture_start_cyc) < 240000u) { \
            if ((r) < abort_low_thr) { \
                if (!low_active) { \
                    low_active = true; \
                    low_start = esp_cpu_get_cycle_count(); \
                } else if ((uint32_t)(esp_cpu_get_cycle_count() - low_start) >= abort_low_cycles) { \
                    aborted = true; \
                    goto capture_done; \
                } \
            } else { \
                low_active = false; \
            } \
        } \
    } while (0)

    taskENTER_CRITICAL(&capture_mux);
    owner = REG_READ(SRAM_OWNER_REG);
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(0x60033d90, 0x000c2040u);
    REG_WRITE(0x60033d5c, ctrl | (1u << 18));
    REG_WRITE(0x60033d5c, ctrl);
    REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u | 8u);
    __asm__ volatile("fence rw,rw" ::: "memory");
    REG_WRITE(0x60033d5c, ctrl | 0x80000000u);
    capture_start_cyc = esp_cpu_get_cycle_count();

    /* First switch: after one full ring pass, ring index 384..512. */
    t0 = esp_cpu_get_cycle_count();
    while (esp_cpu_get_cycle_count() - t0 < 150000u) {
        unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
        if (r > rssi_max) rssi_max = r;
        ZB_RING_ABORT_CHECK(r);
    }
    t0 = esp_cpu_get_cycle_count();
    do {
        k = REG_READ(0x60033d60) & 0x3fffu;
        unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
        if (r > rssi_max) rssi_max = r;
        ZB_RING_ABORT_CHECK(r);
    } while ((k < 384u || k > 512u) && esp_cpu_get_cycle_count() - t0 < 400000u);
    if (k < 384u || k > 512u) ok = false;

    if (ok) {
        /* Second bank (block 1 lower). */
        REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u);
        __asm__ volatile("fence rw,rw" ::: "memory");
        uint32_t want = 16384u + 128u - k;
        t0 = esp_cpu_get_cycle_count();
        do {
            e = REG_READ(0x60033d60) & 0x3fffu;
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
            ZB_RING_ABORT_CHECK(r);
        } while (((e - k) & 0x3fffu) < want &&
                 esp_cpu_get_cycle_count() - t0 < 600000u);
        k2 = REG_READ(0x60033d60) & 0x3fffu;
        if (((e - k) & 0x3fffu) < want) ok = false;
    }
    if (ok) {
        /* Third bank (block 2 lower): run a full ring pass and stop at index 0. */
        REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 4u);
        __asm__ volatile("fence rw,rw" ::: "memory");
        t0 = esp_cpu_get_cycle_count();
        while (esp_cpu_get_cycle_count() - t0 < 150000u) {
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
            ZB_RING_ABORT_CHECK(r);
        }
        t0 = esp_cpu_get_cycle_count();
        do {
            k3 = REG_READ(0x60033d60) & 0x3fffu;
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
            ZB_RING_ABORT_CHECK(r);
        } while (k3 > 64u && esp_cpu_get_cycle_count() - t0 < 600000u);
        if (k3 > 64u) ok = false;
    }
    if (ok) {
        /* Fourth bank (block 2 upper reserved 32 KiB): safe indices 0..8191. */
        REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 4u | 8u);
        __asm__ volatile("fence rw,rw" ::: "memory");
        t0 = esp_cpu_get_cycle_count();
        do {
            e = REG_READ(0x60033d60) & 0x3fffu;
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r > rssi_max) rssi_max = r;
            ZB_RING_ABORT_CHECK(r);
        } while (e < 7900u && esp_cpu_get_cycle_count() - t0 < 480000u);
        e = REG_READ(0x60033d60) & 0x3fffu;
        if (e < 7900u || e >= ZB_RING4_WORDS) ok = false;
    }
capture_done:
#undef ZB_RING_ABORT_CHECK
    REG_WRITE(0x60033d5c, ctrl);
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(SRAM_OWNER_REG, owner);
    __asm__ volatile("fence rw,rw" ::: "memory");
    taskEXIT_CRITICAL(&capture_mux);
    zback_tab_valid = false;
    if (aborted) {
        info->aborted = true;
        info->max_rssi = rssi_max;
        info->rate_hz = 16000000u;
        return true;
    }
    if (!ok) {
        reply("ERR ring_timeout\n");
        return false;
    }

    const volatile uint32_t *lower = (const volatile uint32_t *)0x3fca0000u;
    const volatile uint32_t *third = (const volatile uint32_t *)0x3fcc0000u;
    const volatile uint32_t *fourth = (const volatile uint32_t *)0x3fcd0000u;
    unsigned delay = 0;
    while (delay < 256u && lower[(k + delay) & ZB_RING_MASK] == ZB_RING_SENTINEL) delay++;
    unsigned delay2 = 0;
    while (delay2 < 256u && third[(k2 + delay2) & ZB_RING_MASK] == ZB_RING_SENTINEL) delay2++;
    unsigned delay3 = 0;
    while (delay3 < 256u && fourth[(k3 + delay3) & ZB_RING_MASK] == ZB_RING_SENTINEL) delay3++;
    if (delay >= 256u || delay2 >= 256u || delay3 >= 256u || (k3 + delay3) >= ZB_RING4_WORDS) {
        reply("ERR ring_index\n");
        return false;
    }
    uint32_t start1 = (k + delay) & ZB_RING_MASK;
    uint32_t start2 = (k2 + delay2) & ZB_RING_MASK;
    uint32_t start3 = (k3 + delay3) & ZB_RING_MASK;
    unsigned lower_n = (start2 - start1) & ZB_RING_MASK;
    unsigned third_n = (start3 - start2) & ZB_RING_MASK;
    unsigned fourth_n = (e - start3) & ZB_RING_MASK;
    if (lower_n == 0u || lower_n >= ZB_RING_PAIRS ||
        third_n == 0u || third_n >= ZB_RING_PAIRS ||
        fourth_n == 0u || start3 + fourth_n > ZB_RING4_WORDS) {
        reply("ERR ring_index\n");
        return false;
    }
    info->k = start1;
    info->e = e;
    info->delay = delay;
    info->lower_n = lower_n;
    info->third_start = start2;
    info->third_n = third_n;
    info->delay2 = delay2;
    info->fourth_start = start3;
    info->fourth_n = fourth_n;
    info->delay3 = delay3;
    info->max_rssi = rssi_max;
    info->rate_hz = 16000000u;
    return true;
}

static bool zb_ring2_capture_triggered(struct zb_ring2_info *info)
{
    return zb_ring2_capture_triggered_rate(info, 16000000u, 0u, 0u);
}

static bool zb_ring2_capture_triggered_abort(struct zb_ring2_info *info,
                                             unsigned low_thr, uint32_t low_cycles)
{
    return zb_ring2_capture_triggered_rate(info, 16000000u, low_thr, low_cycles);
}

/* ZBTRIG <ms> [thr] [show_bad]: energy-triggered four-bank ring sniffer. */
static bool zb_trig_command(char *line)
{
    unsigned ms, thr = 15u, show_bad = 0;
    char extra;
    if (strcmp(line, "ZBTRIG") && strncmp(line, "ZBTRIG ", 7)) return false;
    if (sscanf(line, "ZBTRIG %u %u %u %c", &ms, &thr, &show_bad, &extra) < 1 ||
        ms < 1u || ms > 10000u || thr < 1u || thr > 255u) {
        reply("ERR args\n");
        return true;
    }
    prepare_rx();
    if (!gain_applied) {
        reply("ERR gain\n");
        return true;
    }
    rx_filter_apply();
    zb_ring_mark_triggered_sentinels();
    reply("ZBTRIG RDY\n");
    uint32_t start = esp_cpu_get_cycle_count();
    uint32_t dur = ms * 160000u;
    unsigned triggers = 0;
    bool stop = false;
    unsigned poll_guard = 0;
    while (!stop && (uint32_t)(esp_cpu_get_cycle_count() - start) < dur) {
        bool hit = false;
        unsigned good = 0;
        while ((uint32_t)(esp_cpu_get_cycle_count() - start) < dur) {
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r >= thr) {
                if (++good >= 4u) {
                    hit = true;
                    break;
                }
            } else {
                good = 0;
            }
            if ((++poll_guard & 255u) == 0u && burst_serial_stop_requested()) {
                stop = true;
                break;
            }
        }
        if (!hit || stop) break;
        triggers++;
        struct zb_ring2_info info;
        if (!zb_ring2_capture_triggered(&info)) {
            rx_filter_restore();
            return true;
        }
        zb_ring2_decode(&info, show_bad != 0, zb_emit_line, NULL);
        /* Wait for the frame/burst energy to fall before re-arming. */
        uint32_t t0 = esp_cpu_get_cycle_count();
        unsigned low = 0;
        unsigned wguard = 0;
        while ((uint32_t)(esp_cpu_get_cycle_count() - t0) < 480000u) {
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r < thr) {
                if (++low >= 4u) break;
            } else {
                low = 0;
            }
            if ((++wguard & 255u) == 0u && burst_serial_stop_requested()) {
                stop = true;
                break;
            }
        }
        zb_ring_mark_triggered_sentinels();
    }
    rx_filter_restore();
    char answer[128];
    snprintf(answer, sizeof(answer), "ZBTRIG ms=%u trig=%u thr=%u\n", ms, triggers, thr);
    reply(answer);
    return true;
}

static inline unsigned zb_raw_d2(uint32_t a, uint32_t b) {
    int di = (int)(a & 0x3ffu) - (int)(b & 0x3ffu);
    int dq = (int)((a >> 10) & 0x3ffu) - (int)((b >> 10) & 0x3ffu);
    return (unsigned)(di * di + dq * dq);
}

static const uint32_t *const zb_ring_words[4] = {
    (const uint32_t *)0x3fcb0000u, /* upper: preceding 16384 samples */
    (const uint32_t *)0x3fca0000u, /* lower: samples until switch 2 */
    (const uint32_t *)0x3fcc0000u, /* third: samples until switch 3 */
    (const uint32_t *)0x3fcd0000u, /* fourth: remaining samples */
};

static void zb_ring_segments(const struct zb_ring2_info *info, const uint32_t **words,
                             unsigned *starts, unsigned *lens, unsigned *masks) {
    for (unsigned s = 0; s < 4u; s++) {
        words[s] = zb_ring_words[s];
        masks[s] = ZB_RING_MASK;
    }
    starts[0] = info->k; starts[1] = info->k;
    starts[2] = info->third_start; starts[3] = info->fourth_start;
    lens[0] = ZB_RING_PAIRS; lens[1] = info->lower_n;
    lens[2] = info->third_n; lens[3] = info->fourth_n;
}

static void zb_ring2_decode(const struct zb_ring2_info *info, bool show_bad,
                            zb_onchip_emit_t emit, void *user) {
    const uint32_t *words[4];
    unsigned starts[4], lens[4], masks[4];
    zb_ring_segments(info, words, starts, lens, masks);
    unsigned rate_hz = info->rate_hz ? info->rate_hz : 16000000u;
    zb_onchip_decode_segments(words, starts, lens, masks, 4, rate_hz, show_bad, emit, user);
}

struct zb_ring_hdr_ctx {
    bool got;
    uint8_t len;
    uint8_t min_len;
};

static bool zb_ring_hdr_decide(const struct zb_onchip_hdr *h, void *user) {
    struct zb_ring_hdr_ctx *ctx = user;
    if (h->have == 0u) {
        return false;
    }
    if (h->len < ctx->min_len) {
        /* Ignore short frames such as the parent's MAC ACK and keep
         * scanning for the longer queued frame behind it. */
        return false;
    }
    ctx->got = true;
    ctx->len = h->len;
    return true;
}

static bool zb_ring2_decode_header(const struct zb_ring2_info *info, unsigned max_out,
                                   unsigned min_len, unsigned *len_out) {
    const uint32_t *words[4];
    unsigned starts[4], lens[4], masks[4];
    zb_ring_segments(info, words, starts, lens, masks);
    struct zb_ring_hdr_ctx ctx = {0};
    ctx.min_len = (uint8_t)(min_len > 255u ? 255u : min_len);
    struct zb_onchip_hdr hdr;
    bool ok = zb_onchip_decode_header_segments(words, starts, lens, masks, 4,
                                               info->rate_hz ? info->rate_hz : 16000000u,
                                               max_out, zb_ring_hdr_decide, &ctx, &hdr);
    if (ok && ctx.got) {
        *len_out = ctx.len;
        return true;
    }
    return false;
}

/* ---- Alternating decimated capture ----------------------------------------
 * The C3 ring engine owns a whole 128 KiB SRAM block while writing (the CPU
 * loses access to both 64 KiB halves of that block), so live decimation
 * cannot read the bank the engine is writing.  It can, however, read the
 * other block.  Alternate the writer between block 1 upper (0x3fcb0000) and
 * block 2 lower (0x3fcc0000); while the engine fills one raw bank, the CPU
 * decimates the previously filled raw bank in the other block into that
 * block's output half.  Each 1.024 ms raw phase yields 4096 4 MS/s complex
 * samples (16 KiB); block 1 lower holds four slots and the reserved 32 KiB
 * of block 2 upper holds two more, for six phases (~6.1 ms) of contiguous
 * 4 MS/s IQ.  A small normal-DRAM buffer carries the few raw samples around
 * each owner switch whose exact boundary is only known after the next bank
 * is released.  Owner switches are scheduled ~60 samples before a full ring
 * wrap so the engine never overwrites the start of a phase. */
#define ZB_ALT_D 16000u
#define ZB_ALT_PENDING 256u
#define ZB_ALT_SLOT_SAMPLES 4096u
#define ZB_ALT_PHASES 6u
#define ZB_ALT_MAX_SEG 6u
#define ZB_ALT_MARK_PRE 128u
#define ZB_ALT_MARK_POST 384u
#define ZB_ALT_DELAY_MAX 256u
static uint32_t zb_alt_pending[ZB_ALT_PENDING];

struct zb_alt_info {
    const int16_t *seg[ZB_ALT_MAX_SEG];
    unsigned seg_n[ZB_ALT_MAX_SEG];
    unsigned nseg;
    unsigned total_samples;
    unsigned delay[7];      /* switch-in delay for raw phases 2..6 */
    unsigned raw_len[ZB_ALT_PHASES];
    unsigned max_rssi;
    uint32_t max_dec_cyc;
    uint32_t total_cyc;
    bool overflow;
    bool ok;
};

struct zb_alt_stream {
    uint32_t carry[3];
    unsigned carry_n;
    int16_t *out;
    unsigned out_cap;
    unsigned out_n;
    bool overflow;
};

static IRAM_ATTR inline void zb_alt_emit4_raw(int16_t *d, uint32_t w0, uint32_t w1,
                                               uint32_t w2, uint32_t w3) {
    int sum_i = (int)(((w0 & 0x3ffu) + (w1 & 0x3ffu) + (w2 & 0x3ffu) + (w3 & 0x3ffu)) -
                      2048u);
    int sum_q = 2048 - (int)((((w0 >> 10) & 0x3ffu) + ((w1 >> 10) & 0x3ffu) +
                              ((w2 >> 10) & 0x3ffu) + ((w3 >> 10) & 0x3ffu)));
    d[0] = (int16_t)sum_i;
    d[1] = (int16_t)sum_q;
}

static IRAM_ATTR inline void zb_alt_emit4(struct zb_alt_stream *st, uint32_t w0, uint32_t w1,
                                          uint32_t w2, uint32_t w3) {
    if (st->out_n < st->out_cap) {
        zb_alt_emit4_raw(st->out + 2u * st->out_n, w0, w1, w2, w3);
        st->out_n++;
    } else {
        st->overflow = true;
    }
}

static IRAM_ATTR void zb_alt_push_linear(struct zb_alt_stream *st, const uint32_t *words,
                                         unsigned len) {
    unsigned i = 0;
    while (st->carry_n && st->carry_n < 4u && i < len) {
        st->carry[st->carry_n++] = words[i++];
    }
    if (st->carry_n == 4u) {
        zb_alt_emit4(st, st->carry[0], st->carry[1], st->carry[2], st->carry[3]);
        st->carry_n = 0;
    }
    while (i + 4u <= len) {
        zb_alt_emit4(st, words[i], words[i + 1u], words[i + 2u], words[i + 3u]);
        i += 4u;
    }
    while (i < len) {
        st->carry[st->carry_n++] = words[i++];
    }
}

static IRAM_ATTR void zb_alt_push_bank(struct zb_alt_stream *st, const uint32_t *bank,
                                       uint32_t start, unsigned len) {
    uint32_t pos = start & ZB_RING_MASK;
    while (st->carry_n && st->carry_n < 4u && len) {
        st->carry[st->carry_n++] = bank[pos];
        pos = (pos + 1u) & ZB_RING_MASK;
        len--;
    }
    if (st->carry_n == 4u) {
        zb_alt_emit4(st, st->carry[0], st->carry[1], st->carry[2], st->carry[3]);
        st->carry_n = 0;
    }
    while (len >= 4u) {
        uint32_t avail = ZB_RING_PAIRS - pos;
        if (avail < 4u) {
            uint32_t w0 = bank[pos];
            uint32_t w1 = bank[(pos + 1u) & ZB_RING_MASK];
            uint32_t w2 = bank[(pos + 2u) & ZB_RING_MASK];
            uint32_t w3 = bank[(pos + 3u) & ZB_RING_MASK];
            zb_alt_emit4(st, w0, w1, w2, w3);
            pos = (pos + 4u) & ZB_RING_MASK;
            len -= 4u;
            continue;
        }
        unsigned groups = len >> 2;
        unsigned max_groups = avail >> 2;
        if (groups > max_groups) groups = max_groups;
        unsigned room = st->out_cap > st->out_n ? st->out_cap - st->out_n : 0u;
        if (groups > room) {
            groups = room;
            st->overflow = true;
        }
        if (groups == 0u) {
            /* Out of output space: consume input so carry stays consistent. */
            len = 0;
            break;
        }
        const uint32_t *src = &bank[pos];
        int16_t *dst = st->out + 2u * st->out_n;
        for (unsigned g = 0; g < groups; g++) {
            uint32_t w0 = src[0], w1 = src[1], w2 = src[2], w3 = src[3];
            src += 4;
            zb_alt_emit4_raw(dst, w0, w1, w2, w3);
            dst += 2;
        }
        st->out_n += groups;
        unsigned used = groups << 2;
        pos = (pos + used) & ZB_RING_MASK;
        len -= used;
        if (st->out_n >= st->out_cap) {
            st->overflow = true;
            len = 0;
            break;
        }
    }
    while (len) {
        st->carry[st->carry_n++] = bank[pos];
        pos = (pos + 1u) & ZB_RING_MASK;
        len--;
    }
}

static IRAM_ATTR void zb_alt_mark_bank(volatile uint32_t *bank, uint32_t center) {
    for (int j = -(int)ZB_ALT_MARK_PRE; j < (int)ZB_ALT_MARK_POST; j++) {
        bank[((int)center + j) & (int)ZB_RING_MASK] = ZB_RING_SENTINEL;
    }
    __asm__ volatile("fence rw,rw" ::: "memory");
}

static IRAM_ATTR unsigned zb_alt_find_delay(const volatile uint32_t *bank, uint32_t pre) {
    unsigned d = 0;
    while (d < ZB_ALT_DELAY_MAX && bank[(pre + d) & ZB_RING_MASK] == ZB_RING_SENTINEL) d++;
    return d;
}

static IRAM_ATTR uint32_t zb_alt_wait_switch(uint32_t idx_base, unsigned D) {
    uint32_t idx;
    for (;;) {
        idx = REG_READ(0x60033d60) & ZB_RING_MASK;
        if (((idx - idx_base) & ZB_RING_MASK) >= D) break;
    }
    return idx;
}

static bool zb_alt_capture_impl(struct zb_alt_info *info, bool prepare) {
    memset(info, 0, sizeof(*info));
    if (prepare) {
        prepare_rx();
        if (!gain_applied) {
            reply("ERR gain\n");
            return false;
        }
        rx_filter_apply();
    }
    const uint32_t ctrl = 0x00024000u | (1u << 16); /* circular, 16 MS/s */
    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t owner_base = saved_owner & ~15u;
    volatile uint32_t *raw_bank[2] = {
        (volatile uint32_t *)0x3fcb0000u, /* odd phases: block 1 upper */
        (volatile uint32_t *)0x3fcc0000u, /* even phases: block 2 lower */
    };
    int16_t *out_slots[6] = {
        (int16_t *)0x3fca0000u, /* seg 0: block 1 lower slot 0 */
        (int16_t *)0x3fcd0000u, /* seg 1: block 2 upper slot 0 */
        (int16_t *)0x3fca4000u, /* seg 2: block 1 lower slot 1 */
        (int16_t *)0x3fcd4000u, /* seg 3: block 2 upper slot 1 */
        (int16_t *)0x3fca8000u, /* seg 4: block 1 lower slot 2 */
        (int16_t *)0x3fcac000u, /* seg 5: block 1 lower slot 3 */
    };
    struct zb_alt_stream st;
    memset(&st, 0, sizeof(st));
    uint32_t pre[8] = {0};
    unsigned rssi_max = 0;
    uint32_t t_start = esp_cpu_get_cycle_count();
    bool ok = true;

    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(0x60033d90, 0x000c2040u);
    REG_WRITE(0x60033d5c, ctrl | (1u << 18));
    REG_WRITE(0x60033d5c, ctrl);
    REG_WRITE(SRAM_OWNER_REG, owner_base | 2u | 8u);
    __asm__ volatile("fence rw,rw" ::: "memory");
    REG_WRITE(0x60033d5c, ctrl | 0x80000000u);
    uint32_t idx_base = 0; /* ring index resets to 0 when the engine starts */

    /* Raw phase 1 is already being written to block 1 upper.  Mark the next
     * target bank (block 2 lower) before its owner switch. */
    zb_alt_mark_bank(raw_bank[1], ZB_ALT_D & ZB_RING_MASK);
    pre[2] = zb_alt_wait_switch(idx_base, ZB_ALT_D);
    REG_WRITE(SRAM_OWNER_REG, owner_base | 4u);
    __asm__ volatile("fence rw,rw" ::: "memory");
    idx_base = REG_READ(0x60033d60) & ZB_RING_MASK;

    for (unsigned p = 2u; p <= 6u && ok; p++) {
        unsigned r = p - 1u; /* raw phase being processed: 1..5 */
        unsigned bi = (r - 1u) & 1u;
        volatile uint32_t *bank = raw_bank[bi];
        st.out = out_slots[r - 1u];
        st.out_cap = ZB_ALT_SLOT_SAMPLES;
        st.out_n = 0;
        uint32_t start_r;
        if (r == 1u) {
            start_r = 0;
        } else {
            unsigned d = zb_alt_find_delay(bank, pre[r]);
            info->delay[r] = d;
            if (d >= ZB_ALT_DELAY_MAX) {
                ok = false;
                break;
            }
            start_r = (pre[r] + d) & ZB_RING_MASK;
            zb_alt_push_linear(&st, zb_alt_pending, d);
        }
        uint32_t end_r = pre[r + 1u];
        unsigned len_r = (end_r - start_r) & ZB_RING_MASK;
        if (len_r == 0u || len_r >= ZB_RING_PAIRS) {
            ok = false;
            break;
        }
        info->raw_len[r - 1u] = len_r;
        uint32_t c0 = esp_cpu_get_cycle_count();
        zb_alt_push_bank(&st, (const uint32_t *)bank, start_r, len_r);
        uint32_t c1 = esp_cpu_get_cycle_count();
        if (c1 - c0 > info->max_dec_cyc) info->max_dec_cyc = c1 - c0;
        uint32_t tail_idx = pre[r + 1u];
        for (unsigned j = 0; j < ZB_ALT_PENDING; j++) {
            zb_alt_pending[j] = bank[(tail_idx + j) & ZB_RING_MASK];
        }
        info->seg[r - 1u] = out_slots[r - 1u];
        info->seg_n[r - 1u] = st.out_n;
        info->total_samples += st.out_n;
        if (st.overflow) info->overflow = true;

        if (p < 6u) {
            uint32_t expected = (idx_base + ZB_ALT_D) & ZB_RING_MASK;
            zb_alt_mark_bank(bank, expected);
            pre[r + 2u] = zb_alt_wait_switch(idx_base, ZB_ALT_D);
            uint32_t next_owner = owner_base | (bi == 0u ? (2u | 8u) : 4u);
            REG_WRITE(SRAM_OWNER_REG, next_owner);
            __asm__ volatile("fence rw,rw" ::: "memory");
            idx_base = REG_READ(0x60033d60) & ZB_RING_MASK;
        } else {
            pre[7] = zb_alt_wait_switch(idx_base, ZB_ALT_D);
            REG_WRITE(0x60033d5c, ctrl);
            REG_WRITE(0x60033d5c, 0);
            REG_WRITE(SRAM_OWNER_REG, saved_owner);
            __asm__ volatile("fence rw,rw" ::: "memory");
        }
        unsigned rnow = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
        if (rnow > rssi_max) rssi_max = rnow;
    }
    /* Always stop the engine and hand the SRAM blocks back, even on an error
     * path that broke out of the phase loop early. */
    REG_WRITE(0x60033d5c, ctrl);
    REG_WRITE(0x60033d5c, 0);
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    __asm__ volatile("fence rw,rw" ::: "memory");
    taskEXIT_CRITICAL(&capture_mux);
    zback_tab_valid = false;
    if (prepare) {
        rx_filter_restore();
    }
    if (!ok) {
        reply("ERR ring_timeout\n");
        return false;
    }

    /* Final raw phase 6 was in block 2 lower; the engine is stopped and the
     * owner restored, so block 2 is readable.  Its output goes to the last
     * block 1 lower slot. */
    {
        unsigned r = 6u;
        unsigned bi = (r - 1u) & 1u;
        volatile uint32_t *bank = raw_bank[bi];
        st.out = out_slots[5];
        st.out_cap = ZB_ALT_SLOT_SAMPLES;
        st.out_n = 0;
        unsigned d = zb_alt_find_delay(bank, pre[6]);
        info->delay[6] = d;
        if (d >= ZB_ALT_DELAY_MAX) {
            reply("ERR ring_index\n");
            return false;
        }
        uint32_t start_r = (pre[6] + d) & ZB_RING_MASK;
        zb_alt_push_linear(&st, zb_alt_pending, d);
        uint32_t end_r = pre[7];
        unsigned len_r = (end_r - start_r) & ZB_RING_MASK;
        if (len_r == 0u || len_r >= ZB_RING_PAIRS) {
            reply("ERR ring_index\n");
            return false;
        }
        info->raw_len[5] = len_r;
        uint32_t c0 = esp_cpu_get_cycle_count();
        zb_alt_push_bank(&st, (const uint32_t *)bank, start_r, len_r);
        uint32_t c1 = esp_cpu_get_cycle_count();
        if (c1 - c0 > info->max_dec_cyc) info->max_dec_cyc = c1 - c0;
        info->seg[5] = out_slots[5];
        info->seg_n[5] = st.out_n;
        info->total_samples += st.out_n;
        if (st.overflow) info->overflow = true;
    }
    info->nseg = ZB_ALT_MAX_SEG;
    info->max_rssi = rssi_max;
    info->total_cyc = esp_cpu_get_cycle_count() - t_start;
    info->ok = true;
    return true;
}

static bool zb_alt_capture(struct zb_alt_info *info, bool prepare) {
    return zb_alt_capture_impl(info, prepare);
}

static void zb_alt_decode(const struct zb_alt_info *info, bool show_bad,
                          zb_onchip_emit_t emit, void *user) {
    zb_onchip_decode_iq_segments(info->seg, info->seg_n, info->nseg, show_bad, emit, user);
}

static bool zb_alt_decode_header(const struct zb_alt_info *info, unsigned max_out,
                                 unsigned min_len, unsigned *len_out, unsigned *need_end_out) {
    struct zb_ring_hdr_ctx ctx = {0};
    ctx.min_len = (uint8_t)(min_len > 255u ? 255u : min_len);
    struct zb_onchip_hdr hdr;
    bool ok = zb_onchip_decode_header_iq_segments(info->seg, info->seg_n, info->nseg,
                                                  max_out, zb_ring_hdr_decide, &ctx, &hdr);
    if (ok && ctx.got) {
        *len_out = ctx.len;
        if (need_end_out) {
            int32_t fs = hdr.frame_start < 0 ? 0 : hdr.frame_start;
            *need_end_out = (unsigned)fs + (6u + ctx.len) * 128u;
        }
        return true;
    }
    return false;
}

/* ZBALTCAP [show_bad] [thr] [ms]: one alternating decimated capture (~6 ms)
 * decoded and printed with timing diagnostics.  If thr is given, wait up to
 * ms milliseconds for an RSSI trigger first. */
static bool zb_wait_rssi_high(unsigned thr, uint32_t start, uint32_t dur, bool *stop);
static unsigned zb_alt_energy_run(const struct zb_alt_info *info, unsigned d2_thr,
                                  unsigned *active_out, uint32_t *mean_out,
                                  uint32_t *peak_out, unsigned *last_end_out);
static bool zb_altcap_command(char *line) {
    unsigned show_bad = 0, thr = 0, ms = 100;
    char extra;
    if (strcmp(line, "ZBALTCAP") && strncmp(line, "ZBALTCAP ", 9)) return false;
    int got = sscanf(line, "ZBALTCAP %u %u %u %c", &show_bad, &thr, &ms, &extra);
    if (got > 3 || show_bad > 1u || thr > 255u || ms < 1u || ms > 1000u) {
        reply("ERR args\n");
        return true;
    }
    zb_onchip_init();
    zb_onchip_reset_stats();
    if (thr) {
        uint32_t start = esp_cpu_get_cycle_count();
        uint32_t dur = ms * 160000u;
        bool stop = false;
        if (!zb_wait_rssi_high(thr, start, dur, &stop) || stop) {
            reply("ERR no_trigger\n");
            return true;
        }
    }
    struct zb_alt_info info;
    if (!zb_alt_capture(&info, true)) return true;
    zb_alt_decode(&info, show_bad != 0, zb_emit_line, NULL);
    unsigned active = 0, last_end = 0;
    uint32_t mean_d2 = 0, peak_d2 = 0;
    unsigned run = zb_alt_energy_run(&info, 160000u, &active, &mean_d2, &peak_d2, &last_end);
    char answer[320];
    snprintf(answer, sizeof(answer),
             "ZBALTCAP samples=%u nseg=%u run=%u active=%u last_end=%u mean=%" PRIu32
             " peak=%" PRIu32 " dec_cyc=%" PRIu32 " total_cyc=%" PRIu32 " ovf=%u"
             " d2=%u d3=%u d4=%u d5=%u d6=%u raw1=%u raw2=%u raw6=%u rssi=%u\n",
             info.total_samples, info.nseg, run, active, last_end, mean_d2, peak_d2,
             info.max_dec_cyc, info.total_cyc, (unsigned)info.overflow,
             info.delay[2], info.delay[3], info.delay[4], info.delay[5], info.delay[6],
             info.raw_len[0], info.raw_len[1], info.raw_len[5], info.max_rssi);
    reply(answer);
    return true;
}

/* Cheap energy precheck on the decimated 4 MS/s IQ segments.  Uses 16 us
 * blocks (64 4 MS/s samples, sampled every 4th sample) and compares the mean
 * d2 of each block with d2_thr.  The d2 values are shifted right by 4 to
 * match the raw 10-bit scale used by zb_ring_energy_run and the ZBTXRX ed2
 * argument.  Measured on the C3 at amp350: idle noise block means are
 * ~67k..162k, a key frame is ~250k median, so ed2=160000 cleanly rejects
 * noise while keeping the whole frame active.  On the stock channel 11
 * network a real 47/53-byte frame at RSSI 55 measured mean ~189k with a
 * 111-block active run at 160k, while idle/interference captures stayed below
 * ~10 contiguous blocks.  Returns the longest contiguous active run and the
 * end sample of the last active block (for bounding header decode). */
static unsigned zb_alt_energy_run(const struct zb_alt_info *info, unsigned d2_thr,
                                  unsigned *active_out, uint32_t *mean_out,
                                  uint32_t *peak_out, unsigned *last_end_out) {
    unsigned run = 0, max_run = 0, active = 0;
    unsigned block_pos = 0;
    uint64_t block_sum = 0;
    unsigned stream_pos = 0, last_end = 0;
    uint64_t sum = 0;
    uint32_t count = 0, peak = 0;
    for (unsigned s = 0; s < info->nseg; s++) {
        const int16_t *iq = info->seg[s];
        unsigned n = info->seg_n[s];
        for (unsigned k = 0; k < n; k += 4u) {
            int i = iq[2u * k];
            int q = iq[2u * k + 1u];
            uint32_t d2 = (uint32_t)(i * i + q * q) >> 4;
            sum += d2;
            count++;
            if (d2 > peak) peak = d2;
            block_sum += d2;
            stream_pos += 4u;
            if (++block_pos >= 16u) {
                if ((block_sum >> 4) >= d2_thr) {
                    active++;
                    run++;
                    if (run > max_run) max_run = run;
                    last_end = stream_pos;
                } else {
                    run = 0;
                }
                block_pos = 0;
                block_sum = 0;
            }
        }
    }
    if (block_pos) {
        if ((block_sum / block_pos) >= d2_thr) {
            active++;
            run++;
            if (run > max_run) max_run = run;
            last_end = stream_pos;
        }
    }
    *active_out = active;
    if (mean_out) *mean_out = count ? (uint32_t)(sum / count) : 0;
    if (peak_out) *peak_out = peak;
    if (last_end_out) *last_end_out = last_end;
    return max_run;
}

/* Cheap raw-IQ energy precheck for a captured ring window. Samples every
 * 16th raw word and groups 16 sampled words into ~16 us blocks at 16 MS/s.
 * Returns the longest contiguous run of active blocks and the total active
 * blocks. Used to skip the expensive PHY decode for windows that only
 * contain a short ACK or noise burst. */
static unsigned zb_ring_energy_run(const struct zb_ring2_info *info, unsigned d2_thr,
                                   unsigned *active_out, uint32_t *mean_d2_out,
                                   uint32_t *peak_d2_out)
{
    static const uint32_t *const words[4] = {
        (const uint32_t *)0x3fcb0000u,
        (const uint32_t *)0x3fca0000u,
        (const uint32_t *)0x3fcc0000u,
        (const uint32_t *)0x3fcd0000u,
    };
    unsigned starts[4] = { info->k, info->k, info->third_start, info->fourth_start };
    unsigned lens[4] = { ZB_RING_PAIRS, info->lower_n, info->third_n, info->fourth_n };
    unsigned masks[4] = { ZB_RING_MASK, ZB_RING_MASK, ZB_RING_MASK, ZB_RING_MASK };
    unsigned run = 0, max_run = 0, active = 0;
    unsigned block_pos = 0, block_hi = 0;
    uint32_t sum_d2 = 0, count = 0, peak = 0;
    for (unsigned s = 0; s < 4u; s++) {
        const uint32_t *seg = words[s];
        unsigned start = starts[s], len = lens[s], mask = masks[s];
        for (unsigned t = 0; t < len; t += 16u) {
            uint32_t w = seg[(start + t) & mask];
            int di = (int)((w & 0x3ffu) ^ 0x200u) - 0x200;
            int dq = (int)(((w >> 10) & 0x3ffu) ^ 0x200u) - 0x200;
            uint32_t d2 = (uint32_t)(di * di + dq * dq);
            sum_d2 += d2;
            count++;
            if (d2 > peak) peak = d2;
            if (d2 >= d2_thr) block_hi++;
            if (++block_pos >= 16u) {
                if (block_hi >= 8u) {
                    active++;
                    run++;
                    if (run > max_run) max_run = run;
                } else {
                    run = 0;
                }
                block_pos = 0;
                block_hi = 0;
            }
        }
    }
    if (block_pos) {
        if (block_hi * 2u >= block_pos) {
            active++;
            run++;
            if (run > max_run) max_run = run;
        }
    }
    *active_out = active;
    if (mean_d2_out) *mean_d2_out = count ? sum_d2 / count : 0;
    if (peak_d2_out) *peak_d2_out = peak;
    return max_run;
}

/* ZBCAP2/ZBCAPC [rate_hz] [show_bad]: capture and decode one ring window. */
static bool zb_cap2_command(char *line) {
    unsigned rate_hz = 16000000u, show_bad = 0;
    char extra;
    bool compact;
    if (!strcmp(line, "ZBCAPC") || !strncmp(line, "ZBCAPC ", 7)) {
        compact = true;
    } else if (!strcmp(line, "ZBCAP2") || !strncmp(line, "ZBCAP2 ", 7)) {
        compact = false;
    } else {
        return false;
    }
    const char *rest = line + (compact ? 6 : 6);
    if (*rest == ' ') {
        if (sscanf(rest, " %u %u %c", &rate_hz, &show_bad, &extra) < 1) {
            reply("ERR args\n");
            return true;
        }
    }
    if (rate_hz != 16000000u) {
        reply("ERR rate\n");
        return true;
    }
    zb_onchip_init();
    zb_onchip_reset_stats();
    struct zb_ring2_info info;
    if (compact) {
        if (!zb_ring2_capture_compact(&info)) return true;
    } else {
        if (!zb_ring2_capture(&info)) return true;
    }
    zb_ring2_decode(&info, show_bad != 0, zb_emit_line, NULL);
    char text[320];
    struct zb_onchip_stats st;
    zb_onchip_get_stats(&st);
    const uint32_t *up = (const uint32_t *)0x3fcb0000u;
    const uint32_t *lo = (const uint32_t *)0x3fca0000u;
    const uint32_t *th = (const uint32_t *)0x3fcc0000u;
    const uint32_t *fo = (const uint32_t *)0x3fcd0000u;
    uint32_t join_d2 = zb_raw_d2(up[(info.k - 1u) & ZB_RING_MASK], lo[info.k]);
    uint32_t join2_d2 = zb_raw_d2(lo[(info.third_start - 1u) & ZB_RING_MASK],
                                  th[info.third_start]);
    uint32_t join3_d2 = zb_raw_d2(th[(info.fourth_start - 1u) & ZB_RING_MASK],
                                  fo[info.fourth_start]);
    uint32_t avg_sum = 0;
    for (unsigned j = 1; j <= 64u; j++) {
        avg_sum += zb_raw_d2(up[(info.k - 1u - j) & ZB_RING_MASK],
                             up[(info.k - j) & ZB_RING_MASK]);
        avg_sum += zb_raw_d2(lo[(info.k + j - 1u) & ZB_RING_MASK],
                             lo[(info.k + j) & ZB_RING_MASK]);
        avg_sum += zb_raw_d2(th[(info.third_start + j - 1u) & ZB_RING_MASK],
                             th[(info.third_start + j) & ZB_RING_MASK]);
        avg_sum += zb_raw_d2(fo[(info.fourth_start + j - 1u) & ZB_RING_MASK],
                             fo[(info.fourth_start + j) & ZB_RING_MASK]);
    }
    uint32_t avg_d2 = avg_sum / 256u;
    snprintf(text, sizeof(text),
             "ZBCAP2 k=%" PRIu32 " e=%" PRIu32 " delay=%u lower_n=%u third_start=%" PRIu32
             " third_n=%u delay2=%u fourth_start=%" PRIu32 " fourth_n=%u delay3=%u total=%u"
             " good=%" PRIu32 " bad=%" PRIu32 " join=%" PRIu32 "/%" PRIu32
             " join2=%" PRIu32 "/%" PRIu32 " join3=%" PRIu32 "/%" PRIu32
             " dec_cyc=%" PRIu32 " phy_cyc=%" PRIu32 "\n",
             info.k, info.e, info.delay, info.lower_n, info.third_start, info.third_n,
             info.delay2, info.fourth_start, info.fourth_n, info.delay3,
             ZB_RING_PAIRS + info.lower_n + info.third_n + info.fourth_n,
             st.frames_good, st.frames_bad, join_d2, avg_d2, join2_d2, avg_d2, join3_d2, avg_d2,
             st.dec_cycles, st.phy_cycles);
    reply(text);
    return true;
}

/* ZBSNIFF <captures> [rate_hz] [show_bad]: repeat the ~3.29 ms four-bank
 * capture+decode loop in firmware. captures=0 runs until a serial stop byte,
 * which lets a host stream frames continuously without a USB round trip per
 * capture. Emits ZBFRAME lines while running and one final ZBSTAT summary. */
static bool zb_sniff_command(char *line) {
    unsigned captures = 1, rate_hz = 16000000u, show_bad = 0, min_rssi = 0;
    char extra;
    bool compact;
    if (!strcmp(line, "ZBSNIFFC") || !strncmp(line, "ZBSNIFFC ", 9)) {
        compact = true;
    } else if (!strcmp(line, "ZBSNIFF") || !strncmp(line, "ZBSNIFF ", 8)) {
        compact = false;
    } else {
        return false;
    }
    const char *rest = line + (compact ? 8 : 7);
    if (*rest == ' ') {
        int got = sscanf(rest, " %u %u %u %u %c", &captures, &rate_hz, &show_bad,
                         &min_rssi, &extra);
        if (got < 1) {
            reply("ERR args\n");
            return true;
        }
        if (got >= 4 && min_rssi > 255u) {
            reply("ERR args\n");
            return true;
        }
    }
    if (rate_hz != 16000000u) {
        reply("ERR rate\n");
        return true;
    }
    zb_onchip_init();
    zb_onchip_reset_stats();
    for (unsigned i = 0; captures == 0 || i < captures; i++) {
        if (captures == 0 && burst_serial_stop_requested()) break;
        struct zb_ring2_info info;
        if (compact) {
            if (!zb_ring2_capture_compact(&info)) return true;
        } else {
            if (!zb_ring2_capture(&info)) return true;
        }
        if (min_rssi && info.max_rssi < min_rssi) continue;
        zb_ring2_decode(&info, show_bad != 0, zb_emit_line, NULL);
    }
    zb_stats_reply();
    return true;
}

/* ZBRAW <rate_hz>: capture one raw 10-bit snapshot for host diagnostics. */
static bool zb_raw_command(char *line) {
    unsigned rate_hz;
    char extra;
    if (strncmp(line, "ZBRAW ", 6)) return false;
    if (sscanf(line, "ZBRAW %u %c", &rate_hz, &extra) != 1) {
        reply("ERR args\n");
        return true;
    }
    const struct zb_scan_rate *plan = zb_rate_plan(rate_hz);
    if (!plan) {
        reply("ERR rate\n");
        return true;
    }
    unsigned elapsed;
    bool ok = acquire_iq(IQ_WORDS, plan->divider, &elapsed);
    if (!ok) return true;
    return burst_send_capture(IQ_WORDS, 0, elapsed);
}

/* ---- Path 2 C3 arbitrary-IQ TX diagnostics -------------------------------
 * The C3 DAC playback engine reads packed 10-bit IQ words from 0x3fcb0000
 * (the upper 64 KiB half of the reserved RF SRAM block) and triggers on the
 * ADC control register's mirror at 0x60033d64. The RF bring-up follows the
 * verified S3 sequence; the vendor tone call is reproduced locally so the LO
 * can be placed on any Zigbee channel rather than only Wi-Fi centres. */
#define ZB_TX_PLAY 0x60033d64u
#define ZB_TX_ADC  0x60033d5cu
#define ZB_TX_WORDS 16380u

static bool tx_vendor_ready;
static bool tx_rftest_done;

static inline void tx_fence(void) {
    __asm__ volatile("fence rw,rw" ::: "memory");
}

extern void phy_get_romfunc_addr(void);
extern void rom2_ulp_ext_code_set(unsigned, unsigned);
extern unsigned char phy_param[];

/* Minimal local replacement for the vendor rftest_init(). The full vendor
 * function pulls mac_common.o's 20 KiB txbuffer and other BSS that does not
 * fit below the 0x3fca0000 RF dump guard. Replicate its register-level
 * effects directly (phy_param flag, power domain, ROM function table,
 * crypto_disable, mac_init registers, rftest_optimize register writes). */
static void tx_rftest_init(void) {
    if (tx_rftest_done) return;
    phy_param[534] = 1;
    REG_CLR_BIT(0x60008088u, BIT(17));
    REG_CLR_BIT(0x6000808cu, BIT(28));
    REG_CLR_BIT(0x60008088u, BIT(11));
    REG_CLR_BIT(0x6000808cu, BIT(22));
    phy_get_romfunc_addr();
    REG_WRITE(0x60026014u, 0xffffffffu);

    /* crypto_disable() */
    REG_WRITE(0x60033800u, 0);
    REG_WRITE(0x60033814u, 0);

    /* mac_init() register portion (buffer pointer setup omitted: it only
     * lives in mac_common.o BSS). */
    REG_SET_BIT(0x60033d14u, BIT(1));
    while (!(REG_READ(0x60033d14u) & BIT(0))) {}
    REG_WRITE(0x600330d8u, REG_READ(0x600330d8u) & ~7u);
    REG_WRITE(0x600330dcu, REG_READ(0x600330dcu) & ~7u);
    REG_WRITE(0x600330e0u, REG_READ(0x600330e0u) & ~7u);
    REG_WRITE(0x600330e4u, REG_READ(0x600330e4u) & ~7u);
    uint32_t v = REG_READ(0x60033c6cu);
    v &= ~(BIT(1) | BIT(4) | BIT(31));
    REG_WRITE(0x60033c6cu, v);
    v = REG_READ(0x60033080u);
    v |= BIT(16);
    REG_WRITE(0x60033080u, v);
    v = REG_READ(0x60033080u);
    v = (v & ~0xffu) | 12u;
    REG_WRITE(0x60033080u, v);
    REG_WRITE(0x60033c34u, 31);
    REG_WRITE(0x60033040u, 0x07060504u);
    REG_WRITE(0x60033044u, 0x0908u);
    REG_WRITE(0x60033c60u, 0x80u);
    REG_WRITE(0x60033d04u, 0x40130000u);
    REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
    REG_CLR_BIT(0x60033c18u, BIT(31));
    REG_SET_BIT(0x60033c6cu, BIT(23));
    REG_SET_BIT(0x600330d8u, BIT(5));
    REG_CLR_BIT(0x60033080u, BIT(28));
    REG_SET_BIT(0x60033080u, BIT(16));
    REG_CLR_BIT(0x60033080u, BIT(28));

    /* rftest_optimize() */
    REG_WRITE(0x6001cd04u, 0x51510556u);
    REG_WRITE(0x6001cd08u, 0x51510556u);
    if (phy_param[0x9f] == 0) rom2_ulp_ext_code_set(1, 128);
    phy_param[796] = 0;
    phy_param[795] = 0;
    tx_rftest_done = true;
}

static void tx_vendor_init(void) {
    if (tx_vendor_ready) return;
    esp_phy_rftest_config(1);
    esp_phy_tx_contin_en(false);
    esp_phy_cbw40m_en(false);
    tx_vendor_ready = true;
}

static unsigned tx_compute_backoff(unsigned backoff) {
    /* wifiscwout() subtracts REG(0x60006004) and adds 40 before clamping. */
    unsigned v = (backoff - (REG_READ(0x60006004u) & 0xffu) + 40u) & 0xffu;
    if (v & 0x80u) v = 0; /* negative signed byte clamps to 0 */
    return v;
}

/* Read one 9-bit field of the PHY PBUS crossbar (rows 0..5, columns 0..2).
 * txcal_debuge_mode() leaves (4,1)=127 (TX gain) and (5,1)=79 (TX power). */
static uint32_t tx_pbus_rd(unsigned row, unsigned col) {
    return (uint32_t)rom_pbus_rd(row, col);
}

/* Tune the RF PLL for TX using the same split as RX: set_chanfreq() accepts
 * standard channel-centre frequencies, while arbitrary MHz offsets need
 * phy_set_freq() after a valid base channel is programmed. */
static void tx_tune(unsigned mhz) {
    bool channel = (mhz >= 2412 && mhz <= 2472 && (mhz - 2412) % 5 == 0) || mhz == 2484;
    rx_lo_select(false);
    set_chanfreq(channel ? mhz : 2412, 0);
    if (!channel) phy_set_freq(mhz, 0);
}

/* Synthetic TX diagnostic patterns. Patterns 3/4/5 are 1.25 MHz baseband
 * waves (32 steps at 40 MS/s) that fit inside the RX channel filter. */
static uint32_t tx_test_word(unsigned j, unsigned pattern) {
    if (pattern == 0) return 200u | (100u << 10);
    if (pattern == 1) return (j & 1u) ? 0x338u : 200u;
    if (pattern == 6) return 0;
    if (pattern == 3 || pattern == 4 || pattern == 5) {
        static const short sin32[32] = { 0, 78, 153, 222, 283, 333, 370, 392, 400, 392, 370, 333, 283, 222, 153, 78, 0, -78, -153, -222, -283, -333, -370, -392, -400, -392, -370, -333, -283, -222, -153, -78 };
        static const short cos32[32] = { 400, 392, 370, 333, 283, 222, 153, 78, 0, -78, -153, -222, -283, -333, -370, -392, -400, -392, -370, -333, -283, -222, -153, -78, 0, 78, 153, 222, 283, 333, 370, 392 };
        int i = pattern == 3 ? sin32[j & 31u] : pattern == 4 ? sin32[j & 31u] : 0;
        int q = pattern == 3 ? 0 : cos32[j & 31u];
        return ((unsigned)i & 0x3ffu) | (((unsigned)q & 0x3ffu) << 10);
    }
    return ((j * 17u) & 0x3ffu) | ((((j * 29u) & 0x3ffu)) << 10);
}

/* Loopback diagnostic: play a synthetic waveform on the DAC while the ADC
 * dump engine records the internal loopback path into the lower 64 KiB half.
 * This checks word packing, rate, tuning and RX recovery without an external
 * receiver. Owner bit 3 = 0 selects the lower half for the dump engine; the
 * DAC playback reads the upper half at 0x3fcb0000. */
static bool tx_self_test(unsigned n, bool rate80, unsigned freq_mhz, unsigned loops,
                         unsigned pattern, unsigned flags, unsigned stage,
                         uint32_t *status_out, unsigned *elapsed_us_out,
                         unsigned *cap_us_out, bool *cap_done_out, uint32_t *samples,
                         unsigned sample_count, uint32_t *stats) {
    tx_vendor_init();
    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    unsigned dac_clock = rate80 ? 0u : 1u;

    for (unsigned j = 0; j < n; j++) IQ_BUFFER[j] = tx_test_word(j, pattern);
    tx_fence();
    if (!(flags & 8u)) tx_vendor_init();
    prepare_rx();

    bool cap_done = false;
    unsigned cap_us = 0;
    uint32_t tx_status = 0;
    unsigned elapsed = 0;

    taskENTER_CRITICAL(&capture_mux);
    if (!(flags & 8u)) {
        if (stage >= 1) tx_tune(freq_mhz);
        if (stage >= 2) stop_tx_tone(0);
        if (stage >= 3) rom_pbus_debugmode();
        if (stage >= 4) { rom_set_txclk_en(1); rom_set_rxclk_en(1); }
        if (stage >= 5) rom_dac_rate_set(dac_clock);
        if (stage >= 6 && !(flags & 128u)) rom_pbus_xpd_tx_on(0, 128);
        if (stage >= 7) rom_pbus_xpd_rx_on(1);
        if (stage >= 8) rom_set_loopback_gain(0, 0x104, 128);
        if (stage >= 9) rom_loopback_mode_en(1);
        if (stage >= 10 && !(flags & 64u)) force_txon_mode(1, 0, 10);
        if (stage >= 11) { esp_rom_delay_us(20); if (!(flags & 2u)) rom_loopback_mode_en(0); }
        if (stage >= 12 && !(flags & 16u)) txcal_debuge_mode();
        if (stage >= 13 && !(flags & 32u)) start_tx_tone_step(1, 0, tx_compute_backoff(0), 0, 0, 0);
        if (stage >= 14) {
            rom_set_txclk_en(1);
            rom_set_rxclk_en(1);
            rom_dac_rate_set(dac_clock);
            REG_CLR_BIT(0x60006040u, BIT(18));
            REG_CLR_BIT(0x60006044u, BIT(18));
            REG_CLR_BIT(0x6000604cu, BIT(18));
        }
    }
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    /* Give block 1 to the engine; choose the half under test. */
    REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | ((flags & 1u) ? 8u : 0u));
    REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
    tx_fence();

    uint32_t txctrl = n | ((loops & 255u) << 20) | BIT(19);
    if (rate80) txctrl |= BIT(15);
    int64_t t0 = esp_timer_get_time();
    if (!(flags & (4u | 8u)) && stage >= 15) {
        REG_WRITE(ZB_TX_PLAY, txctrl);
        tx_fence();
        REG_WRITE(ZB_TX_PLAY, txctrl | BIT(31));
        tx_fence();
    }

    /* Capture 4096 words at 40 MS/s in the lower half while the DAC plays. */
    const uint32_t cap_n = 4096u;
    uint32_t capctrl = 0x80000000u | cap_n | BIT(15); /* ADC 40 MS/s */
    int64_t c0 = esp_timer_get_time();
    REG_WRITE(ZB_TX_ADC, capctrl);
    REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
    REG_WRITE(ZB_TX_ADC, capctrl);
    while (!(REG_READ(ZB_TX_ADC) & BIT(18)) && esp_timer_get_time() - c0 < 20000) {}
    cap_done = (REG_READ(ZB_TX_ADC) & BIT(18)) != 0;
    cap_us = (unsigned)(esp_timer_get_time() - c0);
    tx_status = REG_READ(ZB_TX_PLAY);
    elapsed = (unsigned)(esp_timer_get_time() - t0);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    tx_fence();

    if (!(flags & 8u)) {
        if (stage >= 2) stop_tx_tone(0);
        if (stage >= 10 && !(flags & 64u)) force_txon_mode(0, 0, 0);
        if (stage >= 9) rom_loopback_mode_en(0);
        if (stage >= 6 && !(flags & 128u)) rom_pbus_xpd_tx_off();
        if (stage >= 7) rom_pbus_xpd_rx_off();
        if (stage >= 4) { rom_set_txclk_en(0); rom_set_rxclk_en(0); }
        if (stage >= 3) rom_pbus_workmode();
    }
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);

    const uint32_t *buf = (const uint32_t *)((flags & 1u) ? 0x3fcb0000u : 0x3fca0000u);
    unsigned mn = 0xffffu, mx = 0, distinct = 0;
    for (unsigned j = 0; j < 4096u; j++) {
        uint32_t w = buf[j];
        if (j < sample_count) samples[j] = w;
        unsigned i = w & 0x3ffu;
        if (i < mn) mn = i;
        if (i > mx) mx = i;
        bool seen = false;
        for (unsigned k = 0; k < j && k < 64u; k++) if (buf[k] == w) { seen = true; break; }
        if (!seen) distinct++;
    }
    if (stats) { stats[0] = mn; stats[1] = mx; stats[2] = distinct; stats[3] = buf[0]; }

    rx_ready = false;
    prepare_rx();

    if (status_out) *status_out = tx_status;
    if (elapsed_us_out) *elapsed_us_out = elapsed;
    if (cap_us_out) *cap_us_out = cap_us;
    if (cap_done_out) *cap_done_out = cap_done;
    return cap_done;
}

/* Upstream-sequence loopback test. Powers TX through esp_phy_wifi_tx_tone(),
 * stops the tone generator, tries to re-enable RX/loopback, then plays the
 * synthetic pattern while capturing 4096 ADC words.
 * mode bits: 1 capture upper half, 2 mirror pattern to lower half,
 * 4 skip rom_pbus_xpd_rx_on, 8 skip loopback enable/gain,
 * 16 skip retune after tone start, 32 use stop_tx_tone(0), 128 skip playback. */
static bool tx_loop_test(unsigned n, bool rate80, unsigned freq_mhz, unsigned loops,
                         unsigned pattern, unsigned mode, unsigned seq, uint32_t *status_out,
                         unsigned *elapsed_us_out, unsigned *cap_us_out,
                         bool *cap_done_out, uint32_t *samples, unsigned sample_count,
                         uint32_t *stats) {
    tx_vendor_init();
    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    /* Staggered mode (bit 16): keep playback and capture in disjoint parts of
     * the single 64 KiB MAC-dump aperture. Playback endlessly loops over
     * [0, 4096+n): lower half is silence, upper half holds the pattern. Once
     * the DAC read pointer reaches the upper half, the 4096-word ADC capture
     * writes into the lower half, so neither engine overwrites the other's
     * region. `loops` then carries the playback-to-capture delay in us. */
    bool stagger = (mode & 65536u) != 0;
    const unsigned p_offset = stagger ? 4096u : 0u;
    if (stagger) {
        for (unsigned j = 0; j < p_offset; j++) IQ_BUFFER[j] = 0;
        for (unsigned j = 0; j < n && p_offset + j < 2u * p_offset; j++)
            IQ_BUFFER[p_offset + j] = tx_test_word(j, pattern);
        tx_fence();
    } else {
        for (unsigned j = 0; j < n; j++) {
            uint32_t v = tx_test_word(j, pattern);
            IQ_BUFFER[j] = v;
            if (mode & 2u) ((uint32_t *)0x3fca0000u)[j] = v;
        }
        tx_fence();
    }
    prepare_rx();

    bool vendor_loopback = (mode & 32768u) != 0;
    if (!(mode & 16384u)) {
        esp_phy_wifi_tx_tone(1, 1, 80);
        if (!(mode & 16u)) tx_tune(freq_mhz);
        if (!(mode & 4096u) && !vendor_loopback) {
            if (mode & 32u) stop_tx_tone(0); else stop_tx_tone(1);
        }
    }
    if (vendor_loopback) {
        tx_tune(freq_mhz);
        rom_pbus_debugmode();
        rom_pbus_xpd_rx_off();
        rom_pbus_xpd_rx_on(0);
        rom_loopback_mode_en(1);
        rom_set_loopback_gain(0, 464, 0);
        start_tx_tone_step(1, 64, tx_compute_backoff(80), 0, 0, 0);
        if (mode & 1024u) stop_tx_tone(1);
    }
    rom_set_txclk_en(1);
    rom_dac_rate_set(rate80 ? 0u : 1u);
    if (mode & 524288u) {
        /* Undo the transmit-test PBUS mode left by tx_tone before bringing
         * the receiver back up, exactly as prepare_rx() does. */
        rom_pbus_workmode();
        rom_pbus_xpd_tx_off();
    }
    rom_set_rxclk_en(1);
    if (!vendor_loopback) {
        if (mode & 1024u) rom_pbus_debugmode();
        if (!(mode & 4u)) rom_pbus_xpd_rx_on((mode & 512u) ? 0u : 1u);
        if (mode & 1048576u) {
            /* Re-apply the normal receiver AGC/analog gain after TX test mode. */
            esp_rom_delay_us(1000);
            gain_apply();
        }
        if (!(mode & 8u)) {
            unsigned loop_a0 = (mode & 536870912u) ? 127u : ((mode & 67108864u) ? 0x4fu : 0u);
            if (mode & 256u) rom_set_loopback_gain(loop_a0, 464, 0);
            else rom_set_loopback_gain(loop_a0, 0x104, 128);
            rom_loopback_mode_en(1);
        }
        if (mode & 134217728u) {
            /* Re-key the TX chain after loopback setup without disturbing the
             * loopback RX gain fields: xpd_tx_on followed by the RX gain pair. */
            rom_pbus_xpd_tx_on(0x4f, 0);
            rom_set_loopback_gain(0x4f, 0x104, 128);
        }
    }
    if (stats) {
        stats[6] = tx_pbus_rd(4, 1);
        stats[7] = tx_pbus_rd(5, 1);
        stats[8] = tx_pbus_rd(0, 1);
        stats[9] = tx_pbus_rd(1, 1);
        stats[10] = tx_pbus_rd(1, 2);
        stats[11] = tx_pbus_rd(4, 2);
    }
    bool force_tx = (mode & 131072u) != 0;
    if (force_tx) force_txon_mode(1, 0, 0);

    const uint32_t cap_n = 4096u;
    uint32_t tx_status = 0;
    unsigned elapsed = 0;
    unsigned cap_us = 0;
    bool cap_done = false;
    bool delayed_switch = (mode & 8192u) != 0;
    bool adc_first = (mode & 4194304u) != 0;
    bool wait_play = (mode & 16777216u) != 0;
    bool monitor = (mode & 33554432u) != 0;
    int mon_rmin = 0, mon_rmax = 0, mon_cmin = 0, mon_cmax = 0;
    uint32_t mon_raw6c = 0, mon_raw50 = 0;
    int64_t t0 = esp_timer_get_time();
    if (mode & 8388608u) {
        REG_CLR_BIT(0x60006040u, BIT(18));
        REG_CLR_BIT(0x60006044u, BIT(18));
        REG_CLR_BIT(0x6000604cu, BIT(18));
    }
    if (monitor && (mode & 268435456u) && !(mode & 2u)) {
        /* Make the lower half all-zero so the monitor tells which bank the
         * DAC playback engine actually reads. */
        volatile uint32_t *other = (volatile uint32_t *)0x3fca0000u;
        for (unsigned j = 0; j < cap_n; j++) other[j] = 0u;
        tx_fence();
    }
    if ((mode & 2097152u) && !(mode & 1u)) {
        volatile uint32_t *capbuf = (volatile uint32_t *)0x3fca0000u;
        for (unsigned j = 0; j < cap_n; j++) capbuf[j] = 0xdeadbeefu;
        tx_fence();
    }
    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    uint32_t capctrl = 0x80000000u | cap_n | BIT(15);
    uint32_t txctrl = n | ((loops & 255u) << 20) | BIT(19);
    if (rate80) txctrl |= BIT(15);
    if (monitor) {
        REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | ((mode & 1u) ? 8u : 0u));
        REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
        tx_fence();
        if (!(mode & 128u)) {
            uint32_t replay = 0x80080000u | n;
            if (rate80) replay |= BIT(15);
            REG_WRITE(ZB_TX_PLAY, replay);
            tx_fence();
        }
        esp_rom_delay_us(2000);
        mon_rmin = 100000; mon_rmax = -100000;
        mon_cmin = 100000; mon_cmax = -100000;
        int rsum = 0;
        for (unsigned i = 0; i < 64u; i++) {
            int r = phy_get_rssi();
            int c = phy_get_cca();
            if (r < mon_rmin) mon_rmin = r;
            if (r > mon_rmax) mon_rmax = r;
            if (c < mon_cmin) mon_cmin = c;
            if (c > mon_cmax) mon_cmax = c;
            rsum += r;
            if (i < sample_count)
                samples[i] = ((uint32_t)r & 0xffffu) | (((uint32_t)c & 0xffu) << 16);
            esp_rom_delay_us(200);
        }
        mon_raw6c = (uint32_t)(rsum / 64);
        mon_raw50 = REG_READ(0x6001c050u);
        tx_status = REG_READ(ZB_TX_PLAY);
        cap_done = true;
        elapsed = (unsigned)(esp_timer_get_time() - t0);
    } else {
    if (stagger) {
        REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | 8u);
        REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
        tx_fence();
        if (!(mode & 128u)) {
            uint32_t replay = 0x80080000u | (p_offset + n); /* endless loop */
            if (rate80) replay |= BIT(15);
            REG_WRITE(ZB_TX_PLAY, replay);
            tx_fence();
        }
        /* Delay is supplied in microseconds via the loops argument. */
        uint32_t start_cyc = esp_cpu_get_cycle_count();
        uint32_t need_cyc = loops * (CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
        while ((uint32_t)(esp_cpu_get_cycle_count() - start_cyc) < need_cyc) {}
        REG_WRITE(ZB_TX_ADC, capctrl);
        REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
        REG_WRITE(ZB_TX_ADC, capctrl);
    } else if (delayed_switch) {
        REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | 8u);
        REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
        tx_fence();
        if (!(mode & 128u)) {
            uint32_t replay = 0x80080000u | n; /* count 0 + loop = endless */
            if (rate80) replay |= BIT(15);
            REG_WRITE(ZB_TX_PLAY, replay);
            tx_fence();
            for (volatile unsigned spin = 0; spin < 4000u; spin++) {}
        }
        REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | ((mode & 1u) ? 8u : 0u));
        tx_fence();
        REG_WRITE(ZB_TX_ADC, capctrl);
        REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
        REG_WRITE(ZB_TX_ADC, capctrl);
    } else if (adc_first) {
        REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | ((mode & 1u) ? 8u : 0u));
        REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
        tx_fence();
        REG_WRITE(ZB_TX_ADC, capctrl);
        REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
        REG_WRITE(ZB_TX_ADC, capctrl);
        if (!(mode & 128u)) {
            REG_WRITE(ZB_TX_PLAY, txctrl);
            tx_fence();
            REG_WRITE(ZB_TX_PLAY, txctrl | BIT(31));
            tx_fence();
        }
    } else {
        REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | ((mode & 1u) ? 8u : 0u));
        REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
        tx_fence();
        if (!(mode & 128u)) {
            uint32_t ctrl;
            if (seq == 1) {
                /* Upstream C3 tx_emit: one-shot single write, no repeat field. */
                ctrl = 0x80000000u | n;
                if (rate80) ctrl |= BIT(15);
                REG_WRITE(ZB_TX_PLAY, 0);
                tx_fence();
                REG_WRITE(ZB_TX_PLAY, ctrl);
                tx_fence();
            } else if (seq == 2) {
                /* zsdr dac_burst: clear, run, pulse trigger, run. */
                ctrl = 0x80000000u | n;
                if (rate80) ctrl |= BIT(15);
                REG_WRITE(ZB_TX_PLAY, 0);
                REG_WRITE(ZB_TX_PLAY, ctrl);
                REG_WRITE(ZB_TX_PLAY, ctrl | BIT(19));
                REG_WRITE(ZB_TX_PLAY, ctrl);
                tx_fence();
            } else if (seq == 3) {
                /* Vendor C3 dactrig: count, rate, repeat=(n&0xff), no hold. */
                ctrl = n & 0x3fffu;
                if (rate80) ctrl |= BIT(15);
                ctrl |= (n & 0xffu) << 20;
                REG_WRITE(ZB_TX_PLAY, 0);
                REG_WRITE(ZB_TX_PLAY, ctrl);
                tx_fence();
                uint32_t v = REG_READ(ZB_TX_PLAY);
                REG_WRITE(ZB_TX_PLAY, v | BIT(31));
                tx_fence();
            } else {
                REG_WRITE(ZB_TX_PLAY, txctrl);
                tx_fence();
                REG_WRITE(ZB_TX_PLAY, txctrl | BIT(31));
                tx_fence();
            }
            if (wait_play) {
                int64_t p0 = esp_timer_get_time();
                while (!(REG_READ(ZB_TX_PLAY) & BIT(18)) && esp_timer_get_time() - p0 < 20000) {}
                REG_WRITE(ZB_TX_PLAY, 0);
                tx_fence();
            }
        }
        REG_WRITE(ZB_TX_ADC, capctrl);
        REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
        REG_WRITE(ZB_TX_ADC, capctrl);
    }
    int64_t c0 = esp_timer_get_time();
    while (!(REG_READ(ZB_TX_ADC) & BIT(18)) && esp_timer_get_time() - c0 < 20000) {}
    cap_done = (REG_READ(ZB_TX_ADC) & BIT(18)) != 0;
    cap_us = (unsigned)(esp_timer_get_time() - c0);
    tx_status = REG_READ(ZB_TX_PLAY);
    elapsed = (unsigned)(esp_timer_get_time() - t0);
    }
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);

    if (force_tx) force_txon_mode(0, 0, 0);
    if (!(mode & 8u)) rom_loopback_mode_en(0);
    esp_phy_wifi_tx_tone(0, 1, 80);
    rx_ready = false;
    prepare_rx();

    if (monitor) {
        if (stats) {
            stats[0] = (uint32_t)(mon_rmin + 1024);
            stats[1] = (uint32_t)(mon_rmax + 1024);
            stats[2] = (uint32_t)((int)mon_raw6c + 1024);
            stats[3] = (uint32_t)(mon_cmin + 1024);
            stats[4] = REG_READ(0x6001c06cu);
            stats[5] = mon_raw50;
        }
        if (status_out) *status_out = tx_status;
        if (elapsed_us_out) *elapsed_us_out = elapsed;
        if (cap_us_out) *cap_us_out = cap_us;
        if (cap_done_out) *cap_done_out = cap_done;
        return cap_done;
    }

    const uint32_t *buf = (const uint32_t *)((stagger || (mode & 1u)) ? 0x3fcb0000u : 0x3fca0000u);
    unsigned imn = 0x3ffu, imx = 0, qmn = 0x3ffu, qmx = 0, distinct = 0;
    for (unsigned j = 0; j < cap_n; j++) {
        uint32_t w = buf[j];
        if (j < sample_count) samples[j] = w;
        unsigned i = w & 0x3ffu, q = (w >> 10) & 0x3ffu;
        if (i < imn) imn = i;
        if (i > imx) imx = i;
        if (q < qmn) qmn = q;
        if (q > qmx) qmx = q;
        bool seen = false;
        for (unsigned k = 0; k < j && k < 64u; k++) if (buf[k] == w) { seen = true; break; }
        if (!seen) distinct++;
    }
    if (stats) {
        stats[0] = imn; stats[1] = imx; stats[2] = qmn; stats[3] = qmx;
        stats[4] = distinct; stats[5] = buf[0];
    }
    if (status_out) *status_out = tx_status;
    if (elapsed_us_out) *elapsed_us_out = elapsed;
    if (cap_us_out) *cap_us_out = cap_us;
    if (cap_done_out) *cap_done_out = cap_done;
    return cap_done;
}

/* SP8ESA/ESP32-DATV held-word DAC replay. The replay engine is triggered on
 * a single SRAM word (count=1, hold bit19), and the CPU updates that word in
 * real time at the desired sample rate. TX is keyed the same way a stock
 * Wi-Fi frame forces the front end: normal RX setup, then rom_force_txon(1),
 * then owner grant 2|8. No tone generator or rftest init is involved. */
static uint32_t IRAM_ATTR tx_held_loop(volatile uint32_t *dac, const uint32_t *pat,
                                       unsigned n, uint32_t period) {
    uint32_t tn = esp_cpu_get_cycle_count() + period;
    for (unsigned j = 0; j < n; j++) {
        uint32_t now;
        do { now = esp_cpu_get_cycle_count(); } while ((int32_t)(now - tn) < 0);
        dac[0] = pat[j & 31u];
        tn += period;
    }
    return esp_cpu_get_cycle_count();
}

/* Play a table of DAC words (stored in the lower 64 KiB bank, which the CPU
 * can read while the RF block owns the upper bank for the held word). */
static uint32_t IRAM_ATTR tx_frame_loop(volatile uint32_t *dac, const uint32_t *src,
                                        unsigned n, uint32_t period, uint32_t delay) {
    /* DATV waits before the first DAC store so the RF/PA is settled before
     * the waveform begins; the held word stays 0 (no baseband) until then. */
    uint32_t tn = esp_cpu_get_cycle_count() + delay;
    for (unsigned j = 0; j < n; j++) {
        uint32_t now;
        do { now = esp_cpu_get_cycle_count(); } while ((int32_t)(now - tn) < 0);
        dac[0] = src[j];
        tn += period;
    }
    return esp_cpu_get_cycle_count();
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Transmit one IEEE 802.15.4 frame from a hex PSDU (FCS appended unless mode
 * bit 16 is set), keyed like DATV, then immediately switch the radio back to
 * RX and capture 1.024 ms at 16 MS/s to catch an ACK or response.
 * mode bits: 1 skip capture, 2 invert Q, 4 DATV-exact tune, 8 skip force_txon,
 * 16 hex already includes FCS, 32 restore RX with prepare_rx after capture,
 * 64 skip TX, 128 invert I, 256 swap I/Q, 512 offset-binary fields,
 * 4096 skip CCA (for firmware-side bursts). */
/* ZBTX DUAL <hex1> <hex2> <freq> <amp> <gap_us> [delay_us]: test helper that
 * modulates two frames into separate SRAM banks and transmits them back to
 * back with an exact gap, emulating a parent ACK followed by a queued frame.
 * Frame 1 lives in block 1 upper (0x3fcb0040), frame 2 in block 2 lower
 * (0x3fcc0000), which stays readable while the RF block owns block 1. */
static void tx_pair_test(const char *hex1, const char *hex2, unsigned freq_mhz,
                         unsigned amp, unsigned gap_us, unsigned delay_us) {
    uint8_t psdu[127];
    unsigned len1 = 0, len2 = 0;
    for (const char *p = hex1; p[0] && p[1]; p += 2) {
        int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || len1 >= 120u) { reply("ERR hex\n"); return; }
        psdu[len1++] = (uint8_t)((hi << 4) | lo);
    }
    zb_onchip_init();
    len1 = (unsigned)ieee154_phy_append_fcs(psdu, len1);
    const unsigned src_offset = 16u;
    int16_t *iq1 = (int16_t *)(0x3fcb0000u + src_offset * 4u);
    size_t count1 = ieee154_phy_modulate(psdu, (uint8_t)len1, (int16_t)amp, iq1,
                                         16384u - src_offset);
    if (!count1) { reply("ERR modulate\n"); return; }
    uint32_t *words1 = (uint32_t *)(0x3fcb0000u + src_offset * 4u);
    for (unsigned s = 0; s < (unsigned)count1; s++) {
        uint32_t v = words1[s];
        int i = (int16_t)(v & 0xffffu);
        int q = (int16_t)(v >> 16);
        words1[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
    }
    for (const char *p = hex2; p[0] && p[1]; p += 2) {
        int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || len2 >= 120u) { reply("ERR hex\n"); return; }
        psdu[len2++] = (uint8_t)((hi << 4) | lo);
    }
    len2 = (unsigned)ieee154_phy_append_fcs(psdu, len2);
    int16_t *iq2 = (int16_t *)(0x3fcc0000u);
    size_t count2 = ieee154_phy_modulate(psdu, (uint8_t)len2, (int16_t)amp, iq2, 16384u);
    if (!count2) { reply("ERR modulate\n"); return; }
    uint32_t *words2 = (uint32_t *)(0x3fcc0000u);
    for (unsigned s = 0; s < (unsigned)count2; s++) {
        uint32_t v = words2[s];
        int i = (int16_t)(v & 0xffffu);
        int q = (int16_t)(v >> 16);
        words2[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
    }
    __asm__ volatile("fence rw,rw" ::: "memory");

    int ch = ((int)freq_mhz * 1000 - 2407000 + 2500) / 5000;
    ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
    unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
    set_chanfreq(chan, 0);
    if (freq_mhz != chan) phy_set_freq(freq_mhz, 0);
    stop_tx_tone(1);
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    force_rx_gain(0, 40, 0);
    frequency_mhz = freq_mhz;

    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t owner_val = (saved_owner & ~7u) | 2u | 8u;
    volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(0x60033d90u, 0);
    dac[0] = 0;
    tx_fence();
    rom_force_txon(1);
    REG_WRITE(SRAM_OWNER_REG, owner_val);
    tx_fence();
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
    tx_fence();
    tx_frame_loop(dac, words1, (unsigned)count1, 40u, delay_us * 160u);
    /* Turn the PA off for the inter-frame gap, then key frame 2. */
    rom_pbus_xpd_tx_off();
    rom_force_txon(0);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    uint32_t gap_start = esp_cpu_get_cycle_count();
    uint32_t gap_cyc = gap_us * 160u;
    while ((uint32_t)(esp_cpu_get_cycle_count() - gap_start) < gap_cyc) {}
    rom_force_txon(1);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
    tx_fence();
    tx_frame_loop(dac, words2, (unsigned)count2, 40u, 0u);
    rom_pbus_xpd_tx_off();
    rom_force_txon(0);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    fast_rx_restore();
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);
    rx_ready = true;
    char answer[160];
    snprintf(answer, sizeof(answer),
             "ZBTX DUAL len1=%u len2=%u freq=%u amp=%u gap_us=%u delay_us=%u\n",
             len1, len2, freq_mhz, amp, gap_us, delay_us);
    reply(answer);
}

/* ZBTX REPLY <hex1> <hex2> <freq> <amp> <wait_us> <gap_us> [thr] [timeout_ms]:
 * test helper that waits for an RSSI energy trigger, then transmits two
 * frames with an exact gap, emulating a stock parent's fast ACK + response. */
static void tx_reply_test(const char *hex1, const char *hex2, unsigned freq_mhz,
                          unsigned amp, unsigned wait_us, unsigned gap_us,
                          unsigned thr, unsigned timeout_ms) {
    uint8_t psdu[127];
    unsigned len1 = 0, len2 = 0;
    for (const char *p = hex1; p[0] && p[1]; p += 2) {
        int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || len1 >= 120u) { reply("ERR hex\n"); return; }
        psdu[len1++] = (uint8_t)((hi << 4) | lo);
    }
    zb_onchip_init();
    len1 = (unsigned)ieee154_phy_append_fcs(psdu, len1);
    const unsigned src_offset = 16u;
    int16_t *iq1 = (int16_t *)(0x3fcb0000u + src_offset * 4u);
    size_t count1 = ieee154_phy_modulate(psdu, (uint8_t)len1, (int16_t)amp, iq1,
                                         16384u - src_offset);
    if (!count1) { reply("ERR modulate\n"); return; }
    uint32_t *words1 = (uint32_t *)(0x3fcb0000u + src_offset * 4u);
    for (unsigned s = 0; s < (unsigned)count1; s++) {
        uint32_t v = words1[s];
        int i = (int16_t)(v & 0xffffu);
        int q = (int16_t)(v >> 16);
        words1[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
    }
    for (const char *p = hex2; p[0] && p[1]; p += 2) {
        int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || len2 >= 120u) { reply("ERR hex\n"); return; }
        psdu[len2++] = (uint8_t)((hi << 4) | lo);
    }
    len2 = (unsigned)ieee154_phy_append_fcs(psdu, len2);
    int16_t *iq2 = (int16_t *)(0x3fcc0000u);
    size_t count2 = ieee154_phy_modulate(psdu, (uint8_t)len2, (int16_t)amp, iq2, 16384u);
    if (!count2) { reply("ERR modulate\n"); return; }
    uint32_t *words2 = (uint32_t *)(0x3fcc0000u);
    for (unsigned s = 0; s < (unsigned)count2; s++) {
        uint32_t v = words2[s];
        int i = (int16_t)(v & 0xffffu);
        int q = (int16_t)(v >> 16);
        words2[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
    }
    __asm__ volatile("fence rw,rw" ::: "memory");

    int ch = ((int)freq_mhz * 1000 - 2407000 + 2500) / 5000;
    ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
    unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
    set_chanfreq(chan, 0);
    if (freq_mhz != chan) phy_set_freq(freq_mhz, 0);
    stop_tx_tone(1);
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    force_rx_gain(0, 40, 0);
    frequency_mhz = freq_mhz;

    uint32_t t0 = esp_cpu_get_cycle_count();
    uint32_t limit = timeout_ms * 160000u;
    bool trig = false;
    while ((uint32_t)(esp_cpu_get_cycle_count() - t0) < limit) {
        unsigned good = 0;
        while ((uint32_t)(esp_cpu_get_cycle_count() - t0) < limit) {
            unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
            if (r >= thr) {
                if (++good >= 4u) { trig = true; break; }
            } else {
                good = 0;
            }
        }
        if (trig) break;
    }
    uint32_t t_trig = esp_cpu_get_cycle_count();
    if (trig) {
        uint32_t target = t_trig + wait_us * 160u;
        while ((int32_t)(esp_cpu_get_cycle_count() - target) < 0) {}
    }

    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t owner_val = (saved_owner & ~7u) | 2u | 8u;
    volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(0x60033d90u, 0);
    dac[0] = 0;
    tx_fence();
    rom_force_txon(1);
    REG_WRITE(SRAM_OWNER_REG, owner_val);
    tx_fence();
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
    tx_fence();
    tx_frame_loop(dac, words1, (unsigned)count1, 40u, 0u);
    rom_pbus_xpd_tx_off();
    rom_force_txon(0);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    uint32_t gap_start = esp_cpu_get_cycle_count();
    uint32_t gap_cyc = gap_us * 160u;
    while ((uint32_t)(esp_cpu_get_cycle_count() - gap_start) < gap_cyc) {}
    rom_force_txon(1);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
    tx_fence();
    tx_frame_loop(dac, words2, (unsigned)count2, 40u, 0u);
    rom_pbus_xpd_tx_off();
    rom_force_txon(0);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    fast_rx_restore();
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);
    rx_ready = true;
    char answer[200];
    snprintf(answer, sizeof(answer),
             "ZBTX REPLY len1=%u len2=%u freq=%u amp=%u wait_us=%u gap_us=%u thr=%u trig=%u\n",
             len1, len2, freq_mhz, amp, wait_us, gap_us, thr, (unsigned)trig);
    reply(answer);
}

static void tx_frame_test(const char *hex, unsigned freq_mhz, unsigned amp, unsigned mode,
                          unsigned delay_us, unsigned sniff_captures,
                          unsigned burst_count, unsigned gap_us, unsigned jitter_us,
                          bool is_burst) {
    uint8_t psdu[127];
    unsigned len = 0;
    for (const char *p = hex; p[0] && p[1]; p += 2) {
        int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || len >= 120) {
            reply("ERR hex\n");
            return;
        }
        psdu[len++] = (uint8_t)((hi << 4) | lo);
    }
    zb_onchip_init();
    if (!(mode & 16u)) {
        if (len + 2u > sizeof(psdu)) {
            reply("ERR length\n");
            return;
        }
        len = (unsigned)ieee154_phy_append_fcs(psdu, len);
    }
    /* While the RF block owns the upper bank (SRAM_OWNER bit 3), both
     * 0x3fca0000 and 0x3fcb0000 alias that bank. Keep the source waveform in
     * the upper bank above word 0 (the held DAC register) so tx_frame_loop
     * can still read it during transmission. */
    const unsigned src_offset = 16u;
    int16_t *iq = (int16_t *)(0x3fcb0000u + src_offset * 4u);
    size_t count = ieee154_phy_modulate(psdu, (uint8_t)len, (int16_t)amp, iq,
                                        16384u - src_offset);
    if (!count) {
        reply("ERR modulate\n");
        return;
    }
    uint32_t *words = (uint32_t *)(0x3fcb0000u + src_offset * 4u);
    for (unsigned s = 0; s < (unsigned)count; s++) {
        uint32_t v = words[s];
        int i = (int16_t)(v & 0xffffu);
        int q = (int16_t)(v >> 16);
        if (mode & 2u) q = -q;
        if (mode & 128u) i = -i;
        if (mode & 256u) { int t = i; i = q; q = t; }
        if (mode & 512u) { i += 512; q += 512; }
        words[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
    }
    __asm__ volatile("fence rw,rw" ::: "memory");

    if (mode & 4u) {
        int ch = ((int)freq_mhz * 1000 - 2407000 + 2500) / 5000;
        ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
        unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
        set_chanfreq(chan, 0);
        if (freq_mhz != chan) phy_set_freq(freq_mhz, 0);
        stop_tx_tone(1);
        rom_pbus_workmode();
        rom_pbus_xpd_tx_off();
        rom_pbus_xpd_rx_on(1);
        rom_set_rxclk_en(1);
        force_rx_gain(0, 40, 0);
        frequency_mhz = freq_mhz;
    } else {
        frequency_mhz = freq_mhz;
        rx_ready = false;
        prepare_rx();
    }

    if (mode & 2048u) txcal_debuge_mode();

    /* Bounded RSSI/energy-detect CCA before keying the transmitter. The PHY
     * status word at 0x6001c06c reports a quiet channel around r=4 and live
     * 802.15.4 traffic much higher (observed up to ~60), so wait briefly for
     * a clear reading instead of transmitting over an ongoing frame. Modes
     * used by low-level TX diagnostics (64/2048) skip this. */
    if (!(mode & (64u | 2048u | 4096u))) {
        unsigned waited_us = 0;
        while (waited_us < 8000u) {
            uint32_t start = esp_cpu_get_cycle_count();
            uint32_t limit = 1000u * 160u;
            bool clear = false;
            while ((uint32_t)(esp_cpu_get_cycle_count() - start) < limit) {
                unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
                if (r < 24u) {
                    clear = true;
                    break;
                }
            }
            if (clear) break;
            waited_us += 1000u;
        }
    }

    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t owner_val = (saved_owner & ~7u) | 2u | 8u;
    volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
    const uint32_t cap_n = 16380u;
    uint32_t capctrl = 0x80000000u | cap_n | BIT(16); /* 16 MS/s */
    bool cap_done = false;
    unsigned cap_us = 0;
    uint32_t cycles = 0;
    uint32_t pb_pre[6] = {0}, pb_on[6] = {0}, pb_end[6] = {0};
    uint32_t w0 = words[0], w1 = words[1], w2 = words[2], w3 = words[3];
    if (!burst_count) burst_count = 1u;
    uint32_t lcg = 0x1234567u;
    uint32_t total_cycles = 0;
    int64_t t0 = esp_timer_get_time();

    for (unsigned copy = 0; copy < burst_count; copy++) {
        taskENTER_CRITICAL(&capture_mux);
        REG_WRITE(ZB_TX_ADC, 0);
        REG_WRITE(ZB_TX_PLAY, 0);
        REG_WRITE(0x60033d90u, 0); /* DATV leaves the ADC-dump config at zero during TX */
        dac[0] = 0;
        tx_fence();
        if (copy == 0) {
            for (unsigned j = 0; j < 6u; j++) {
                static const uint8_t row[6] = {4,5,0,1,1,4}, col[6] = {1,1,1,1,2,2};
                pb_pre[j] = tx_pbus_rd(row[j], col[j]);
            }
        }
        if (!(mode & 64u)) {
            if (!(mode & 8u)) rom_force_txon(1);
            if (copy == 0) {
                for (unsigned j = 0; j < 6u; j++) {
                    static const uint8_t row[6] = {4,5,0,1,1,4}, col[6] = {1,1,1,1,2,2};
                    pb_on[j] = tx_pbus_rd(row[j], col[j]);
                }
            }
            REG_WRITE(SRAM_OWNER_REG, owner_val);
            tx_fence();
            REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
            REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
            REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
            tx_fence();
            uint32_t cyc0 = esp_cpu_get_cycle_count();
            tx_frame_loop(dac, words, (unsigned)count, 40u, delay_us * 160u); /* 4 MS/s at 160 MHz */
            cycles = esp_cpu_get_cycle_count() - cyc0;
            total_cycles += cycles;
            if (copy + 1u == burst_count) {
                for (unsigned j = 0; j < 6u; j++) {
                    static const uint8_t row[6] = {4,5,0,1,1,4}, col[6] = {1,1,1,1,2,2};
                    pb_end[j] = tx_pbus_rd(row[j], col[j]);
                }
            }

            /* DATV shutdown order, then switch to the ADC dump engine at once so an
             * ACK ~192 us after the frame end still lands inside the window. */
            rom_pbus_xpd_tx_off();
            if (!(mode & 8u)) rom_force_txon(0);
            dac[0] = 0;
            REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
        }
        if (copy + 1u == burst_count) {
            if (mode & 1024u) {
                /* Re-enable the receive front end before the dump capture so a
                 * response arriving right after TX can actually be demodulated. */
                fast_rx_restore();
            }
            if (!(mode & 1u) && !sniff_captures) {
                REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
                REG_WRITE(SRAM_OWNER_REG, owner_val);
                tx_fence();
                REG_WRITE(ZB_TX_ADC, capctrl);
                REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
                REG_WRITE(ZB_TX_ADC, capctrl);
                int64_t c0 = esp_timer_get_time();
                while (!(REG_READ(ZB_TX_ADC) & BIT(18)) && esp_timer_get_time() - c0 < 20000) {}
                cap_done = (REG_READ(ZB_TX_ADC) & BIT(18)) != 0;
                cap_us = (unsigned)(esp_timer_get_time() - c0);
                REG_WRITE(ZB_TX_ADC, 0);
            }
        }
        taskEXIT_CRITICAL(&capture_mux);
        if (copy + 1u < burst_count) {
            unsigned wait_us = gap_us;
            if (jitter_us) {
                lcg = lcg * 1664525u + 1013904223u;
                wait_us += lcg % (jitter_us + 1u);
            }
            if (wait_us) esp_rom_delay_us(wait_us);
        }
    }
    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);
    unsigned tx_us = (unsigned)(esp_timer_get_time() - t0);

    int imin = 100000, imax = -100000, qmin = 100000, qmax = -100000;
    uint32_t nz = 0;
    if (cap_done) {
        const uint32_t *capw = (const uint32_t *)0x3fcb0000u;
        for (unsigned j = 0; j < cap_n; j++) {
            uint32_t w = capw[j];
            if (w) nz++;
            int i = (int)((w & 0x3ffu) ^ 0x200u) - 0x200;
            int q = (int)(((w >> 10) & 0x3ffu) ^ 0x200u) - 0x200;
            if (i < imin) imin = i;
            if (i > imax) imax = i;
            if (q < qmin) qmin = q;
            if (q > qmax) qmax = q;
        }
        zb_onchip_reset_stats();
        zb_onchip_decode(capw, cap_n, 16000000u, true, zb_emit_line, NULL);
    }
    struct zb_onchip_stats zs;
    zb_onchip_get_stats(&zs);
    unsigned sniff_ok = 0;
    if (sniff_captures) {
        /* Capture immediately after TX (no 3 ms prepare_rx delay) to catch
         * fast MAC responses such as association responses.  The first
         * window covers the ACK and ~2 ms after the frame. */
        zb_onchip_reset_stats();
        for (unsigned i = 0; i < sniff_captures; i++) {
            struct zb_ring2_info info;
            if (!zb_ring2_capture_fast(&info)) break;
            zb_ring2_decode(&info, false, zb_emit_line, NULL);
            sniff_ok++;
            /* Vary the gap slightly so a deterministic response delay does
             * not always fall in the decode gap. */
            if (i + 1u < sniff_captures) {
                unsigned pause_us = 200u + ((i * 337u) % 1400u);
                esp_rom_delay_us(pause_us);
            }
        }
        zb_onchip_get_stats(&zs);
    }
    if (mode & 32u) {
        rx_ready = false;
        prepare_rx();
    } else if (mode & 1024u) {
        /* The fast RX restore above left the front end on: let a following
         * ZBACK command start listening without a 3 ms prepare_rx delay. */
        rx_ready = true;
    } else {
        rx_ready = false;
    }
    char answer[384];
    snprintf(answer, sizeof(answer),
             "ZBTX %s len=%u samples=%u amp=%u mode=%u delay_us=%u tx_us=%u tx_cyc=%" PRIu32
             " total_cyc=%" PRIu32 " copies=%u gap_us=%u jitter_us=%u"
             " exp_cyc=%u cap_done=%u cap_us=%u nz=%" PRIu32 " i=%d..%d q=%d..%d"
             " pre=%" PRIu32 " sfd=%" PRIu32 " psdu=%" PRIu32 " good=%" PRIu32 " bad=%" PRIu32
             " sniff=%u"
             " pbp=%" PRIu32 ",%" PRIu32 " pbo=%" PRIu32 ",%" PRIu32 " pbe=%" PRIu32 ",%" PRIu32
             " w=%08" PRIx32 ",%08" PRIx32 ",%08" PRIx32 ",%08" PRIx32 "\n",
             is_burst ? "BURST" : "FRAME",
             len, (unsigned)count, amp, mode, delay_us, tx_us, cycles,
             total_cycles, burst_count, gap_us, jitter_us,
             (unsigned)count * 40u + delay_us * 160u,
             (unsigned)cap_done, cap_us, nz, (int)imin, (int)imax, (int)qmin, (int)qmax,
             zs.phy.preamble, zs.phy.sfd, zs.phy.psdu, zs.frames_good, zs.frames_bad,
             sniff_ok,
             pb_pre[0], pb_pre[1], pb_on[0], pb_on[1], pb_end[0], pb_end[1],
             w0, w1, w2, w3);
    reply(answer);
}

struct zb_trig_tx_ctx {
    unsigned frames;
    bool stop;
};

static void zb_trig_tx_emit(const char *line, void *user)
{
    struct zb_trig_tx_ctx *ctx = user;
    reply(line);
    if (!strncmp(line, "ZBFRAME", 7)) ctx->frames++;
    if (strstr(line, "transport-key") != NULL) ctx->stop = true;
}

/* Wait until RSSI is below thr for 4 consecutive polls. Returns true if the
 * channel fell quiet before the deadline. */
static bool zb_wait_rssi_low(unsigned thr, uint32_t max_cycles, bool *stop)
{
    uint32_t t0 = esp_cpu_get_cycle_count();
    unsigned low = 0;
    unsigned guard = 0;
    while ((uint32_t)(esp_cpu_get_cycle_count() - t0) < max_cycles) {
        unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
        if (r < thr) {
            if (++low >= 4u) return true;
        } else {
            low = 0;
        }
        if ((++guard & 255u) == 0u && burst_serial_stop_requested()) {
            *stop = true;
            return false;
        }
    }
    return false;
}

/* Wait until RSSI is at least thr for 4 consecutive polls (or deadline). */
static bool zb_wait_rssi_high(unsigned thr, uint32_t start, uint32_t dur, bool *stop)
{
    unsigned good = 0;
    unsigned guard = 0;
    while ((uint32_t)(esp_cpu_get_cycle_count() - start) < dur) {
        unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
        if (r >= thr) {
            if (++good >= 4u) return true;
        } else {
            good = 0;
        }
        if ((++guard & 255u) == 0u && burst_serial_stop_requested()) {
            *stop = true;
            return false;
        }
    }
    return false;
}

/* ZBTRIGTX <hex> <freq> <amp> <delay_us> <ms> <thr> [skip_ack] [show_bad]:
 * transmit one frame and immediately run the energy-triggered four-bank
 * capture in the same firmware command.  This removes the host/USB round
 * trip after TX and, with skip_ack=1, discards the parent's immediate MAC
 * ACK burst before arming for the queued Transport Key.  A key frame is
 * decoded as ZBFRAME lines; the final ZBTRIGTX summary reports the TX and
 * capture counts. */
static bool zb_trig_tx_command(char *line)
{
    if (strncmp(line, "ZBTRIGTX ", 9)) return false;
    char hex[241];
    unsigned freq = frequency_mhz, amp = 350, delay_us = 50, ms = 50, thr = 25;
    unsigned skip_ack = 1, show_bad = 0;
    int consumed = 0;
    if (sscanf(line + 9, "%240s%n", hex, &consumed) != 1) {
        reply("ERR args\n");
        return true;
    }
    size_t hlen = strlen(hex);
    if (!hlen || (hlen & 1u) || hlen > 240u) {
        reply("ERR hex\n");
        return true;
    }
    for (size_t j = 0; j < hlen; j++) {
        if (hex_nibble(hex[j]) < 0) {
            reply("ERR hex\n");
            return true;
        }
    }
    const char *rest = line + 9 + consumed;
    int got = sscanf(rest, "%u %u %u %u %u %u %u %n",
                     &freq, &amp, &delay_us, &ms, &thr, &skip_ack, &show_bad, &consumed);
    if (got < 5 || !frequency_valid(freq) || amp < 1u || amp > 480u ||
        delay_us > 5000u || ms < 1u || ms > 1000u || thr < 1u || thr > 255u ||
        skip_ack > 1u || show_bad > 1u) {
        reply("ERR args\n");
        return true;
    }

    uint8_t psdu[127];
    unsigned len = 0;
    for (const char *p = hex; p[0] && p[1]; p += 2) {
        int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || len >= 120u) {
            reply("ERR hex\n");
            return true;
        }
        psdu[len++] = (uint8_t)((hi << 4) | lo);
    }
    zb_onchip_init();
    if (len + 2u > sizeof(psdu)) {
        reply("ERR length\n");
        return true;
    }
    len = (unsigned)ieee154_phy_append_fcs(psdu, len);
    const unsigned src_offset = 16u;
    int16_t *iq = (int16_t *)(0x3fcb0000u + src_offset * 4u);
    size_t count = ieee154_phy_modulate(psdu, (uint8_t)len, (int16_t)amp, iq,
                                        16384u - src_offset);
    if (!count) {
        reply("ERR modulate\n");
        return true;
    }
    uint32_t *words = (uint32_t *)(0x3fcb0000u + src_offset * 4u);
    for (unsigned s = 0; s < (unsigned)count; s++) {
        uint32_t v = words[s];
        int i = (int16_t)(v & 0xffffu);
        int q = (int16_t)(v >> 16);
        words[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
    }
    __asm__ volatile("fence rw,rw" ::: "memory");

    /* DATV-exact tune, matching ZBTX FRAME mode 1029. */
    int ch = ((int)freq * 1000 - 2407000 + 2500) / 5000;
    ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
    unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
    set_chanfreq(chan, 0);
    if (freq != chan) phy_set_freq(freq, 0);
    stop_tx_tone(1);
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    force_rx_gain(0, 40, 0);
    frequency_mhz = freq;

    /* Bounded RSSI/energy-detect CCA before keying the transmitter. */
    {
        unsigned waited_us = 0;
        while (waited_us < 8000u) {
            uint32_t st = esp_cpu_get_cycle_count();
            uint32_t limit = 1000u * 160u;
            bool clear = false;
            while ((uint32_t)(esp_cpu_get_cycle_count() - st) < limit) {
                unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
                if (r < 24u) {
                    clear = true;
                    break;
                }
            }
            if (clear) break;
            waited_us += 1000u;
        }
    }

    rx_filter_apply();
    zb_ring_mark_triggered_sentinels();
    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t owner_val = (saved_owner & ~7u) | 2u | 8u;
    volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
    uint32_t tx_cycles = 0;
    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(0x60033d90u, 0);
    dac[0] = 0;
    tx_fence();
    rom_force_txon(1);
    REG_WRITE(SRAM_OWNER_REG, owner_val);
    tx_fence();
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
    tx_fence();
    uint32_t c0 = esp_cpu_get_cycle_count();
    tx_frame_loop(dac, words, (unsigned)count, 40u, delay_us * 160u);
    tx_cycles = esp_cpu_get_cycle_count() - c0;
    rom_pbus_xpd_tx_off();
    rom_force_txon(0);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    fast_rx_restore();
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);
    rx_ready = true;

    uint32_t start = esp_cpu_get_cycle_count();
    uint32_t dur = ms * 160000u;
    bool stop = false;
    unsigned triggers = 0, ack_seen = 0, max_rssi = 0;
    uint32_t ack_cycles = 0;
    struct zb_trig_tx_ctx ctx = {0};

    /* Clear any residual TX energy before classifying the first burst. */
    (void)zb_wait_rssi_low(thr, 320000u, &stop);
    if (skip_ack && !stop) {
        uint32_t ack_t0 = esp_cpu_get_cycle_count();
        if (zb_wait_rssi_high(thr, start, dur, &stop)) {
            ack_seen = 1;
            ack_t0 = esp_cpu_get_cycle_count();
            (void)zb_wait_rssi_low(thr, 240000u, &stop);
            ack_cycles = esp_cpu_get_cycle_count() - ack_t0;
        }
    }

    while (!stop && (uint32_t)(esp_cpu_get_cycle_count() - start) < dur) {
        if (!zb_wait_rssi_high(thr, start, dur, &stop)) break;
        if (stop) break;
        triggers++;
        struct zb_ring2_info info;
        if (!zb_ring2_capture_triggered(&info)) {
            rx_filter_restore();
            return true;
        }
        if (info.max_rssi > max_rssi) max_rssi = info.max_rssi;
        ctx.stop = false;
        zb_ring2_decode(&info, show_bad != 0, zb_trig_tx_emit, &ctx);
        if (ctx.stop) break;
        if (!zb_wait_rssi_low(thr, 480000u, &stop)) {
            /* Keep waiting for a quiet gap, bounded by the overall window. */
            while (!stop && (uint32_t)(esp_cpu_get_cycle_count() - start) < dur) {
                if (zb_wait_rssi_low(thr, 160000u, &stop)) break;
            }
            if (stop) break;
        }
        zb_ring_mark_triggered_sentinels();
    }
    rx_filter_restore();
    char answer[220];
    snprintf(answer, sizeof(answer),
             "ZBTRIGTX len=%u freq=%u amp=%u delay_us=%u ms=%u thr=%u"
             " skip_ack=%u tx_cyc=%" PRIu32 " ack=%u ack_cyc=%" PRIu32
             " trig=%u frames=%u max_rssi=%u stop=%u\n",
             len, freq, amp, delay_us, ms, thr, skip_ack, tx_cycles,
             ack_seen, ack_cycles, triggers, ctx.frames, max_rssi, (unsigned)ctx.stop);
    reply(answer);
    return true;
}

/* ZBTXRX <hex> <freq> <amp> <delay_us> <ms> [thr] [min_len] [show_bad] [ed2]:
 * transmit one frame, then run RSSI-triggered alternating decimated captures
 * (~6 ms of 4 MS/s IQ each) for the given window.  A cheap block-energy
 * precheck skips the PHY header scan for captures that contain only noise or
 * a short ACK; captures with a sustained frame are header-checked and, if the
 * PSDU length is at least min_len, fully decoded and emitted as ZBFRAME
 * lines. */
static bool zb_trig_rx_command(char *line)
{
    if (strncmp(line, "ZBTXRX ", 7)) return false;
    char hex[241];
    unsigned freq = frequency_mhz, amp = 350, delay_us = 50, ms = 150, thr = 30;
    unsigned min_run = 20, show_bad = 0, ed2 = 160000;
    int consumed = 0;
    if (sscanf(line + 7, "%240s%n", hex, &consumed) != 1) {
        reply("ERR args\n");
        return true;
    }
    size_t hlen = strlen(hex);
    if (!hlen || (hlen & 1u) || hlen > 240u) {
        reply("ERR hex\n");
        return true;
    }
    for (size_t j = 0; j < hlen; j++) {
        if (hex_nibble(hex[j]) < 0) {
            reply("ERR hex\n");
            return true;
        }
    }
    const char *rest = line + 7 + consumed;
    int got = sscanf(rest, "%u %u %u %u %u %u %u %u %n",
                     &freq, &amp, &delay_us, &ms, &thr, &min_run, &show_bad, &ed2, &consumed);
    if (got < 4 || !frequency_valid(freq) || amp < 1u || amp > 480u ||
        delay_us > 5000u || ms < 1u || ms > 1000u || thr < 1u || thr > 255u ||
        min_run < 1u || min_run > 1000u || show_bad > 1u || ed2 < 1u || ed2 > 1000000u) {
        reply("ERR args\n");
        return true;
    }

    uint8_t psdu[127];
    unsigned len = 0;
    for (const char *p = hex; p[0] && p[1]; p += 2) {
        int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || len >= 120u) {
            reply("ERR hex\n");
            return true;
        }
        psdu[len++] = (uint8_t)((hi << 4) | lo);
    }
    zb_onchip_init();
    if (len + 2u > sizeof(psdu)) {
        reply("ERR length\n");
        return true;
    }
    len = (unsigned)ieee154_phy_append_fcs(psdu, len);
    const unsigned src_offset = 16u;
    int16_t *iq = (int16_t *)(0x3fcb0000u + src_offset * 4u);
    size_t count = ieee154_phy_modulate(psdu, (uint8_t)len, (int16_t)amp, iq,
                                        16384u - src_offset);
    if (!count) {
        reply("ERR modulate\n");
        return true;
    }
    uint32_t *words = (uint32_t *)(0x3fcb0000u + src_offset * 4u);
    for (unsigned s = 0; s < (unsigned)count; s++) {
        uint32_t v = words[s];
        int i = (int16_t)(v & 0xffffu);
        int q = (int16_t)(v >> 16);
        words[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
    }
    __asm__ volatile("fence rw,rw" ::: "memory");

    int ch = ((int)freq * 1000 - 2407000 + 2500) / 5000;
    ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
    unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
    set_chanfreq(chan, 0);
    if (freq != chan) phy_set_freq(freq, 0);
    stop_tx_tone(1);
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    force_rx_gain(0, 40, 0);
    frequency_mhz = freq;

    {
        unsigned waited_us = 0;
        while (waited_us < 8000u) {
            uint32_t st = esp_cpu_get_cycle_count();
            uint32_t limit = 1000u * 160u;
            bool clear = false;
            while ((uint32_t)(esp_cpu_get_cycle_count() - st) < limit) {
                unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
                if (r < 24u) {
                    clear = true;
                    break;
                }
            }
            if (clear) break;
            waited_us += 1000u;
        }
    }

    rx_filter_apply();
    zb_ring_mark_triggered_sentinels();
    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t owner_val = (saved_owner & ~7u) | 2u | 8u;
    volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
    uint32_t tx_cycles = 0;
    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(0x60033d90u, 0);
    dac[0] = 0;
    tx_fence();
    rom_force_txon(1);
    REG_WRITE(SRAM_OWNER_REG, owner_val);
    tx_fence();
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
    tx_fence();
    uint32_t c0 = esp_cpu_get_cycle_count();
    tx_frame_loop(dac, words, (unsigned)count, 40u, delay_us * 160u);
    tx_cycles = esp_cpu_get_cycle_count() - c0;
    rom_pbus_xpd_tx_off();
    rom_force_txon(0);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    fast_rx_restore();
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);
    rx_ready = true;

    uint32_t start = esp_cpu_get_cycle_count();
    uint32_t dur = ms * 160000u;
    bool stop = false;
    unsigned triggers = 0, headers = 0, decodes = 0, skipped = 0, max_rssi = 0;
    unsigned max_run_seen = 0, max_hdr_len = 0, max_last_end = 0;
    unsigned truncated = 0, overflows = 0;
    uint32_t max_mean_d2 = 0, max_peak_d2 = 0;
    uint32_t max_alt_cyc = 0, max_alt_dec = 0;
    unsigned aborts = 0;
    struct zb_trig_tx_ctx ctx = {0};

    /* Do not wait for RSSI to fall first: the TX RSSI latch lasts for
     * milliseconds and can swallow the parent ACK/queued key.  The first
     * capture starts unconditionally right after TX so a weak or late TX
     * latch cannot make the RSSI trigger fire in the middle of the parent's
     * ACK or queued frame (which would miss the PHR).  Later captures are
     * RSSI-triggered. */
    bool first_capture = true;
    while (!stop && (uint32_t)(esp_cpu_get_cycle_count() - start) < dur) {
        if (!first_capture) {
            if (!zb_wait_rssi_high(thr, start, dur, &stop)) break;
            if (stop) break;
        }
        first_capture = false;
        triggers++;
        struct zb_alt_info info;
        if (!zb_alt_capture(&info, false)) {
            rx_filter_restore();
            return true;
        }
        if (info.max_rssi > max_rssi) max_rssi = info.max_rssi;
        if (info.max_dec_cyc > max_alt_dec) max_alt_dec = info.max_dec_cyc;
        if (info.total_cyc > max_alt_cyc) max_alt_cyc = info.total_cyc;
        if (info.overflow) overflows++;
        unsigned active = 0, last_end = 0;
        uint32_t mean_d2 = 0, peak_d2 = 0;
        unsigned run = zb_alt_energy_run(&info, ed2, &active, &mean_d2, &peak_d2, &last_end);
        if (run > max_run_seen) max_run_seen = run;
        if (mean_d2 > max_mean_d2) max_mean_d2 = mean_d2;
        if (peak_d2 > max_peak_d2) max_peak_d2 = peak_d2;
        if (last_end > max_last_end) max_last_end = last_end;
        unsigned hdr_len = 0, need_end = 0;
        bool has_hdr = false;
        /* A PSDU of min_run bytes occupies (6+min_run)*128 4 MS/s samples,
         * i.e. (6+min_run)*2 energy blocks of 16 us.  Allow 12 blocks of
         * margin for partial edge blocks and fading. */
        unsigned min_blocks = (min_run + 6u) * 2u;
        min_blocks = min_blocks > 12u ? min_blocks - 12u : 1u;
        if (run >= min_blocks) {
            unsigned max_out = last_end + 512u;
            if (max_out > info.total_samples) max_out = info.total_samples;
            has_hdr = zb_alt_decode_header(&info, max_out, min_run, &hdr_len, &need_end);
        }
        if (has_hdr) {
            headers++;
            if (hdr_len > max_hdr_len) max_hdr_len = hdr_len;
        }
        if (has_hdr && hdr_len >= min_run && need_end <= info.total_samples) {
            decodes++;
            ctx.stop = false;
            zb_alt_decode(&info, show_bad != 0, zb_trig_tx_emit, &ctx);
            if (ctx.stop) break;
        } else {
            if (has_hdr && need_end > info.total_samples) truncated++;
            skipped++;
        }
    }
    rx_filter_restore();
    char answer[384];
    snprintf(answer, sizeof(answer),
             "ZBTXRX len=%u freq=%u amp=%u delay_us=%u ms=%u thr=%u min_len=%u ed2=%u"
             " tx_cyc=%" PRIu32 " trig=%u abort=%u hdr=%u dec=%u skip=%u trunc=%u"
             " frames=%u max_rssi=%u max_hdr_len=%u max_run=%u max_end=%u"
             " max_mean_d2=%" PRIu32 " max_peak_d2=%" PRIu32
             " alt_cyc=%" PRIu32 " alt_dec=%" PRIu32 " ovf=%u stop=%u\n",
             len, freq, amp, delay_us, ms, thr, min_run, ed2, tx_cycles,
             triggers, aborts, headers, decodes, skipped, truncated, ctx.frames,
             max_rssi, max_hdr_len, max_run_seen, max_last_end, max_mean_d2,
             max_peak_d2, max_alt_cyc, max_alt_dec, overflows, (unsigned)ctx.stop);
    reply(answer);
    return true;
}

/* Hold a constant DAC word (CW carrier at the LO) for a while. Used to
 * check externally whether the C3 TX actually radiates: a strong carrier on
 * Wi-Fi channel 1 must desensitise a nearby RTL8188EUS scan there. */
static void tx_cw_test(unsigned freq_mhz, unsigned ms, uint32_t word) {
    int ch = ((int)freq_mhz * 1000 - 2407000 + 2500) / 5000;
    ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
    unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
    set_chanfreq(chan, 0);
    if (freq_mhz != chan) phy_set_freq(freq_mhz, 0);
    stop_tx_tone(1);
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    force_rx_gain(0, 40, 0);
    frequency_mhz = freq_mhz;
    rx_ready = false;

    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t owner_val = (saved_owner & ~7u) | 2u | 8u;
    volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
    uint32_t key_pre, key_on, key_off;

    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(0x60033d90u, 0);
    dac[0] = 0;
    tx_fence();
    key_pre = REG_READ(0x60006110u);
    rom_force_txon(1);
    key_on = REG_READ(0x60006110u);
    REG_WRITE(SRAM_OWNER_REG, owner_val);
    tx_fence();
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
    REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
    tx_fence();
    dac[0] = word;
    tx_fence();
    /* Leave the critical section while holding the carrier so interrupts and
     * the watchdog keep running; no other command can run (serial server is
     * blocked in this handler) and the replay engine keeps the word. */
    taskEXIT_CRITICAL(&capture_mux);
    for (unsigned left = ms; left > 0; ) {
        unsigned chunk = left > 10u ? 10u : left;
        vTaskDelay(pdMS_TO_TICKS(chunk));
        left -= chunk;
    }
    taskENTER_CRITICAL(&capture_mux);
    rom_pbus_xpd_tx_off();
    rom_force_txon(0);
    key_off = REG_READ(0x60006110u);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);

    txcal_work_mode();
    rom_pbus_workmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_on(1);
    rom_set_rxclk_en(1);
    force_rx_gain(0, 40, 0);
    char answer[200];
    snprintf(answer, sizeof(answer),
             "ZBTX CW freq=%u ms=%u word=%05" PRIx32 " key=%08" PRIx32 ">%08" PRIx32 ">%08" PRIx32 "\n",
             freq_mhz, ms, word, key_pre, key_on, key_off);
    reply(answer);
}

/* mode bits: 1 enable loopback before force_txon, 2 enable loopback after
 * force_txon, 4 monitor only (RSSI/CCA, no ADC), 8 skip timed sample loop,
 * 32 alternate loopback gain, 64 use lower bank (owner without bit3),
 * 128 capture after the stream (held last word), 256 skip txcal_work_mode,
 * 1024 vendor rx_on(0) before loopback enable, 2048 skip DAC trigger,
 * 4096 skip rom_force_txon(1), 8192 skip ADC capture, 16384 DATV-exact
 * tune/leave (no rx_recalibrate/gain_apply/rx_lo_select). */
static bool tx_held_test(unsigned n, unsigned freq_mhz, unsigned msps, unsigned pattern,
                         unsigned mode, uint32_t *status_out, unsigned *elapsed_us_out,
                         unsigned *cap_us_out, bool *cap_done_out, uint32_t *samples,
                         unsigned sample_count, uint32_t *stats) {
    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t pat[32];
    for (unsigned j = 0; j < 32u; j++) pat[j] = tx_test_word(j, pattern);
    bool lower = (mode & 64u) != 0;
    volatile uint32_t *dac = (volatile uint32_t *)(lower ? 0x3fca0000u : 0x3fcb0000u);
    uint32_t owner_val = (saved_owner & ~7u) | 2u | (lower ? 0u : 8u);
    bool use_loopback = (mode & 3u) != 0;
    bool loop_after_key = (mode & 2u) != 0;
    bool monitor = (mode & 4u) != 0;
    bool capture_after = (mode & 128u) != 0;
    bool datv_exact = (mode & 16384u) != 0;
    uint32_t period = (uint32_t)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ / msps;

    if (datv_exact) {
        /* DATV tune(): nearest Wi-Fi channel calibration, then exact PLL. */
        int ch = ((int)freq_mhz * 1000 - 2407000 + 2500) / 5000;
        ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
        unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
        set_chanfreq(chan, 0);
        if (freq_mhz != chan) phy_set_freq(freq_mhz, 0);
        stop_tx_tone(1);
        rom_pbus_workmode();
        rom_pbus_xpd_tx_off();
        rom_pbus_xpd_rx_on(1);
        rom_set_rxclk_en(1);
        force_rx_gain(0, 40, 0);
    } else {
        /* Normal RX bring-up, identical to DATV's tune(): RX on, TX off, tone off. */
        frequency_mhz = freq_mhz;
        rx_ready = false;
        prepare_rx();
    }
    rx_ready = false;

    bool lb_on = false;
    if (use_loopback && !loop_after_key) {
        if (mode & 1024u) { rom_pbus_xpd_rx_off(); rom_pbus_xpd_rx_on(0); }
        if (mode & 32u) rom_set_loopback_gain(0, 464, 0);
        else rom_set_loopback_gain(0, 0x104, 128);
        rom_loopback_mode_en(1);
        lb_on = true;
    }

    const uint32_t cap_n = 4096u;
    uint32_t capctrl = 0x80000000u | cap_n | BIT(15); /* ADC 40 MS/s */
    bool cap_done = false;
    unsigned cap_us = 0;
    uint32_t play = 0;
    int mon_rmin = 100000, mon_rmax = -100000, mon_cmin = 100000, mon_cmax = -100000;

    /* Sentinel both halves so we can tell whether the ADC engine really
     * wrote during held DAC replay, and into which bank. */
    {
        volatile uint32_t *lo = (volatile uint32_t *)0x3fca0000u;
        volatile uint32_t *hi = (volatile uint32_t *)0x3fcb0000u;
        for (unsigned j = 0; j < cap_n; j++) {
            lo[j] = 0xdead0000u | j;
            hi[j] = 0xdead0000u | j;
        }
        tx_fence();
    }

    bool do_adc = !monitor && !(mode & 8192u);
    uint32_t snap_pre = REG_READ(0x60006110u);
    taskENTER_CRITICAL(&capture_mux);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    dac[0] = 0; /* no stale replay word during RF enable (DATV) */
    tx_fence();
    if (!(mode & 4096u)) rom_force_txon(1);
    uint32_t snap_on = REG_READ(0x60006110u);
    if (use_loopback && loop_after_key) {
        if (mode & 1024u) { rom_pbus_xpd_rx_off(); rom_pbus_xpd_rx_on(0); }
        if (mode & 32u) rom_set_loopback_gain(0, 464, 0);
        else rom_set_loopback_gain(0, 0x104, 128);
        rom_loopback_mode_en(1);
        lb_on = true;
    }
    REG_WRITE(SRAM_OWNER_REG, owner_val);
    tx_fence();
    /* The dump config register is an ADC-dump setting, not part of the DATV
     * replay sequence; only touch it for the loopback diagnostic path. */
    if (do_adc) REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
    if (!(mode & 2048u)) {
        /* Held one-word replay: count=1, hold bit19=1, then run bit31. */
        REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
        REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
        REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
        tx_fence();
    }
    uint32_t snap_6000 = REG_READ(0x60006000u);
    uint32_t snap_6040 = REG_READ(0x60006040u);

    int64_t t0 = esp_timer_get_time();
    if (mode & 8u) dac[0] = pat[0];
    if (do_adc && !capture_after) {
        REG_WRITE(ZB_TX_ADC, capctrl);
        REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
        REG_WRITE(ZB_TX_ADC, capctrl);
    }
    if (!(mode & 8u)) tx_held_loop(dac, pat, n, period);
    if (do_adc && capture_after) {
        int64_t c0 = esp_timer_get_time();
        REG_WRITE(ZB_TX_ADC, capctrl);
        REG_WRITE(ZB_TX_ADC, capctrl | BIT(19));
        REG_WRITE(ZB_TX_ADC, capctrl);
        while (!(REG_READ(ZB_TX_ADC) & BIT(18)) && esp_timer_get_time() - c0 < 20000) {}
        cap_done = (REG_READ(ZB_TX_ADC) & BIT(18)) != 0;
        cap_us = (unsigned)(esp_timer_get_time() - c0);
    } else if (do_adc) {
        int64_t c0 = esp_timer_get_time();
        while (!(REG_READ(ZB_TX_ADC) & BIT(18)) && esp_timer_get_time() - c0 < 20000) {}
        cap_done = (REG_READ(ZB_TX_ADC) & BIT(18)) != 0;
        cap_us = (unsigned)(esp_timer_get_time() - c0);
    }
    if (monitor) {
        for (unsigned i = 0; i < 32u; i++) {
            int r = phy_get_rssi();
            int c = phy_get_cca();
            if (r < mon_rmin) mon_rmin = r;
            if (r > mon_rmax) mon_rmax = r;
            if (c < mon_cmin) mon_cmin = c;
            if (c > mon_cmax) mon_cmax = c;
            if (i < sample_count)
                samples[i] = ((uint32_t)r & 0xffffu) | (((uint32_t)c & 0xffu) << 16);
            esp_rom_delay_us(200);
        }
        cap_done = true;
    }
    play = REG_READ(ZB_TX_PLAY);
    unsigned elapsed = (unsigned)(esp_timer_get_time() - t0);

    /* DATV shutdown order: mute RF before stopping replay. */
    rom_pbus_xpd_tx_off();
    if (!(mode & 4096u)) rom_force_txon(0);
    uint32_t snap_off = REG_READ(0x60006110u);
    dac[0] = 0;
    REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);

    if (lb_on) rom_loopback_mode_en(0);
    if (datv_exact) {
        if (!(mode & 256u)) txcal_work_mode();
        rom_pbus_workmode();
        rom_pbus_xpd_tx_off();
        rom_pbus_xpd_rx_on(1);
        rom_set_rxclk_en(1);
        force_rx_gain(0, 40, 0);
    } else {
        if (!(mode & 256u)) txcal_work_mode();
        rx_ready = false;
        prepare_rx();
    }
    uint32_t snap_after = REG_READ(0x60006110u);

    const uint32_t *buf = (const uint32_t *)dac;
    const uint32_t *up = (const uint32_t *)0x3fcb0000u;
    const uint32_t *lo = (const uint32_t *)0x3fca0000u;
    unsigned up_changed = 0, lo_changed = 0;
    for (unsigned j = 1; j < cap_n; j++) {
        if (up[j] != (0xdead0000u | j)) up_changed++;
        if (lo[j] != (0xdead0000u | j)) lo_changed++;
    }
    if (stats) {
        stats[6] = tx_pbus_rd(4, 1);
        stats[7] = tx_pbus_rd(5, 1);
        stats[8] = tx_pbus_rd(0, 1);
        stats[9] = tx_pbus_rd(1, 1);
        stats[10] = tx_pbus_rd(1, 2);
        stats[11] = tx_pbus_rd(4, 2);
        stats[12] = up_changed;
        stats[13] = lo_changed;
        stats[14] = up[1];
        stats[15] = lo[1];
        stats[16] = snap_pre;
        stats[17] = snap_on;
        stats[18] = snap_off;
        stats[19] = snap_after;
        stats[20] = snap_6000;
        stats[21] = snap_6040;
        stats[22] = REG_READ(0x60033d90u);
    }
    if (monitor) {
        if (stats) {
            stats[0] = (uint32_t)(mon_rmin + 1024);
            stats[1] = (uint32_t)(mon_rmax + 1024);
            stats[3] = (uint32_t)(mon_cmin + 1024);
            stats[4] = (uint32_t)(mon_cmax + 1024);
            stats[5] = REG_READ(0x6001c050u);
        }
    } else {
        unsigned imn = 0x3ffu, imx = 0, qmn = 0x3ffu, qmx = 0, distinct = 0;
        for (unsigned j = 1; j < cap_n; j++) { /* index 0 collides with held DAC word */
            uint32_t w = buf[j];
            if (j - 1 < sample_count) samples[j - 1] = w;
            unsigned i = w & 0x3ffu, q = (w >> 10) & 0x3ffu;
            if (i < imn) imn = i;
            if (i > imx) imx = i;
            if (q < qmn) qmn = q;
            if (q > qmx) qmx = q;
            bool seen = false;
            for (unsigned k = 1; k < j && k < 64u; k++) if (buf[k] == w) { seen = true; break; }
            if (!seen) distinct++;
        }
        if (stats) {
            stats[0] = imn; stats[1] = imx; stats[2] = qmn; stats[3] = qmx;
            stats[4] = distinct; stats[5] = buf[1];
        }
    }
    if (status_out) *status_out = play;
    if (elapsed_us_out) *elapsed_us_out = elapsed;
    if (cap_us_out) *cap_us_out = cap_us;
    if (cap_done_out) *cap_done_out = cap_done;
    return cap_done;
}

/* Run one bounded DAC playback of n words from 0x3fcb0000. Returns true if
 * the hardware done bit appeared. */
static bool tx_playback(unsigned n, unsigned loops, bool rate80, unsigned freq_mhz, unsigned backoff,
                        int owner_low, uint32_t extra_ctrl,
                        uint32_t *status_out, unsigned *elapsed_us_out) {
    tx_vendor_init();
    (void)backoff;
    uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
    uint32_t play_done = 0;
    unsigned elapsed = 0;
    bool done = false;

    taskENTER_CRITICAL(&capture_mux);
    /* Match esp-sdr's validated C3 transmit sequence: power up the transmit
     * chain with the stock CW tone on Wi-Fi channel 1, retune to the exact
     * requested frequency, then stop only the tone generator while the PA
     * remains enabled. txcal_debuge_mode() inside the tone call intentionally
     * leaves RX disabled, so it must never be used for loopback capture. */
    esp_phy_wifi_tx_tone(1, 1, 80);
    tx_tune(freq_mhz);
    stop_tx_tone(1);
    REG_WRITE(ZB_TX_ADC, 0);
    REG_WRITE(ZB_TX_PLAY, 0);
    if (owner_low >= 0) REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | (unsigned)owner_low);
    else REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | 8u);
    tx_fence();

    uint32_t control = n | ((loops & 255u) << 20) | BIT(19) | extra_ctrl;
    if (rate80) control |= BIT(15);
    int64_t start = esp_timer_get_time();
    REG_WRITE(ZB_TX_PLAY, control);
    tx_fence();
    REG_WRITE(ZB_TX_PLAY, control | BIT(31));
    tx_fence();
    while (!(REG_READ(ZB_TX_PLAY) & BIT(18)) && esp_timer_get_time() - start < 20000) {}
    done = (REG_READ(ZB_TX_PLAY) & BIT(18)) != 0;
    play_done = REG_READ(ZB_TX_PLAY);
    elapsed = (unsigned)(esp_timer_get_time() - start);
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(ZB_TX_ADC, 0);
    esp_phy_wifi_tx_tone(0, 1, 80);
    REG_WRITE(SRAM_OWNER_REG, saved_owner);
    tx_fence();
    taskEXIT_CRITICAL(&capture_mux);

    /* Re-establish the RX front end and gain state after using the radio. */
    rx_ready = false;
    prepare_rx();

    if (status_out) *status_out = play_done;
    if (elapsed_us_out) *elapsed_us_out = elapsed;
    return done;
}

static void tx_restore_rx(void) {
    REG_WRITE(ZB_TX_PLAY, 0);
    REG_WRITE(ZB_TX_ADC, 0);
    esp_phy_wifi_tx_tone(0, 1, 80);
    rx_ready = false;
    prepare_rx();
}

static bool zb_tx_command(char *line) {
    if (strcmp(line, "ZBTX") && strncmp(line, "ZBTX ", 5)) return false;
    if (!strcmp(line, "ZBTX FUNC")) {
        /* Diagnostic: dump the runtime PHY function table so ROM wrappers can
         * be mapped back to symbols in the firmware map. */
        uint32_t table = REG_READ(0x3fcdf5b8u);
        char answer[160];
        snprintf(answer, sizeof(answer), "ZBTX FUNC p=%08" PRIx32 "\n", table);
        reply(answer);
        for (unsigned base = 0; base < 164; base += 8) {
            int off = 0;
            for (unsigned j = 0; j < 8 && base + j < 164; j++) {
                uint32_t v = *(volatile uint32_t *)(table + (base + j) * 4u);
                off += snprintf(answer + off, sizeof(answer) - (size_t)off, "%03u:%08" PRIx32 " ",
                                (base + j) * 4u, v);
            }
            off += snprintf(answer + off, sizeof(answer) - (size_t)off, "\n");
            reply(answer);
        }
        return true;
    }
    if (!strcmp(line, "ZBTX RW")) {
        char answer[400];
        snprintf(answer, sizeof(answer),
                 "ZBTX RW 60006000=%08" PRIx32 " 60006004=%08" PRIx32 " 60006040=%08" PRIx32
                 " 60006044=%08" PRIx32 " 6000604c=%08" PRIx32 " 60006050=%08" PRIx32
                 " 60006110=%08" PRIx32 " 600061e4=%08" PRIx32 " 6001c000=%08" PRIx32
                 " 6001c004=%08" PRIx32 " 6001c01c=%08" PRIx32 " 6001c050=%08" PRIx32
                 " 6001c06c=%08" PRIx32 " 6001c080=%08" PRIx32 " 6001c0f0=%08" PRIx32
                 " 60033d5c=%08" PRIx32 " 60033d60=%08" PRIx32 " 60033d64=%08" PRIx32
                 " 60033d90=%08" PRIx32 " 600c1020=%08" PRIx32 "\n",
                 REG_READ(0x60006000u), REG_READ(0x60006004u), REG_READ(0x60006040u),
                 REG_READ(0x60006044u), REG_READ(0x6000604cu), REG_READ(0x60006050u),
                 REG_READ(0x60006110u), REG_READ(0x600061e4u), REG_READ(0x6001c000u),
                 REG_READ(0x6001c004u), REG_READ(0x6001c01cu), REG_READ(0x6001c050u),
                 REG_READ(0x6001c06cu), REG_READ(0x6001c080u), REG_READ(0x6001c0f0u),
                 REG_READ(0x60033d5cu), REG_READ(0x60033d60u), REG_READ(0x60033d64u),
                 REG_READ(0x60033d90u), REG_READ(SRAM_OWNER_REG));
        reply(answer);
        return true;
    }
    if (!strncmp(line, "ZBTX MEM ", 9)) {
        unsigned addr, n;
        char extra;
        if (sscanf(line, "ZBTX MEM %x %u %c", &addr, &n, &extra) == 2 && n >= 1 && n <= 128) {
            char answer[420];
            for (unsigned i = 0; i < n; i += 8) {
                int off = snprintf(answer, sizeof(answer), "MEM %08x:", addr + i * 4u);
                for (unsigned j = 0; j < 8 && i + j < n; j++)
                    off += snprintf(answer + off, sizeof(answer) - (size_t)off, " %08" PRIx32,
                                    *(volatile uint32_t *)(addr + (i + j) * 4u));
                off += snprintf(answer + off, sizeof(answer) - (size_t)off, "\n");
                reply(answer);
            }
            return true;
        }
    }
    if (!strncmp(line, "ZBTX R ", 7)) {
        unsigned addr;
        char extra;
        if (sscanf(line, "ZBTX R %x %c", &addr, &extra) == 1) {
            char answer[64];
            snprintf(answer, sizeof(answer), "R %08x=%08" PRIx32 "\n", addr, REG_READ(addr));
            reply(answer);
            return true;
        }
    }
    if (!strncmp(line, "ZBTX W ", 7)) {
        unsigned addr, val;
        char extra;
        if (sscanf(line, "ZBTX W %x %x %c", &addr, &val, &extra) == 2) {
            REG_WRITE(addr, (uint32_t)val);
            char answer[64];
            snprintf(answer, sizeof(answer), "W %08x=%08" PRIx32 "\n", addr, REG_READ(addr));
            reply(answer);
            return true;
        }
    }
    if (!strcmp(line, "ZBTX INIT")) {
        tx_vendor_init();
        reply("ZBTX INIT OK\n");
        return true;
    }
    if (!strcmp(line, "ZBTX RFTEST")) {
        /* Run the vendor certification-test initialization sequence locally,
         * then leave RX ready for capture. */
        esp_wifi_power_domain_on();
        esp_phy_rftest_config(1);
        tx_rftest_init();
        tx_vendor_ready = true;
        rx_ready = false;
        prepare_rx();
        reply("ZBTX RFTEST OK\n");
        return true;
    }
    if (!strcmp(line, "ZBTX STOP")) {
        tx_restore_rx();
        reply("ZBTX STOP OK\n");
        return true;
    }
    if (!strcmp(line, "ZBTX STAT")) {
        char answer[320];
        snprintf(answer, sizeof(answer),
                 "ZBTX STAT adc=%08" PRIx32 " play=%08" PRIx32 " owner=%08" PRIx32
                 " r6000=%08" PRIx32 " r6110=%08" PRIx32 " r6040=%08" PRIx32
                 " r6044=%08" PRIx32 " r604c=%08" PRIx32 " r6050=%08" PRIx32
                 " r61e4=%08" PRIx32 " init=%u\n",
                 REG_READ(ZB_TX_ADC), REG_READ(ZB_TX_PLAY), REG_READ(SRAM_OWNER_REG),
                 REG_READ(0x60006000u), REG_READ(0x60006110u), REG_READ(0x60006040u),
                 REG_READ(0x60006044u), REG_READ(0x6000604cu), REG_READ(0x60006050u),
                 REG_READ(0x600061e4u), (unsigned)tx_vendor_ready);
        reply(answer);
        return true;
    }
    if (!strcmp(line, "ZBTX BANK")) {
        uint32_t saved = REG_READ(SRAM_OWNER_REG);
        volatile uint32_t *lo = (volatile uint32_t *)0x3fca0000u;
        volatile uint32_t *hi = (volatile uint32_t *)0x3fcb0000u;
        lo[0] = 0x11111111u; lo[1] = 0x22222222u;
        hi[0] = 0x33333333u; hi[1] = 0x44444444u;
        tx_fence();
        REG_WRITE(SRAM_OWNER_REG, (saved & ~7u) | 2u | 8u);
        tx_fence();
        uint32_t rlo0 = lo[0], rlo1 = lo[1], rhi0 = hi[0], rhi1 = hi[1];
        lo[0] = 0xaaaaaaaa; hi[0] = 0xbbbbbbbb;
        tx_fence();
        uint32_t wlo0 = lo[0], whi0 = hi[0];
        REG_WRITE(SRAM_OWNER_REG, saved);
        tx_fence();
        char answer[200];
        snprintf(answer, sizeof(answer),
                 "ZBTX BANK saved=%08" PRIx32 " rlo=%08" PRIx32 ",%08" PRIx32
                 " rhi=%08" PRIx32 ",%08" PRIx32 " wlo=%08" PRIx32 " whi=%08" PRIx32 "\n",
                 saved, rlo0, rlo1, rhi0, rhi1, wlo0, whi0);
        reply(answer);
        return true;
    }
    if (!strcmp(line, "ZBTX PBUS") || !strcmp(line, "ZBTX DEBUGE") || !strcmp(line, "ZBTX WORK")) {
        if (!strcmp(line, "ZBTX DEBUGE")) txcal_debuge_mode();
        else if (!strcmp(line, "ZBTX WORK")) txcal_work_mode();
        char answer[220];
        snprintf(answer, sizeof(answer),
                 "ZBTX PBUS 4,1=%" PRIu32 " 5,1=%" PRIu32 " 0,1=%" PRIu32 " 1,1=%" PRIu32 " 1,2=%" PRIu32 " 4,2=%" PRIu32 " r6110=%08" PRIx32
                 " r6000=%08" PRIx32 " r6040=%08" PRIx32 " r61e4=%08" PRIx32 "\n",
                 tx_pbus_rd(4, 1), tx_pbus_rd(5, 1), tx_pbus_rd(0, 1), tx_pbus_rd(1, 1),
                 tx_pbus_rd(1, 2), tx_pbus_rd(4, 2), REG_READ(0x60006110u),
                 REG_READ(0x60006000u), REG_READ(0x60006040u), REG_READ(0x600061e4u));
        reply(answer);
        return true;
    }
    unsigned n, rate = 40, freq = frequency_mhz, backoff = 0;
    char extra;
    if (sscanf(line, "ZBTX RAMP %u %u %u %u %c", &n, &rate, &freq, &backoff, &extra) >= 1) {
        if (n < 1 || n > ZB_TX_WORDS || (rate != 40 && rate != 80) || !frequency_valid(freq) || backoff > 255) {
            reply("ERR args\n");
            return true;
        }
        for (unsigned j = 0; j < n; j++) IQ_BUFFER[j] = (j >> 3) + 256u;
        tx_fence();
        uint32_t status;
        unsigned elapsed;
        bool done = tx_playback(n, 1, rate == 80, freq, backoff, -1, 0, &status, &elapsed);
        char answer[200];
        snprintf(answer, sizeof(answer),
                 "ZBTX RAMP n=%u rate=%u freq=%u backoff=%u done=%u us=%u play=%08" PRIx32 "\n",
                 n, rate, freq, backoff, (unsigned)done, elapsed, status);
        reply(answer);
        return true;
    }
    /* ZBTX LOOP <pattern> <mode> [rate] [freq] [loops] [n] [seq]: loopback test */
    {
        unsigned pattern, mode, rate = 40, freq = frequency_mhz, loops = 8, n = 4096, seq = 0;
        int got = sscanf(line, "ZBTX LOOP %u %u %u %u %u %u %u",
                         &pattern, &mode, &rate, &freq, &loops, &n, &seq);
        if (got >= 2) {
            if (pattern > 6 || (rate != 40 && rate != 80) || !frequency_valid(freq) ||
                loops < 1 || loops > 255 || n < 1 || n > ZB_TX_WORDS || seq > 3) {
                reply("ERR args\n");
                return true;
            }
            uint32_t status;
            unsigned elapsed, cap_us;
            bool cap_done;
            uint32_t s[32], st[12];
            tx_loop_test(n, rate == 80, freq, loops, pattern, mode, seq, &status, &elapsed, &cap_us,
                         &cap_done, s, 32, st);
            char answer[512];
            int off = snprintf(answer, sizeof(answer),
                 "ZBTX LOOP pat=%u mode=%u seq=%u rate=%u freq=%u loops=%u n=%u cap_done=%u cap_us=%u tx_us=%u play=%08" PRIx32
                 " i=%" PRIu32 "..%" PRIu32 " q=%" PRIu32 "..%" PRIu32 " d=%" PRIu32
                 " pb=%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 "\n",
                               pattern, mode, seq, rate, freq, loops, n, (unsigned)cap_done, cap_us, elapsed,
                               status, st[0], st[1], st[2], st[3], st[4],
                               st[6], st[7], st[8], st[9], st[10], st[11]);
            for (unsigned j = 0; j < 16 && off < (int)sizeof(answer) - 16; j++)
                off += snprintf(answer + off, sizeof(answer) - (size_t)off, "%08" PRIx32 "%c",
                                s[j], j == 15 ? '\n' : ' ');
            reply(answer);
            return true;
        }
    }
    /* ZBTX CW <freq> <ms> [word_hex]: held-word CW carrier for RF presence tests */
    if (!strncmp(line, "ZBTX CW ", 8)) {
        unsigned freq = frequency_mhz, ms = 100, word = 0x15e;
        int got = sscanf(line, "ZBTX CW %u %u %x %c", &freq, &ms, &word, &extra);
        if (got >= 2 && frequency_valid(freq) && ms >= 1 && ms <= 5000 && word <= 0xfffff) {
            tx_cw_test(freq, ms, (uint32_t)word);
            return true;
        }
        reply("ERR args\n");
        return true;
    }
    /* ZBTX DUAL <hex1> <hex2> <freq> <amp> <gap_us> [delay_us]: two frames
     * from one firmware command with an exact gap (ACK + queued key tests). */
    if (!strncmp(line, "ZBTX DUAL ", 10)) {
        char hex1[241], hex2[241];
        unsigned freq = frequency_mhz, amp = 350, gap_us = 0, delay_us = 50;
        int consumed = 0;
        if (sscanf(line + 10, "%240s %240s%n", hex1, hex2, &consumed) != 2) {
            reply("ERR args\n");
            return true;
        }
        size_t h1 = strlen(hex1), h2 = strlen(hex2);
        if (!h1 || (h1 & 1u) || h1 > 240u || !h2 || (h2 & 1u) || h2 > 240u) {
            reply("ERR hex\n");
            return true;
        }
        for (size_t j = 0; j < h1; j++) if (hex_nibble(hex1[j]) < 0) { reply("ERR hex\n"); return true; }
        for (size_t j = 0; j < h2; j++) if (hex_nibble(hex2[j]) < 0) { reply("ERR hex\n"); return true; }
        const char *rest = line + 10 + consumed;
        int got = sscanf(rest, "%u %u %u %u", &freq, &amp, &gap_us, &delay_us);
        if (got < 2 || !frequency_valid(freq) || amp < 1u || amp > 480u ||
            gap_us > 20000u || delay_us > 5000u) {
            reply("ERR args\n");
            return true;
        }
        tx_pair_test(hex1, hex2, freq, amp, gap_us, delay_us);
        return true;
    }
    /* ZBTX REPLY <hex1> <hex2> <freq> <amp> <wait_us> <gap_us> [thr] [timeout_ms]:
     * energy-triggered two-frame TX helper (stock parent ACK+response timing). */
    if (!strncmp(line, "ZBTX REPLY ", 11)) {
        char hex1[241], hex2[241];
        unsigned freq = frequency_mhz, amp = 350, wait_us = 1000, gap_us = 640;
        unsigned thr = 45, timeout_ms = 1000;
        int consumed = 0;
        if (sscanf(line + 11, "%240s %240s%n", hex1, hex2, &consumed) != 2) {
            reply("ERR args\n");
            return true;
        }
        size_t h1 = strlen(hex1), h2 = strlen(hex2);
        if (!h1 || (h1 & 1u) || h1 > 240u || !h2 || (h2 & 1u) || h2 > 240u) {
            reply("ERR hex\n");
            return true;
        }
        for (size_t j = 0; j < h1; j++) if (hex_nibble(hex1[j]) < 0) { reply("ERR hex\n"); return true; }
        for (size_t j = 0; j < h2; j++) if (hex_nibble(hex2[j]) < 0) { reply("ERR hex\n"); return true; }
        const char *rest = line + 11 + consumed;
        int got = sscanf(rest, "%u %u %u %u %u %u", &freq, &amp, &wait_us, &gap_us,
                         &thr, &timeout_ms);
        if (got < 4 || !frequency_valid(freq) || amp < 1u || amp > 480u ||
            wait_us > 100000u || gap_us > 20000u || thr < 1u || thr > 255u ||
            timeout_ms < 1u || timeout_ms > 10000u) {
            reply("ERR args\n");
            return true;
        }
        tx_reply_test(hex1, hex2, freq, amp, wait_us, gap_us, thr, timeout_ms);
        return true;
    }
    /* ZBTX FRAME <hex> [freq] [amp] [mode] [delay_us] [sniff]: real 802.15.4 frame TX + fast RX capture */
    if (!strncmp(line, "ZBTX FRAME ", 11)) {
        char hex[241];
        unsigned freq = frequency_mhz, amp = 350, mode = 0, delay_us = 50, sniff = 0;
        int consumed = 0;
        if (sscanf(line + 11, "%240s%n", hex, &consumed) != 1) {
            reply("ERR args\n");
            return true;
        }
        size_t hlen = strlen(hex);
        if (!hlen || (hlen & 1u) || hlen > 240u) {
            reply("ERR hex\n");
            return true;
        }
        for (size_t j = 0; j < hlen; j++) {
            if (hex_nibble(hex[j]) < 0) {
                reply("ERR hex\n");
                return true;
            }
        }
        const char *rest = line + 11 + consumed;
        unsigned parsed = 0;
        int n = 0;
        if (sscanf(rest, "%u %u %u %u %u %n", &freq, &amp, &mode, &delay_us, &sniff, &n) == 5) parsed = 5;
        else if (sscanf(rest, "%u %u %u %u %n", &freq, &amp, &mode, &delay_us, &n) == 4) parsed = 4;
        else if (sscanf(rest, "%u %u %u %n", &freq, &amp, &mode, &n) == 3) parsed = 3;
        else if (sscanf(rest, "%u %u %n", &freq, &amp, &n) == 2) parsed = 2;
        else if (sscanf(rest, "%u %n", &freq, &n) == 1) parsed = 1;
        (void)parsed;
        if (!frequency_valid(freq) || amp < 1 || amp > 480 || mode > 8191 || delay_us > 5000 ||
            sniff > 64) {
            reply("ERR args\n");
            return true;
        }
        tx_frame_test(hex, freq, amp, mode, delay_us, sniff, 1u, 0u, 0u, false);
        return true;
    }
    /* ZBTX BURST <hex> [freq] [amp] [mode] [delay_us] [count] [gap_us] [jitter_us]:
     * modulate once, then key/unkey count copies with LCG-jittered gaps. */
    if (!strncmp(line, "ZBTX BURST ", 11)) {
        char hex[241];
        unsigned freq = frequency_mhz, amp = 350, mode = 0, delay_us = 50;
        unsigned count = 1, gap_us = 0, jitter_us = 0;
        int consumed = 0;
        if (sscanf(line + 11, "%240s%n", hex, &consumed) != 1) {
            reply("ERR args\n");
            return true;
        }
        size_t hlen = strlen(hex);
        if (!hlen || (hlen & 1u) || hlen > 240u) {
            reply("ERR hex\n");
            return true;
        }
        for (size_t j = 0; j < hlen; j++) {
            if (hex_nibble(hex[j]) < 0) {
                reply("ERR hex\n");
                return true;
            }
        }
        const char *rest = line + 11 + consumed;
        int got = sscanf(rest, "%u %u %u %u %u %u %u %n",
                         &freq, &amp, &mode, &delay_us, &count, &gap_us, &jitter_us, &consumed);
        if (got < 1 || got > 7 || !frequency_valid(freq) || amp < 1 || amp > 480 ||
            mode > 8191 || delay_us > 5000 || count < 1 || count > 2048 ||
            gap_us > 100000 || jitter_us > 100000) {
            reply("ERR args\n");
            return true;
        }
        tx_frame_test(hex, freq, amp, mode, delay_us, 0, count, gap_us, jitter_us, true);
        return true;
    }
    /* ZBTX HELD <pattern> <mode> [freq] [msps] [n]: DATV-style held DAC replay */
    {
        unsigned pattern, mode, freq = frequency_mhz, msps = 4, n = 4096;
        int got = sscanf(line, "ZBTX HELD %u %u %u %u %u %c", &pattern, &mode, &freq, &msps, &n, &extra);
        if (got >= 2) {
            if (pattern > 6 || mode > 65535 || !frequency_valid(freq) ||
                (msps != 2 && msps != 4 && msps != 8) || n < 1 || n > 32768) {
                reply("ERR args\n");
                return true;
            }
            uint32_t status;
            unsigned elapsed, cap_us;
            bool cap_done;
            uint32_t s[32] = {0}, st[24] = {0};
            tx_held_test(n, freq, msps, pattern, mode, &status, &elapsed, &cap_us,
                         &cap_done, s, 32, st);
            char answer[800];
            int off = snprintf(answer, sizeof(answer),
                 "ZBTX HELD pat=%u mode=%u freq=%u msps=%u n=%u cap_done=%u cap_us=%u tx_us=%u play=%08" PRIx32
                 " i=%" PRIu32 "..%" PRIu32 " q=%" PRIu32 "..%" PRIu32 " d=%" PRIu32 " s1=%08" PRIx32
                 " uc=%" PRIu32 " lc=%" PRIu32 " u1=%08" PRIx32 " l1=%08" PRIx32
                 " pb=%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32
                 " key=%08" PRIx32 ">%08" PRIx32 ">%08" PRIx32 ">%08" PRIx32
                 " r6000=%08" PRIx32 " r6040=%08" PRIx32 " r3d90=%08" PRIx32 "\n",
                               pattern, mode, freq, msps, n, (unsigned)cap_done, cap_us, elapsed, status,
                               st[0], st[1], st[2], st[3], st[4], st[5],
                               st[12], st[13], st[14], st[15],
                               st[6], st[7], st[8], st[9], st[10], st[11],
                               st[16], st[17], st[18], st[19], st[20], st[21], st[22]);
            for (unsigned j = 0; j < 16 && off < (int)sizeof(answer) - 16; j++)
                off += snprintf(answer + off, sizeof(answer) - (size_t)off, "%08" PRIx32 "%c",
                                s[j], j == 15 ? '\n' : ' ');
            reply(answer);
            return true;
        }
    }
    /* ZBTX SELF <n> <rate> <freq> <loops> <pattern>: loopback self-capture */
    {
        unsigned n, rate, freq, loops, pattern;
        unsigned flags = 0, stage = 99;
        int got = sscanf(line, "ZBTX SELF %u %u %u %u %u %u %u", &n, &rate, &freq, &loops, &pattern, &flags, &stage);
        if (got >= 5) {
            if (n < 1 || n > ZB_TX_WORDS || (rate != 40 && rate != 80) || !frequency_valid(freq) ||
                loops < 1 || loops > 255 || pattern > 5 || flags > 255 || stage > 99) {
                reply("ERR args\n");
                return true;
            }
            uint32_t status;
            unsigned elapsed, cap_us;
            bool cap_done;
            uint32_t s[32], st[4];
            tx_self_test(n, rate == 80, freq, loops, pattern, flags, stage, &status, &elapsed, &cap_us,
                         &cap_done, s, 32, st);
            char answer[512];
            int off = snprintf(answer, sizeof(answer),
                 "ZBTX SELF n=%u rate=%u freq=%u loops=%u pat=%u fl=%u st=%u cap_done=%u cap_us=%u tx_us=%u play=%08" PRIx32 " i=%" PRIu32 "..%" PRIu32 " d=%" PRIu32 "\n",
                               n, rate, freq, loops, pattern, flags, stage, (unsigned)cap_done, cap_us, elapsed, status,
                               st[0], st[1], st[2]);
            for (unsigned j = 0; j < 16 && off < (int)sizeof(answer) - 16; j++)
                off += snprintf(answer + off, sizeof(answer) - (size_t)off, "%08" PRIx32 "%c",
                                s[j], j == 15 ? '\n' : ' ');
            reply(answer);
            return true;
        }
    }
    /* ZBTX RAW <n> <rate> <freq> <backoff> <owner_low|15=none> <loops> <extra_ctrl_hex> */
    {
        unsigned own, loops, extra_hex;
        if (sscanf(line, "ZBTX RAW %u %u %u %u %u %u %x", &n, &rate, &freq, &backoff,
                   &own, &loops, &extra_hex) == 7) {
            if (n < 1 || n > ZB_TX_WORDS || (rate != 40 && rate != 80) ||
                !frequency_valid(freq) || backoff > 255 || own > 15 || loops < 1 || loops > 255) {
                reply("ERR args\n");
                return true;
            }
            for (unsigned j = 0; j < n; j++) IQ_BUFFER[j] = (j >> 3) + 256u;
            tx_fence();
            uint32_t status;
            unsigned elapsed;
            bool done = tx_playback(n, loops, rate == 80, freq, backoff,
                                    own == 15 ? -1 : (int)own, extra_hex, &status, &elapsed);
            char answer[240];
            snprintf(answer, sizeof(answer),
                     "ZBTX RAW n=%u rate=%u freq=%u backoff=%u own=%u loops=%u extra=%x done=%u us=%u play=%08" PRIx32 "\n",
                     n, rate, freq, backoff, own, loops, extra_hex, (unsigned)done, elapsed, status);
            reply(answer);
            return true;
        }
    }
    reply("ERR args\n");
    return true;
}

/* ZBKEY [NWK <32hex> [seq] [level] | LINK <32hex> | CLEAR]: configure the
 * Zigbee keys used to decrypt captured NWK/APS frames. */
static int zb_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool zb_parse_key_hex(const char *hex, uint8_t out[16])
{
    if (!hex || strlen(hex) != 32u) return false;
    for (unsigned i = 0; i < 16u; i++) {
        int hi = zb_hex_nibble(hex[2u * i]);
        int lo = zb_hex_nibble(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool zb_parse_hex64(const char *hex, uint64_t *out)
{
    if (!hex || strlen(hex) != 16u) return false;
    uint64_t v = 0;
    for (unsigned i = 0; i < 16u; i++) {
        int n = zb_hex_nibble(hex[i]);
        if (n < 0) return false;
        v = (v << 4) | (uint64_t)n;
    }
    *out = v;
    return true;
}

static char *zb_next_token(char **cursor)
{
    char *p = *cursor;
    while (*p == ' ') p++;
    if (*p == '\0') {
        *cursor = p;
        return NULL;
    }
    char *start = p;
    while (*p != '\0' && *p != ' ') p++;
    if (*p != '\0') {
        *p++ = '\0';
    }
    *cursor = p;
    return start;
}

static bool zb_key_command(char *line)
{
    if (!strcmp(line, "ZBKEY?")) {
        char out[200];
        zb_onchip_describe_keys(out, sizeof(out));
        reply(out);
        return true;
    }
    if (strncmp(line, "ZBKEY", 5) || (line[5] != '\0' && line[5] != ' ')) return false;

    char work[128];
    strncpy(work, line, sizeof(work) - 1u);
    work[sizeof(work) - 1u] = '\0';
    char *cursor = work;
    (void)zb_next_token(&cursor); /* "ZBKEY" */
    char *kind = zb_next_token(&cursor);
    char *arg1 = zb_next_token(&cursor);
    char *arg2 = zb_next_token(&cursor);
    char *arg3 = zb_next_token(&cursor);
    char *extra = zb_next_token(&cursor);
    uint8_t key[16];

    if (!kind) {
        reply("ERR args\n");
        return true;
    }
    if (!strcmp(kind, "CLEAR") && !arg1) {
        zb_onchip_clear_nwk_key();
        zb_onchip_clear_link_key();
        zb_onchip_set_tc_ext(0, false);
        reply("ZBKEY CLEAR OK\n");
        return true;
    }
    if (!strcmp(kind, "NWK") && arg1 && !extra) {
        if (!zb_parse_key_hex(arg1, key)) {
            reply("ERR args\n");
            return true;
        }
        unsigned seq = 0, level = 5;
        if (arg2) {
            char *end = NULL;
            unsigned long v = strtoul(arg2, &end, 0);
            if (!end || *end != '\0' || v > 255u) {
                reply("ERR args\n");
                return true;
            }
            seq = (unsigned)v;
        }
        if (arg3) {
            char *end = NULL;
            unsigned long v = strtoul(arg3, &end, 0);
            if (!end || *end != '\0' || v > 7u) {
                reply("ERR args\n");
                return true;
            }
            level = (unsigned)v;
        }
        zb_onchip_set_nwk_key(key, (uint8_t)seq, (uint8_t)level);
        reply("ZBKEY NWK OK\n");
        return true;
    }
    if (!strcmp(kind, "LINK") && arg1 && !arg2) {
        if (!zb_parse_key_hex(arg1, key)) {
            reply("ERR args\n");
            return true;
        }
        zb_onchip_set_link_key(key);
        reply("ZBKEY LINK OK\n");
        return true;
    }
    if (!strcmp(kind, "TC") && arg1 && !arg2) {
        uint64_t ext = 0;
        if (!zb_parse_hex64(arg1, &ext)) {
            reply("ERR args\n");
            return true;
        }
        zb_onchip_set_tc_ext(ext, true);
        reply("ZBKEY TC OK\n");
        return true;
    }
    reply("ERR args\n");
    return true;
}


/* ---- Real-time MAC ACK prototype -----------------------------------------
 * Fast ACK waveform builder.  The O-QPSK waveform of one 32-chip symbol is
 * precomputed for each of the 16 nibbles (64 complex samples plus the two
 * pulse-tail samples that spill into the next symbol).  Pulses from adjacent
 * symbols occupy different I/Q fields, so the fixed preamble/SFD/PHR/FCF
 * part is built once and every ACK only fills the six variable tail symbols
 * (seq + FCS), about 384 packed sample words. */
/* The ACK waveform lives high in the block 1 upper bank so a ZBTXZBACK
 * transmission from word 16 (up to ~80-byte PSDU) cannot overwrite the
 * prebuilt fixed preamble before the listener arms. */
#define ZBACK_ACK_WORD  11200u
#define ZBACK_TAB_ADDR  0x3fcd6000u
#define ZBACK_SPILL_ADDR 0x3fcd7080u
static const uint8_t zback_ack_fixed[8] = {0, 0, 0, 0, 0xA7, 5, 0x02, 0x00};

static void zback_pack_word(int16_t i, int16_t q, uint32_t *out)
{
	*out = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
}

static void zback_build_nibbles(uint32_t *tab, int16_t amp)
{
	int16_t pulse[4] = {
		0,
		(int16_t)((int32_t)amp * 707 / 1000),
		amp,
		(int16_t)((int32_t)amp * 707 / 1000),
	};
	for (unsigned nib = 0; nib < 16u; nib++) {
		int16_t sm[66u * 2u];
		for (unsigned j = 0; j < 66u * 2u; j++) {
			sm[j] = 0;
		}
		uint32_t chips = ieee154_phy_chips((int)nib);
		for (unsigned c = 0; c < 32u; c++) {
			bool set = ((chips >> (31u - c)) & 1u) != 0;
			for (unsigned p = 0; p < 4u; p++) {
				unsigned idx = 2u * c + p;
				int16_t delta = set ? pulse[p] : (int16_t)(-pulse[p]);
				sm[2u * idx + (c & 1u)] += delta;
			}
		}
		uint32_t *own = &tab[nib * 64u];
		for (unsigned j = 0; j < 64u; j++) {
			zback_pack_word(sm[2u * j], sm[2u * j + 1u], &own[j]);
		}
		uint32_t *spill = &tab[1024u + nib * 2u];
		zback_pack_word(sm[128u], sm[129u], &spill[0]);
		zback_pack_word(sm[130u], sm[131u], &spill[1]);
	}
}

/* Write nbytes bytes (2 symbols each) using the nibble table. Returns the
 * two spill words for the next symbol in spill[0..1]. */
static void zback_put_bytes(uint32_t *dst, const uint8_t *bytes, unsigned nbytes,
			    const uint32_t *tab, uint32_t spill[2])
{
	for (unsigned b = 0; b < nbytes; b++) {
		uint8_t value = bytes[b];
		for (unsigned nib = 0; nib < 2u; nib++) {
			unsigned n = (value >> (4u * nib)) & 0xfu;
			const uint32_t *own = &tab[n * 64u];
			const uint32_t *sp = &tab[1024u + n * 2u];
			dst[0] = own[0] | spill[0];
			dst[1] = own[1] | spill[1];
			for (unsigned j = 2u; j < 64u; j++) {
				dst[j] = own[j];
			}
			spill[0] = sp[0];
			spill[1] = sp[1];
			dst += 64u;
		}
	}
}

static void zback_prepare_fixed(int16_t amp)
{
	uint32_t *tab = (uint32_t *)ZBACK_TAB_ADDR;
	if (!zback_tab_valid || zback_tab_amp != amp) {
		zback_build_nibbles(tab, amp);
		zback_tab_valid = true;
		zback_tab_amp = amp;
	}
	uint32_t spill[2] = {0, 0};
	uint32_t *dest = (uint32_t *)(0x3fcb0000u + ZBACK_ACK_WORD * 4u);
	zback_put_bytes(dest, zback_ack_fixed, 8u, tab, spill);
	uint32_t *base_spill = (uint32_t *)ZBACK_SPILL_ADDR;
	base_spill[0] = spill[0];
	base_spill[1] = spill[1];
}

static unsigned zback_build_ack(uint8_t seq, int16_t amp)
{
	(void)amp;
	uint8_t ack[5] = {0x02u, 0x00u, seq, 0u, 0u};
	ieee154_phy_append_fcs(ack, 3u);
	uint8_t tail[3] = {ack[2], ack[3], ack[4]};
	const uint32_t *tab = (const uint32_t *)ZBACK_TAB_ADDR;
	const uint32_t *base_spill = (const uint32_t *)ZBACK_SPILL_ADDR;
	uint32_t *dest = (uint32_t *)(0x3fcb0000u + ZBACK_ACK_WORD * 4u);
	uint32_t spill[2] = {base_spill[0], base_spill[1]};
	zback_put_bytes(&dest[1024], tail, 3u, tab, spill);
	dest[1408] = spill[0];
	dest[1409] = spill[1];
	dest[1410] = 0;
	dest[1411] = 0;
	return 1412u;
}

/*
 * Polls the PHY RSSI status register for frame energy, snapshots only the
 * first few hundred microseconds of the frame into 0x3fcb0000, decodes the
 * MAC header early, and keys the DAC with a synthesized 5-byte ACK timed to
 * the frame's end.  The header decision callback stops the PHY as soon as
 * the destination address (or, with flags&1, the PAN of an extended-address
 * MAC command) has been checked. */
struct zback_cfg {
	unsigned freq_mhz;
	uint16_t pan;
	uint64_t ext;
	uint16_t short_addr;
	unsigned amp;
	unsigned thr;
	unsigned flags;
	unsigned nwords;
};

struct zback_dec {
	const struct zback_cfg *cfg;
	bool decided;
	bool accept;
	uint8_t seq;
	struct zb_onchip_hdr hdr;
};

static bool zback_decide(const struct zb_onchip_hdr *h, void *user)
{
	struct zback_dec *d = user;
	if (h->have < 2u) {
		return false;
	}
	uint16_t fcf = (uint16_t)(h->bytes[0] | ((uint16_t)h->bytes[1] << 8));
	unsigned type = fcf & 7u;
	bool ackreq = ((fcf >> 5) & 1u) != 0;
	bool seq_suppress = ((fcf >> 8) & 1u) != 0;
	unsigned dst_mode = (fcf >> 10) & 3u;
	if (type == 2u || !ackreq || seq_suppress || (dst_mode != 2u && dst_mode != 3u)) {
		d->decided = true;
		d->accept = false;
		return true;
	}
	bool quick_ext_cmd = dst_mode == 3u && type == 3u && (d->cfg->flags & 1u);
	unsigned src_mode = (fcf >> 14) & 3u;
	bool ultra_ext_cmd = dst_mode == 3u && src_mode == 3u && type == 3u &&
			     (d->cfg->flags & 2u) &&
			     (h->len == 27u || h->len == 29u);
	if (ultra_ext_cmd) {
		if (h->have < 3u) {
			return false;
		}
		d->decided = true;
		d->accept = true;
		d->seq = h->bytes[2];
		d->hdr = *h;
		return true;
	}
	unsigned need = 3u + 2u + (dst_mode == 2u ? 2u : (quick_ext_cmd ? 0u : 8u));
	if (h->have < 3u + 2u) {
		return false;
	}
	uint16_t pan = (uint16_t)(h->bytes[3] | ((uint16_t)h->bytes[4] << 8));
	if (d->cfg->pan != 0xffffu && pan != d->cfg->pan) {
		d->decided = true;
		d->accept = false;
		return true;
	}
	if (h->have < need) {
		return false;
	}
	bool match;
	if (dst_mode == 2u) {
		uint16_t dst = (uint16_t)(h->bytes[5] | ((uint16_t)h->bytes[6] << 8));
		match = dst == d->cfg->short_addr;
	} else if (quick_ext_cmd) {
		match = true;
	} else {
		uint64_t dst = 0;
		for (unsigned i = 0; i < 8u; i++) {
			dst |= (uint64_t)h->bytes[5u + i] << (8u * i);
		}
		match = dst == d->cfg->ext;
	}
	d->decided = true;
	d->accept = match;
	if (match) {
		d->seq = h->bytes[2];
		d->hdr = *h;
	}
	return true;
}

static void zback_wait_low(unsigned thr, uint32_t max_cycles)
{
	uint32_t t0 = esp_cpu_get_cycle_count();
	unsigned low = 0;
	while ((uint32_t)(esp_cpu_get_cycle_count() - t0) < max_cycles) {
		unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
		if (r < thr) {
			if (++low >= 4u) {
				return;
			}
		} else {
			low = 0;
		}
	}
}

struct zback_result {
	unsigned triggers, no_done, no_hdr, rejected, accepted, acks, late;
	uint32_t last_seq, last_len, last_end;
	uint32_t last_trig, last_cap, last_dec, last_mod;
	uint32_t last_ackoff, last_framestart, last_r;
	int32_t last_readyoff, last_keyoff;
	uint32_t last_arm, last_arm_r;
};

static void zback_listen(const struct zback_cfg *cfg, unsigned ms,
			 struct zback_result *res)
{
	memset(res, 0, sizeof(*res));
	unsigned triggers = 0, no_done = 0, no_hdr = 0, rejected = 0, accepted = 0;
	unsigned acks = 0, late = 0;
	uint32_t last_seq = 0, last_len = 0, last_end = 0;
	uint32_t last_trig = 0, last_cap = 0, last_dec = 0, last_mod = 0;
	uint32_t last_ackoff = 0, last_framestart = 0, last_r = 0;
	int32_t last_readyoff = 0, last_keyoff = 0;
	uint32_t loop_start = esp_cpu_get_cycle_count();
	uint32_t loop_dur = ms * 160000u;

	while ((uint32_t)(esp_cpu_get_cycle_count() - loop_start) < loop_dur) {
		unsigned rv = 0;
		bool hit = false;
		unsigned good = 0;
		while ((uint32_t)(esp_cpu_get_cycle_count() - loop_start) < loop_dur) {
			uint32_t rr = REG_READ(0x6001c06cu);
			rv = (rr >> 8) & 0xffu;
			if (rv >= cfg->thr) {
				if (++good >= 4u) {
					hit = true;
					break;
				}
			} else {
				good = 0;
			}
		}
		if (!hit) {
			break;
		}
		triggers++;
		last_r = rv;
		bool done = false;
		uint32_t trig_cyc = 0, done_cyc = 0;
		taskENTER_CRITICAL(&capture_mux);
		uint32_t owner = REG_READ(SRAM_OWNER_REG);
		REG_WRITE(ZB_TX_ADC, 0);
		REG_WRITE(0x60033d90u, (1u << 6) | (2u << 12) | (3u << 18));
		REG_WRITE(SRAM_OWNER_REG, (owner & ~7u) | 2u);
		tx_fence();
		uint32_t ctrl = 0x80000000u | cfg->nwords | BIT(16);
		REG_WRITE(ZB_TX_ADC, ctrl);
		trig_cyc = esp_cpu_get_cycle_count();
		REG_WRITE(ZB_TX_ADC, ctrl | BIT(19));
		REG_WRITE(ZB_TX_ADC, ctrl);
		uint32_t t0 = esp_cpu_get_cycle_count();
		while (!(REG_READ(ZB_TX_ADC) & BIT(18)) &&
		       (uint32_t)(esp_cpu_get_cycle_count() - t0) < 16000000u) {}
		done = (REG_READ(ZB_TX_ADC) & BIT(18)) != 0;
		done_cyc = esp_cpu_get_cycle_count();
		REG_WRITE(ZB_TX_ADC, 0);
		REG_WRITE(SRAM_OWNER_REG, owner);
		tx_fence();
		last_trig = trig_cyc;
		last_cap = done_cyc - trig_cyc;
		if (!done) {
			taskEXIT_CRITICAL(&capture_mux);
			no_done++;
			zback_wait_low(cfg->thr, 800000u);
			continue;
		}
		struct zback_dec dec;
		memset(&dec, 0, sizeof(dec));
		dec.cfg = cfg;
		struct zb_onchip_hdr hdr;
		uint32_t d0 = esp_cpu_get_cycle_count();
		const uint32_t *cap_words = (const uint32_t *)0x3fca0000u;
		bool got_hdr = zb_onchip_decode_header(cap_words, cfg->nwords, 16000000u,
						       zback_decide, &dec, &hdr);
		uint32_t d1 = esp_cpu_get_cycle_count();
		last_dec = d1 - d0;
		if (!got_hdr || !dec.decided) {
			taskEXIT_CRITICAL(&capture_mux);
			no_hdr++;
			zback_wait_low(cfg->thr, 16000u);
			continue;
		}
		if (!dec.accept) {
			taskEXIT_CRITICAL(&capture_mux);
			rejected++;
			if (hdr.end_pos > 0u && hdr.end_pos <= 18000u) {
				uint32_t rej_end = trig_cyc + hdr.end_pos * 40u;
				while ((int32_t)(esp_cpu_get_cycle_count() - rej_end) < 0 &&
				       (uint32_t)(esp_cpu_get_cycle_count() - loop_start) < loop_dur) {}
			}
			zback_wait_low(cfg->thr, 16000u);
			continue;
		}
		accepted++;
		last_seq = dec.seq;
		last_len = dec.hdr.len;
		last_end = dec.hdr.end_pos;
		last_framestart = (uint32_t)dec.hdr.frame_start;

		/* Frame end in CPU cycles: 4 MS/s sample = 40 cycles at 160 MHz. */
		uint32_t frame_end = trig_cyc + dec.hdr.end_pos * 40u;

		/* Synthesize the ACK into the persistent upper-bank area. */
		uint32_t m0 = esp_cpu_get_cycle_count();
		unsigned nsamp = zback_build_ack(dec.seq, (int16_t)cfg->amp);
		tx_fence();
		uint32_t m1 = esp_cpu_get_cycle_count();
		uint32_t *words = (uint32_t *)(0x3fcb0000u + ZBACK_ACK_WORD * 4u);
		last_mod = m1 - m0;
		last_readyoff = (int32_t)(m1 - frame_end);

		/* IEEE 802.15.4 aTurnaroundTime = 12 symbols = 192 us.  A +4 us
		 * calibration offset matches stock EFR32 Imm-ACK timing (~190 us
		 * over the air, ZBTXRX start ~525 samples) so stock parents finish
		 * TX->RX turnaround before our preamble begins. */
		const unsigned ack_delay_us = 196u;
		const unsigned settle_us = 50u;
		uint32_t target = frame_end + ack_delay_us * 160u;
		uint32_t key_at = target - settle_us * 160u;
		while ((int32_t)(esp_cpu_get_cycle_count() - key_at) < 0) {}
		uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
		volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
		REG_WRITE(ZB_TX_ADC, 0);
		REG_WRITE(ZB_TX_PLAY, 0);
		REG_WRITE(0x60033d90u, 0);
		dac[0] = 0;
		tx_fence();
		rom_force_txon(1);
		REG_WRITE(SRAM_OWNER_REG, (saved_owner & ~7u) | 2u | 8u);
		tx_fence();
		REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
		REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
		REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
		tx_fence();
		uint32_t n0 = esp_cpu_get_cycle_count();
		last_keyoff = (int32_t)(n0 - frame_end);
		uint32_t delay_cycles = (int32_t)(target - n0) > 0 ? target - n0 : 0u;
		if ((int32_t)(n0 - target) > 0) {
			late++;
		}
		tx_frame_loop(dac, words, (unsigned)nsamp, 40u, delay_cycles);
		rom_pbus_xpd_tx_off();
		rom_force_txon(0);
		force_txrx_off(1);
		dac[0] = 0;
		REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
		REG_WRITE(SRAM_OWNER_REG, saved_owner);
		tx_fence();
		taskEXIT_CRITICAL(&capture_mux);
		uint32_t now = esp_cpu_get_cycle_count();
		last_ackoff = (uint32_t)(now - frame_end);
		/* Hold RF off across TX ringdown so 0x6001c06c RSSI does not latch
		 * high before the next capture; 80 us stays well under SIFS (192 us). */
		{
			uint32_t t_end = now + 80u * 160u;
			while ((int32_t)(esp_cpu_get_cycle_count() - t_end) < 0) {}
		}
		force_txrx_off(0);
		fast_rx_restore();
		acks++;
		if (cfg->flags & 4u) {
			break;
		}
		zback_wait_low(cfg->thr, 300000u);
	}
	(void)last_trig;
	(void)last_cap;
	(void)last_dec;
	(void)last_mod;
	(void)last_ackoff;
	rx_filter_restore();
	/* Ensure the front end is left in RX state if the loop ended just after TX. */
	rx_ready = true;
	res->triggers = triggers;
	res->no_done = no_done;
	res->no_hdr = no_hdr;
	res->rejected = rejected;
	res->accepted = accepted;
	res->acks = acks;
	res->late = late;
	res->last_seq = last_seq;
	res->last_len = last_len;
	res->last_end = last_end;
	res->last_trig = last_trig;
	res->last_cap = last_cap;
	res->last_dec = last_dec;
	res->last_mod = last_mod;
	res->last_ackoff = last_ackoff;
	res->last_framestart = last_framestart;
	res->last_r = last_r;
	res->last_readyoff = last_readyoff;
	res->last_keyoff = last_keyoff;
}

static void zback_reply(const char *tag, const struct zback_cfg *cfg,
			unsigned ms, const struct zback_result *r)
{
	char answer[384];
	snprintf(answer, sizeof(answer),
		 "%s ms=%u freq=%u pan=%04x short=%04x amp=%u thr=%u flags=%u n=%u"
		 " trig=%u nodone=%u nohdr=%u rej=%u acc=%u ack=%u late=%u"
		 " last_r=%" PRIu32 " seq=%" PRIu32 " len=%" PRIu32
		 " start=%" PRIu32 " end=%" PRIu32 " cap_cyc=%" PRIu32
		 " dec_cyc=%" PRIu32 " mod_cyc=%" PRIu32 " readyoff=%" PRId32
		 " keyoff=%" PRId32 " ackoff_cyc=%" PRIu32 " armoff=%" PRIu32
		 " arm_r=%" PRIu32 "\n",
		 tag, ms, cfg->freq_mhz, (unsigned)cfg->pan, (unsigned)cfg->short_addr,
		 cfg->amp, cfg->thr, cfg->flags, cfg->nwords,
		 r->triggers, r->no_done, r->no_hdr, r->rejected, r->accepted,
		 r->acks, r->late, r->last_r, r->last_seq, r->last_len,
		 r->last_framestart, r->last_end, r->last_cap, r->last_dec,
		 r->last_mod, r->last_readyoff, r->last_keyoff, r->last_ackoff,
		 r->last_arm, r->last_arm_r);
	reply(answer);
}

static bool zb_ack_command(char *line)
{
	if (strcmp(line, "ZBACK") && strncmp(line, "ZBACK ", 6)) {
		return false;
	}
	unsigned ms, freq, amp, thr = 16u, flags = 1u, nwords = 7168u;
	char pan_s[16], ext_s[24], short_s[16], extra;
	int got = sscanf(line, "ZBACK %u %u %15s %23s %15s %u %u %u %u %c",
			 &ms, &freq, pan_s, ext_s, short_s, &amp, &thr, &flags, &nwords,
			 &extra);
	if (got < 6 || ms < 1u || ms > 10000u || !frequency_valid(freq) ||
	    amp < 1u || amp > 512u || thr < 1u || thr > 255u ||
	    nwords < 512u || nwords > 13000u) {
		reply("ERR args\n");
		return true;
	}
	char *end = NULL;
	unsigned long pan = strtoul(pan_s, &end, 16);
	if (!end || *end || pan > 0xffffu) {
		reply("ERR args\n");
		return true;
	}
	uint64_t ext = 0;
	if (!zb_parse_hex64(ext_s, &ext)) {
		reply("ERR args\n");
		return true;
	}
	end = NULL;
	unsigned long short_addr = strtoul(short_s, &end, 16);
	if (!end || *end || short_addr > 0xffffu) {
		reply("ERR args\n");
		return true;
	}
	struct zback_cfg cfg = {
		.freq_mhz = freq,
		.pan = (uint16_t)pan,
		.ext = ext,
		.short_addr = (uint16_t)short_addr,
		.amp = amp,
		.thr = thr,
		.flags = flags,
		.nwords = nwords,
	};

	zb_onchip_init();
	if (!(rx_ready && frequency_mhz == freq && !rx_recalibration_stale())) {
		frequency_mhz = freq;
		rx_ready = false;
		prepare_rx();
		if (!gain_applied) {
			reply("ERR gain\n");
			return true;
		}
	}
	rx_filter_apply();
	zback_prepare_fixed((int16_t)amp);
	struct zback_result res;
	zback_listen(&cfg, ms, &res);
	zback_reply("ZBACK", &cfg, ms, &res);
	return true;
}

/* ZBTXZBACK <hex> <freq> <amp> <delay_us> <ms> <pan> <ext> <short> <thr>
 * [flags] [nwords]: transmit one PSDU and enter the real-time MAC ACK
 * listener in the same firmware command.  This removes the host/USB round
 * trip after TX, which is essential for stock Zigbee parents that send the
 * association response within a few milliseconds of the request. */
static bool zb_tx_zback_command(char *line)
{
	if (strncmp(line, "ZBTXZBACK ", 10)) {
		return false;
	}
	char hex[241];
	unsigned freq = frequency_mhz, amp = 350, delay_us = 50, ms = 100;
	char pan_s[16], ext_s[24], short_s[16];
	unsigned thr = 45u, flags = 1u, nwords = 6400u;
	int consumed = 0;
	if (sscanf(line + 10, "%240s%n", hex, &consumed) != 1) {
		reply("ERR args\n");
		return true;
	}
	size_t hlen = strlen(hex);
	if (!hlen || (hlen & 1u) || hlen > 240u) {
		reply("ERR hex\n");
		return true;
	}
	for (size_t j = 0; j < hlen; j++) {
		if (hex_nibble(hex[j]) < 0) {
			reply("ERR hex\n");
			return true;
		}
	}
	const char *rest = line + 10 + consumed;
	int got = sscanf(rest, "%u %u %u %u %15s %23s %15s %u %u %u %n",
			 &freq, &amp, &delay_us, &ms, pan_s, ext_s, short_s,
			 &thr, &flags, &nwords, &consumed);
	if (got < 8 || !frequency_valid(freq) || amp < 1u || amp > 480u ||
	    delay_us > 5000u || ms < 1u || ms > 10000u || thr < 1u || thr > 255u ||
	    nwords < 512u || nwords > 13000u) {
		reply("ERR args\n");
		return true;
	}
	char *end = NULL;
	unsigned long pan = strtoul(pan_s, &end, 16);
	if (!end || *end || pan > 0xffffu) {
		reply("ERR args\n");
		return true;
	}
	uint64_t ext = 0;
	if (!zb_parse_hex64(ext_s, &ext)) {
		reply("ERR args\n");
		return true;
	}
	end = NULL;
	unsigned long short_addr = strtoul(short_s, &end, 16);
	if (!end || *end || short_addr > 0xffffu) {
		reply("ERR args\n");
		return true;
	}
	struct zback_cfg cfg = {
		.freq_mhz = freq,
		.pan = (uint16_t)pan,
		.ext = ext,
		.short_addr = (uint16_t)short_addr,
		.amp = amp,
		.thr = thr,
		.flags = flags,
		.nwords = nwords,
	};

	uint8_t psdu[127];
	unsigned len = 0;
	for (const char *p = hex; p[0] && p[1]; p += 2) {
		int hi = hex_nibble(p[0]), lo = hex_nibble(p[1]);
		if (hi < 0 || lo < 0 || len >= 120u) {
			reply("ERR hex\n");
			return true;
		}
		psdu[len++] = (uint8_t)((hi << 4) | lo);
	}
	zb_onchip_init();
	if (len + 2u > sizeof(psdu)) {
		reply("ERR length\n");
		return true;
	}
	len = (unsigned)ieee154_phy_append_fcs(psdu, len);
	/* Build the ACK nibble table and fixed preamble before TX.  The high
	 * ZBACK_ACK_WORD offset keeps it intact for normal frames; the rare
	 * longer frame rebuilds it after TX. */
	zback_prepare_fixed((int16_t)amp);
	const unsigned src_offset = 16u;
	int16_t *iq = (int16_t *)(0x3fcb0000u + src_offset * 4u);
	size_t count = ieee154_phy_modulate(psdu, (uint8_t)len, (int16_t)amp, iq,
					    16384u - src_offset);
	if (!count) {
		reply("ERR modulate\n");
		return true;
	}
	uint32_t *words = (uint32_t *)(0x3fcb0000u + src_offset * 4u);
	for (unsigned s = 0; s < (unsigned)count; s++) {
		uint32_t v = words[s];
		int i = (int16_t)(v & 0xffffu);
		int q = (int16_t)(v >> 16);
		words[s] = ((uint32_t)i & 0x3ffu) | (((uint32_t)q & 0x3ffu) << 10);
	}
	__asm__ volatile("fence rw,rw" ::: "memory");

	/* DATV-exact tune, matching ZBTX FRAME mode 1029 and ZBTRIGTX. */
	int ch = ((int)freq * 1000 - 2407000 + 2500) / 5000;
	ch = ch < 1 ? 1 : ch > 13 ? 13 : ch;
	unsigned chan = ch == 14 ? 2484 : 2407 + 5 * (unsigned)ch;
	set_chanfreq(chan, 0);
	if (freq != chan) phy_set_freq(freq, 0);
	stop_tx_tone(1);
	rom_pbus_workmode();
	rom_pbus_xpd_tx_off();
	rom_pbus_xpd_rx_on(1);
	rom_set_rxclk_en(1);
	force_rx_gain(0, 40, 0);
	frequency_mhz = freq;

	/* Bounded RSSI/energy-detect CCA before keying the transmitter. */
	{
		unsigned waited_us = 0;
		while (waited_us < 8000u) {
			uint32_t st = esp_cpu_get_cycle_count();
			uint32_t limit = 1000u * 160u;
			bool clear = false;
			while ((uint32_t)(esp_cpu_get_cycle_count() - st) < limit) {
				unsigned r = (unsigned)((REG_READ(0x6001c06cu) >> 8) & 0xffu);
				if (r < 24u) {
					clear = true;
					break;
				}
			}
			if (clear) break;
			waited_us += 1000u;
		}
	}

	rx_filter_apply();
	uint32_t saved_owner = REG_READ(SRAM_OWNER_REG);
	uint32_t owner_val = (saved_owner & ~7u) | 2u | 8u;
	volatile uint32_t *dac = (volatile uint32_t *)0x3fcb0000u;
	taskENTER_CRITICAL(&capture_mux);
	REG_WRITE(ZB_TX_ADC, 0);
	REG_WRITE(ZB_TX_PLAY, 0);
	REG_WRITE(0x60033d90u, 0);
	dac[0] = 0;
	tx_fence();
	rom_force_txon(1);
	REG_WRITE(SRAM_OWNER_REG, owner_val);
	tx_fence();
	REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
	REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u);
	REG_WRITE(ZB_TX_PLAY, 0x80000u | 1u | BIT(31));
	tx_fence();
	uint32_t tx_done_cyc = tx_frame_loop(dac, words, (unsigned)count, 40u, delay_us * 160u);
	/* Force the RF front-end off immediately after TX so neither TX
	 * ringdown nor the parent's MAC ACK (~192..544 us after TX end) can
	 * saturate the PHY AGC/RSSI latch (0x6001c06c stays high for 10-25 ms
	 * after a strong frame).  rom_pbus_xpd_rx_off() alone does not gate RX
	 * in PBUS workmode; force_txrx_off(1) gates it in hardware and leaves
	 * RSSI clean when restored for the response window. */
	rom_pbus_xpd_tx_off();
	rom_force_txon(0);
	force_txrx_off(1);
	dac[0] = 0;
	REG_WRITE(ZB_TX_PLAY, REG_READ(ZB_TX_PLAY) & ~BIT(31));
	stop_tx_tone(1);
	rom_pbus_workmode();
	REG_WRITE(SRAM_OWNER_REG, saved_owner);
	tx_fence();
	taskEXIT_CRITICAL(&capture_mux);
	rx_ready = false;

	/* The prebuilt fixed ACK preamble sits at ZBACK_ACK_WORD high in the
	 * upper bank; only rebuild it if this frame's waveform reached it. */
	if ((unsigned)count + src_offset > ZBACK_ACK_WORD) {
		zback_prepare_fixed((int16_t)amp);
	}
	/* Let the host resume its sniffer now that the joiner's TX has ended;
	 * the listener below starts in the same firmware handler with no host
	 * round trip. */
	reply("ZBTXZBACK TX\n");
	/* Skip the parent's MAC ACK (~192..544 us after TX end) while RF is
	 * forced off, then restore RX by ~715 us so even a SIFS-spaced response
	 * (>=736 us) is caught with an unlatched RSSI. */
	{
		uint32_t t_end = tx_done_cyc + 680u * 160u;
		while ((int32_t)(esp_cpu_get_cycle_count() - t_end) < 0) {}
	}
	force_txrx_off(0);
	fast_rx_restore();
	uint32_t arm_r = (REG_READ(0x6001c06cu) >> 8) & 0xffu;
	zback_wait_low(cfg.thr, 100u * 160u);
	uint32_t armoff = esp_cpu_get_cycle_count() - tx_done_cyc;
	struct zback_result res;
	zback_listen(&cfg, ms, &res);
	res.last_arm = armoff;
	res.last_arm_r = arm_r;
	zback_reply("ZBTXZBACK", &cfg, ms, &res);
	return true;
}


/* ZBED <ms> [thr]: poll the PHY RSSI/CCA status registers while in RX mode
 * and report their range and transition count. With thr, also report high
 * episodes and the longest continuous high episode in microseconds. Used to
 * test whether a cheap energy-detect poll can trigger a capture before a long
 * frame arrives and how noisy a channel is. */
static bool zb_energy_command(char *line) {
    unsigned ms, thr = 0;
    char extra;
    if (strncmp(line, "ZBED ", 5) && strcmp(line, "ZBED")) return false;
    if (sscanf(line, "ZBED %u %u %c", &ms, &thr, &extra) < 1 ||
        ms < 1 || ms > 5000 || thr > 255u) {
        reply("ERR args\n");
        return true;
    }
    prepare_rx();
    rx_filter_apply();
    uint32_t t0 = esp_cpu_get_cycle_count();
    uint32_t dur = ms * 160000u;
    int rmin = 9999, rmax = -9999, cmin = 9999, cmax = -9999;
    int pr = -9999, pc = -9999;
    unsigned n = 0, rchg = 0, ccnt = 0, first_us = 0;
    bool in_hi = false;
    uint32_t hi_start = 0, max_hi = 0, hi_reads = 0;
    unsigned episodes = 0;
    while ((uint32_t)(esp_cpu_get_cycle_count() - t0) < dur) {
        uint32_t rr = REG_READ(0x6001c06cu);
        int r = (int)((rr >> 8) & 0xffu);
        int c = (int)(int8_t)(REG_READ(0x6001c01cu) & 0xffu);
        if (r < rmin) rmin = r;
        if (r > rmax) rmax = r;
        if (c < cmin) cmin = c;
        if (c > cmax) cmax = c;
        if (pr != -9999 && r != pr) {
            rchg++;
            if (!first_us) first_us = (unsigned)((esp_cpu_get_cycle_count() - t0) / 160u) + 1u;
        }
        if (pc != -9999 && c != pc) {
            ccnt++;
        }
        if (thr) {
            uint32_t now = esp_cpu_get_cycle_count();
            if (r >= (int)thr) {
                if (!in_hi) {
                    in_hi = true;
                    hi_start = now;
                    episodes++;
                }
                hi_reads++;
            } else if (in_hi) {
                in_hi = false;
                uint32_t d = now - hi_start;
                if (d > max_hi) max_hi = d;
            }
        }
        pr = r;
        pc = c;
        n++;
    }
    if (thr && in_hi) {
        uint32_t now = esp_cpu_get_cycle_count();
        uint32_t d = now - hi_start;
        if (d > max_hi) max_hi = d;
    }
    char answer[260];
    snprintf(answer, sizeof(answer),
             "ZBED ms=%u n=%u r=%d..%d c=%d..%d rchg=%u ccnt=%u first_us=%u r0=%d c0=%d"
             " thr=%u hi=%" PRIu32 " episodes=%u max_hi_us=%" PRIu32 "\n",
             ms, n, rmin, rmax, cmin, cmax, rchg, ccnt, first_us, pr, pc,
             thr, hi_reads, episodes, max_hi / 160u);
    reply(answer);
    return true;
}

/* ZBRSSITRACE <ms>: log every change of the PHY RSSI status byte with a
 * microsecond timestamp (diagnostic for trigger timing). */
static bool zb_rssitrace_command(char *line) {
    unsigned ms;
    char extra;
    if (strncmp(line, "ZBRSSITRACE ", 12)) return false;
    if (sscanf(line, "ZBRSSITRACE %u %c", &ms, &extra) != 1 || ms < 1 || ms > 2000) {
        reply("ERR args\n");
        return true;
    }
    prepare_rx();
    rx_filter_apply();
    uint32_t t0 = esp_cpu_get_cycle_count();
    uint32_t dur = ms * 160000u;
    int pr = -9999, pc = -9999;
    uint32_t pr_raw = 0xffffffffu;
    unsigned changes = 0;
    while ((uint32_t)(esp_cpu_get_cycle_count() - t0) < dur) {
        uint32_t rr = REG_READ(0x6001c06cu);
        int r = (int)((rr >> 8) & 0xffu);
        int c = (int)(int8_t)(REG_READ(0x6001c01cu) & 0xffu);
        if (rr != pr_raw || c != pc) {
            pr_raw = rr;
            unsigned us = (unsigned)((esp_cpu_get_cycle_count() - t0) / 160u);
            if (changes < 96u) {
                char out[96];
                snprintf(out, sizeof(out), "RSSIT us=%u r=%d c=%d raw=%08" PRIx32 "\n",
                         us, r, c, rr);
                reply(out);
            }
            changes++;
            pr = r;
            pc = c;
        }
    }
    char answer[96];
    snprintf(answer, sizeof(answer), "RSSIT ms=%u changes=%u last_r=%d last_c=%d\n",
             ms, changes, pr, pc);
    reply(answer);
    return true;
}

/* ZBSCAN <snapshots> [rate_hz] [show_bad]: capture and decode on the chip.
 * snapshots=0 runs until a byte arrives on the active serial port. */
static bool zb_rx_command(char *line) {
    if (!strcmp(line, "ZBRX OFF")) {
        force_txrx_off(1);
        rx_ready = false;
        reply("ZBRX OFF OK\n");
        return true;
    }
    if (!strcmp(line, "ZBRX ON")) {
        force_txrx_off(0);
        fast_rx_restore();
        reply("ZBRX ON OK\n");
        return true;
    }
    return false;
}

static bool zb_command(char *line) {
    if (zb_rx_command(line)) return true;
    if (zb_trig_command(line)) return true;
    if (zb_trig_tx_command(line)) return true;
    if (zb_trig_rx_command(line)) return true;
    if (zb_altcap_command(line)) return true;
    if (zb_rssitrace_command(line)) return true;
    if (zb_tx_zback_command(line)) return true;
    if (zb_ack_command(line)) return true;
    if (zb_energy_command(line)) return true;
    if (!strcmp(line, "ZBPTR")) {
        char local;
        char answer[160];
        snprintf(answer, sizeof(answer), "ZBPTR sp=%08" PRIxPTR " heap_free=%u\n",
                 (uintptr_t)&local,
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
        reply(answer);
        return true;
    }
    if (zb_key_command(line)) return true;
    if (zb_raw_command(line)) return true;
    if (zb_cap2_command(line)) return true;
    if (zb_sniff_command(line)) return true;
    if (zb_tx_command(line)) return true;
    if (!strcmp(line, "ZBSTAT?")) {
        zb_stats_reply();
        return true;
    }
    if (strcmp(line, "ZBSCAN") && strncmp(line, "ZBSCAN ", 7)) return false;

    unsigned snapshots = 0, rate_hz = 16000000u, show_bad = 0;
    char extra;
    if (sscanf(line, "ZBSCAN %u %u %u %c", &snapshots, &rate_hz, &show_bad, &extra) < 1) {
        reply("ERR args\n");
        return true;
    }
    const struct zb_scan_rate *plan = zb_rate_plan(rate_hz);
    if (!plan) {
        reply("ERR rate\n");
        return true;
    }
    zb_onchip_init();
    zb_onchip_reset_stats();
    for (unsigned i = 0; snapshots == 0 || i < snapshots; i++) {
        if (snapshots == 0 && burst_serial_stop_requested()) break;
        unsigned elapsed;
        if (!acquire_iq(IQ_WORDS, plan->divider, &elapsed)) return true;
        zb_onchip_decode(IQ_BUFFER, IQ_WORDS, plan->rate_hz, show_bad != 0,
                         zb_emit_line, NULL);
    }
    zb_stats_reply();
    return true;
}

static void handle_command(char *line) {
    if (burst_version_command(line)) return;
    if (burst_gpio_command(line)) return;
#ifdef RING_PROBE
    if (ring_probe_command(line)) return;
    if (ring_bank_command(line)) return;
#endif
#ifdef SAMPLE_RATE_PROBE
    {
        unsigned n;
        char extra;
        if (!strcmp(line, "HEAP?")) {
            char answer[128];
            snprintf(answer, sizeof(answer), "HEAP free=%u largest=%u\n",
                     (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                     (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
            reply(answer);
            return;
        }
        if (sscanf(line, "ADCCLOCK %u %c", &n, &extra) == 1 && n <= 4) {
            probe_adc = n;
            reply("OK\n");
            return;
        }
        if (!strcmp(line, "ADCCLOCK?")) {
            char answer[64];
            snprintf(answer, sizeof(answer), "ADC %u %u\n", probe_adc,
                     rom1_chip_i2c_readReg(0x66, 0, 4));
            reply(answer);
            return;
        }
        if (sscanf(line, "ADCRW %u %c", &n, &extra) == 1 && n <= 255) {
            unsigned old = rom1_chip_i2c_readReg(0x66, 0, 4);
            rom1_chip_i2c_writeReg(0x66, 0, 4, n);
            unsigned now = rom1_chip_i2c_readReg(0x66, 0, 4);
            rom1_chip_i2c_writeReg(0x66, 0, 4, old);
            unsigned back = rom1_chip_i2c_readReg(0x66, 0, 4);
            char answer[100];
            snprintf(answer, sizeof(answer), "ADCRW old=%u wrote=%u read=%u restored=%u\n",
                     old, n, now, back);
            reply(answer);
            return;
        }
        if (sscanf(line, "LOWRATE %u %c", &n, &extra) == 1 && n <= 1) {
            if (n) phy_enable_low_rate(); else phy_disable_low_rate();
            reply("OK\n");
            return;
        }
        if (sscanf(line, "NRXSET %x %c", &n, &extra) == 1) {
            uint32_t old = REG_READ(0x6001cd0cu);
            REG_WRITE(0x6001cd0cu, (uint32_t)n);
            uint32_t now = REG_READ(0x6001cd0cu);
            char answer[100];
            snprintf(answer, sizeof(answer), "NRXSET old=%08" PRIx32 " wrote=%08" PRIx32 " read=%08" PRIx32 "\n",
                     old, (uint32_t)n, now);
            reply(answer);
            return;
        }
        if (!strcmp(line, "NRXSET?")) {
            char answer[64];
            snprintf(answer, sizeof(answer), "NRXSET %08" PRIx32 "\n", REG_READ(0x6001cd0cu));
            reply(answer);
            return;
        }
        if (sscanf(line, "CPUFREQ %u %c", &n, &extra) == 1 && n >= 1 && n <= 160) {
            rtc_cpu_freq_config_t cfg;
            if (!rtc_clk_cpu_freq_mhz_to_config(n, &cfg)) {
                reply("ERR args\n");
                return;
            }
            rtc_clk_cpu_freq_set_config(&cfg);
            rtc_cpu_freq_config_t cur;
            rtc_clk_cpu_freq_get_config(&cur);
            char answer[100];
            snprintf(answer, sizeof(answer), "CPUFREQ %u src=%d div=%u freq=%u apb=%u\n",
                     n, (int)cur.source, (unsigned)cur.div, (unsigned)cur.freq_mhz,
                     (unsigned)(rtc_clk_apb_freq_get() / 1000000u));
            reply(answer);
            return;
        }
        if (!strcmp(line, "CPUFREQ?")) {
            rtc_cpu_freq_config_t cur;
            rtc_clk_cpu_freq_get_config(&cur);
            char answer[100];
            snprintf(answer, sizeof(answer), "CPUFREQ src=%d div=%u freq=%u apb=%u\n",
                     (int)cur.source, (unsigned)cur.div, (unsigned)cur.freq_mhz,
                     (unsigned)(rtc_clk_apb_freq_get() / 1000000u));
            reply(answer);
            return;
        }
        if (bank_probe_command(line)) return;
    }
#endif
    if (spectrum_command(line, frequency_mhz, spectrum_acquire)) return;
    if (limits_command(line)) return;
    if (gain_command(line)) return;
    if (burst_common_command(line)) return;
    if (dump_probe_command(line)) return;
    if (zb_command(line)) return;
    unsigned n;
    char extra;
    if (!strcmp(line, "CAPS")) {
        reply("CAPS VERSION GPIO SPEC SPECN SPECCAPS SPECSTAT DCT UARTBAUD RXLIMITS SERIALLEASE "
#if CONFIG_ESP_SDR_UART_ENABLED
              "DUALSERIAL "
#endif
              "TUNEEXT RX40 RX16 LPFANA GAIN HWAGC IQ8 ZBSCAN ZBCAP2 ZBSNIFF ZBKEY\n");
    } else if (sscanf(line, "BANDWIDTH %u %c", &n, &extra) == 1 &&
               (!n || (n >= RX_BANDWIDTH_MIN && n <= RX_BANDWIDTH_MAX))) {
        rx_filter = rx_bandwidth_dcap(n);
        reply("OK\n");
    } else if (!strcmp(line, "LPF AUTO")) {
        rx_filter = -1;
        reply("OK\n");
    } else if (sscanf(line, "LPF %u %c", &n, &extra) == 1 && n <= 63) {
        rx_filter = n;
        reply("OK\n");
    } else if (!strcmp(line, "LPF?")) {
        char answer[80];
        snprintf(answer, sizeof(answer), "LPF %d %u %u\n", rx_filter, rom1_chip_i2c_readReg(0x67, 1, 4) & 63,
                 rom1_chip_i2c_readReg(0x67, 1, 5) & 63);
        reply(answer);
    } else
        reply("ERR command\n");
}

void app_main(void) {
    esp_log_level_set("*", ESP_LOG_NONE);
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        e = nvs_flash_init();
    }
    ESP_ERROR_CHECK(e);
    usb_serial_jtag_driver_config_t usb = {.tx_buffer_size = 8192, .rx_buffer_size = 8192};
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    /* Bring up the RF PHY directly; the WiFi MAC stack is not used by the
     * raw ADC/DAC SDR path and would reserve tens of KiB of heap. */
    esp_wifi_power_domain_on();
    esp_phy_modem_init();
    esp_phy_enable(PHY_MODEM_WIFI);
    phy_wifi_enable_set(1);
    /* Match DATV's startup: leave RX unconfigured until a capture command asks
     * for it, so boot-time RX calibration cannot perturb the DAC TX path. */
    esp_log_level_set("*", ESP_LOG_NONE);
    /* USB may be unplugged when the host uses the UART bridge. */
    (void)usb_serial_jtag_wait_tx_done(pdMS_TO_TICKS(100));
    ESP_ERROR_CHECK(usb_serial_jtag_driver_uninstall());
    burst_serial_init();
    burst_serial_serve(handle_command);
}
