/*
 * On-chip IEEE 802.15.4 receiver for the ESP32-C3 ESP-SDR snapshot engine.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZB_ONCHIP_H_
#define ZB_ONCHIP_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zsdr/ieee154_phy.h>

typedef void (*zb_onchip_emit_t)(const char *line, void *user);

struct zb_onchip_stats {
	uint32_t snapshots;
	uint32_t frames_good;
	uint32_t frames_bad;
	uint32_t dec_cycles;
	uint32_t phy_cycles;
	struct ieee154_phy_counts phy;
};

void zb_onchip_init(void);
void zb_onchip_reset_stats(void);
void zb_onchip_get_stats(struct zb_onchip_stats *out);

/* Runtime Zigbee security configuration used when decoding frames. The NWK
 * key decrypts NWK-secured frames and APS frames with key id 1; the link key
 * (default: ZigBeeAlliance09) decrypts APS key id 0/2/3 frames. */
void zb_onchip_set_nwk_key(const uint8_t key[16], uint8_t key_seq, uint8_t sec_level);
void zb_onchip_clear_nwk_key(void);
void zb_onchip_set_link_key(const uint8_t key[16]);
void zb_onchip_clear_link_key(void);
/* Extended address of the Trust Center, used as the APS nonce source when
 * the APS auxiliary header omits it. Learned from PAN-coordinator beacons. */
void zb_onchip_set_tc_ext(uint64_t ext, bool has_ext);
void zb_onchip_describe_keys(char *out, size_t cap);

/* Decode one raw 32-bit IQ snapshot from the C3 dump engine.
 *
 * words[0..n_samples-1] hold the raw dump words (I in bits 0..9, -(Q) in
 * bits 10..19). rate_hz is the sample rate the capture was taken at; it may
 * be 8, 16, 40 or 80 MS/s (must be an integer multiple of 4 MS/s).
 * Decimation to 4 MS/s uses a boxcar sum over the rate ratio. Complete
 * frames are emitted as ZBFRAME lines; show_bad also emits FCS failures. */
void zb_onchip_decode(const uint32_t *words, unsigned n_samples, unsigned rate_hz, bool show_bad,
		      zb_onchip_emit_t emit, void *user);

/* Decode a contiguous stream assembled from cyclic capture-ring segments.
 * Each segment is words[seg][(start[i] + t) & mask[i]] for t in [0, len[i]).
 * The segments are fed to one continuous PHY receiver state, so frames may
 * span segment boundaries. Used by the C3 four-bank (~3.29 ms) ring capture. */
void zb_onchip_decode_segments(const uint32_t *const *words, const unsigned *starts,
			       const unsigned *lens, const unsigned *masks, unsigned nsegments,
			       unsigned rate_hz, bool show_bad, zb_onchip_emit_t emit, void *user);

/* Decode a contiguous 4 MS/s complex stream assembled from pre-decimated IQ
 * segments (interleaved int16 I/Q). Used by the alternating decimated
 * capture, which stores more than 6 ms of 4 MS/s samples across the reserved
 * capture blocks. */
void zb_onchip_decode_iq_segments(const int16_t *const *segs, const unsigned *lens,
				  unsigned nsegments, bool show_bad,
				  zb_onchip_emit_t emit, void *user);

/* Early header decode from one raw snapshot, used by the real-time MAC ACK
 * path.  The PHY is fed a few dozen output samples at a time and the decision
 * callback is invoked as each PSDU byte arrives (have = 1, 2, ...).  Returning
 * true stops decoding at once.  end_pos is the 4 MS/s stream position at which
 * the frame's last symbol will be decided; frame_start is the preamble's first
 * sample (negative when the capture started after the preamble began). */
struct zb_onchip_hdr {
	uint8_t len;
	uint8_t have;
	uint8_t bytes[16];
	uint32_t end_pos;
	int32_t frame_start;
};

typedef bool (*zb_onchip_hdr_decide_t)(const struct zb_onchip_hdr *hdr, void *user);

bool zb_onchip_decode_header(const uint32_t *words, unsigned n_samples, unsigned rate_hz,
			     zb_onchip_hdr_decide_t decide, void *user,
			     struct zb_onchip_hdr *out);

/* Early header decode over contiguous cyclic ring segments, stopping after
 * at most max_out 4 MS/s samples (or as soon as the decision callback stops
 * the PHY).  Used as a cheap precheck before a full ring decode. */
bool zb_onchip_decode_header_segments(const uint32_t *const *words, const unsigned *starts,
				      const unsigned *lens, const unsigned *masks,
				      unsigned nsegments, unsigned rate_hz, unsigned max_out,
				      zb_onchip_hdr_decide_t decide, void *user,
				      struct zb_onchip_hdr *out);

/* Early header decode over pre-decimated 4 MS/s IQ segments. */
bool zb_onchip_decode_header_iq_segments(const int16_t *const *segs, const unsigned *lens,
					 unsigned nsegments, unsigned max_out,
					 zb_onchip_hdr_decide_t decide, void *user,
					 struct zb_onchip_hdr *out);

#endif /* ZB_ONCHIP_H_ */
