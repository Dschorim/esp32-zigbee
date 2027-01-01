/*
 * Path 1 host-side Zigbee receiver core for ESP-SDR captures.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZBDECODE_H_
#define ZBDECODE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zsdr/ieee154_phy.h>

enum zb_capture_format {
	ZB_FORMAT_CAP16,
	ZB_FORMAT_CAP20,
};

struct zb_capture {
	/* Interleaved I,Q int16 in standard sign (Q already un-negated), scaled
	 * into the range the IEEE 802.15.4 PHY expects. */
	int16_t *iq;
	size_t samples;
	unsigned rate_hz;
	uint32_t capture_us;
	bool had_data_header;
};

int zb_parse_format(const char *text, enum zb_capture_format *out);

/* Load a raw CAP16/CAP20 payload or a DATA-header capture file. The latter is
 * the exact reply to ESP-SDR's CAP16/CAP20 command:
 *   DATA <samples> <crc32-hex> <capture-microseconds>\n<payload>
 * ESP-SDR sends (I, -Q), so invert_q should normally be true. */
int zb_load_capture(const char *path, enum zb_capture_format format, unsigned rate_hz,
		    bool invert_q, struct zb_capture *out, char *err, size_t errlen);

void zb_capture_free(struct zb_capture *capture);

/* Low-pass and decimate from rate_hz (a whole multiple of 4 MHz) to 4 MS/s. */
int zb_decimate_to_4m(const int16_t *in, size_t n_in, unsigned rate_hz, int16_t **out,
		      size_t *n_out, char *err, size_t errlen);

typedef void (*zb_frame_cb_t)(const uint8_t *psdu, uint8_t len, int lqi, bool fcs_ok,
			      uint32_t start_sample, uint32_t end_sample, void *user);

struct zb_decode_stats {
	uint32_t frames;
	uint32_t fcs_good;
	uint32_t fcs_bad;
	struct ieee154_phy_counts phy;
};

/* Decode 4 MS/s interleaved int16 I,Q with the zsdr software 802.15.4 PHY. */
void zb_decode_4m(const int16_t *iq, size_t n_samples, zb_frame_cb_t cb, void *user,
		  struct zb_decode_stats *stats);

#endif /* ZBDECODE_H_ */
