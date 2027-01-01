/*
 * ESP-SDR capture loading, CAP16/CAP20 unpacking, CRC checking, and
 * decimation to the 4 MS/s IEEE 802.15.4 PHY rate.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zbdecode.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZB_OUT_RATE_HZ 4000000u
#define ZB_DECIM_TAPS  127
#define ZB_PI          3.14159265358979323846

static void set_err(char *err, size_t errlen, const char *msg)
{
	if (err && errlen) {
		snprintf(err, errlen, "%s", msg);
	}
}

int zb_parse_format(const char *text, enum zb_capture_format *out)
{
	if (strcmp(text, "cap16") == 0) {
		*out = ZB_FORMAT_CAP16;
		return 0;
	}
	if (strcmp(text, "cap20") == 0) {
		*out = ZB_FORMAT_CAP20;
		return 0;
	}
	return -1;
}

static uint32_t crc32_zlib(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xffffffffu;

	for (size_t i = 0; i < len; i++) {
		crc ^= data[i];
		for (int bit = 0; bit < 8; bit++) {
			uint32_t mask = -(crc & 1u);
			crc = (crc >> 1) ^ (0xedb88320u & mask);
		}
	}
	return ~crc;
}

static int sign_extend(unsigned value, unsigned bits)
{
	unsigned sign = 1u << (bits - 1u);
	return (int)((value ^ sign) - sign);
}

static uint8_t *read_whole_file(const char *path, size_t *len_out, char *err, size_t errlen)
{
	FILE *f = fopen(path, "rb");
	if (!f) {
		char msg[256];
		snprintf(msg, sizeof(msg), "open %s: %s", path, strerror(errno));
		set_err(err, errlen, msg);
		return NULL;
	}
	if (fseek(f, 0, SEEK_END) != 0) {
		set_err(err, errlen, "fseek failed");
		fclose(f);
		return NULL;
	}
	long end = ftell(f);
	if (end < 0) {
		set_err(err, errlen, "ftell failed");
		fclose(f);
		return NULL;
	}
	if (fseek(f, 0, SEEK_SET) != 0) {
		set_err(err, errlen, "fseek failed");
		fclose(f);
		return NULL;
	}
	size_t len = (size_t)end;
	uint8_t *buf = malloc(len ? len : 1);
	if (!buf) {
		set_err(err, errlen, "out of memory");
		fclose(f);
		return NULL;
	}
	if (len && fread(buf, 1, len, f) != len) {
		set_err(err, errlen, "read failed");
		free(buf);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*len_out = len;
	return buf;
}

static size_t payload_bytes_for_samples(enum zb_capture_format format, size_t samples)
{
	if (format == ZB_FORMAT_CAP16) {
		return samples * 2u;
	}
	return (samples * 20u + 7u) / 8u;
}

static void unpack_cap16(const uint8_t *payload, size_t samples, bool invert_q, int16_t *out)
{
	for (size_t k = 0; k < samples; k++) {
		int i = (int)(int8_t)payload[2u * k];
		int q = (int)(int8_t)payload[2u * k + 1u];

		if (invert_q) {
			q = -q;
		}
		/* CAP16 carries the top 8 bits of the 10-bit I/Q values. Scale to
		 * roughly +/-2048 so the PHY's 32-bit discriminator cannot overflow. */
		out[2u * k] = (int16_t)(i * 16);
		out[2u * k + 1u] = (int16_t)(q * 16);
	}
}

static void unpack_cap20(const uint8_t *payload, size_t samples, bool invert_q, int16_t *out)
{
	uint64_t acc = 0;
	unsigned bits = 0;
	size_t pos = 0;
	size_t payload_len = payload_bytes_for_samples(ZB_FORMAT_CAP20, samples);

	for (size_t k = 0; k < samples; k++) {
		while (bits < 20u) {
			uint8_t byte = pos < payload_len ? payload[pos++] : 0;
			acc |= (uint64_t)byte << bits;
			bits += 8u;
		}
		uint32_t word = (uint32_t)(acc & 0xfffffu);
		acc >>= 20u;
		bits -= 20u;

		int i = sign_extend(word & 0x3ffu, 10u);
		int nq = sign_extend((word >> 10u) & 0x3ffu, 10u);
		int q = invert_q ? -nq : nq;

		/* 10-bit full scale maps to roughly +/-2048. */
		out[2u * k] = (int16_t)(i * 4);
		out[2u * k + 1u] = (int16_t)(q * 4);
	}
}

int zb_load_capture(const char *path, enum zb_capture_format format, unsigned rate_hz,
		    bool invert_q, struct zb_capture *out, char *err, size_t errlen)
{
	memset(out, 0, sizeof(*out));

	if (rate_hz == 0) {
		set_err(err, errlen, "rate must be non-zero");
		return -1;
	}

	size_t file_len = 0;
	uint8_t *file = read_whole_file(path, &file_len, err, errlen);
	if (!file) {
		return -1;
	}

	size_t payload_off = 0;
	size_t samples = 0;
	size_t payload_len = 0;
	uint32_t capture_us = 0;
	bool had_header = false;

	if (file_len >= 5 && memcmp(file, "DATA ", 5) == 0) {
		size_t line_end = 0;
		while (line_end < file_len && file[line_end] != '\n' && line_end < 256u) {
			line_end++;
		}
		if (line_end >= file_len || file[line_end] != '\n') {
			set_err(err, errlen, "malformed DATA header");
			free(file);
			return -1;
		}
		char line[256];
		memcpy(line, file, line_end);
		line[line_end] = '\0';

		unsigned long header_samples = 0;
		unsigned long header_crc = 0;
		unsigned long header_us = 0;
		char extra = '\0';
		if (sscanf(line, "DATA %lu %lx %lu %c", &header_samples, &header_crc, &header_us,
			   &extra) != 3) {
			set_err(err, errlen, "malformed DATA header fields");
			free(file);
			return -1;
		}
		payload_off = line_end + 1u;
		samples = (size_t)header_samples;
		payload_len = payload_bytes_for_samples(format, samples);
		if (file_len - payload_off != payload_len) {
			char msg[160];
			snprintf(msg, sizeof(msg),
				 "DATA payload size mismatch: header says %zu bytes, file has %zu",
				 payload_len, file_len - payload_off);
			set_err(err, errlen, msg);
			free(file);
			return -1;
		}
		uint32_t actual_crc = crc32_zlib(file + payload_off, payload_len);
		if (actual_crc != (uint32_t)header_crc) {
			char msg[160];
			snprintf(msg, sizeof(msg), "CRC32 mismatch: header %08lx, calculated %08x",
				 header_crc, actual_crc);
			set_err(err, errlen, msg);
			free(file);
			return -1;
		}
		capture_us = (uint32_t)header_us;
		had_header = true;
	} else {
		payload_off = 0;
		payload_len = file_len;
		if (format == ZB_FORMAT_CAP16) {
			samples = payload_len / 2u;
		} else {
			samples = (payload_len * 8u) / 20u;
		}
		if (samples == 0 ||
		    payload_bytes_for_samples(format, samples) != payload_len) {
			set_err(err, errlen, "raw capture size does not match format");
			free(file);
			return -1;
		}
		capture_us = (uint32_t)((uint64_t)samples * 1000000u / rate_hz);
	}

	int16_t *iq = malloc(samples * 2u * sizeof(int16_t));
	if (!iq) {
		set_err(err, errlen, "out of memory");
		free(file);
		return -1;
	}

	if (format == ZB_FORMAT_CAP16) {
		unpack_cap16(file + payload_off, samples, invert_q, iq);
	} else {
		unpack_cap20(file + payload_off, samples, invert_q, iq);
	}
	free(file);

	out->iq = iq;
	out->samples = samples;
	out->rate_hz = rate_hz;
	out->capture_us = capture_us;
	out->had_data_header = had_header;
	return 0;
}

void zb_capture_free(struct zb_capture *capture)
{
	if (capture) {
		free(capture->iq);
		memset(capture, 0, sizeof(*capture));
	}
}

static int build_decimator(unsigned ratio, int32_t *coeffs, size_t taps)
{
	const size_t mid = taps / 2u;
	/* Keep the Zigbee channel (~3 MHz wide) and reject content that would
	 * fold into the 4 MS/s output Nyquist band. */
	const double cutoff_hz = 1800000.0;
	double sum = 0.0;
	double *tmp = calloc(taps, sizeof(double));

	if (!tmp) {
		return -1;
	}
	for (size_t n = 0; n < taps; n++) {
		double m = (double)n - (double)mid;
		double x = 2.0 * cutoff_hz * m / (double)(ratio * ZB_OUT_RATE_HZ);
		double sinc = (m == 0.0) ? 1.0 : sin(ZB_PI * x) / (ZB_PI * x);
		double window = 0.54 - 0.46 * cos(2.0 * ZB_PI * (double)n / (double)(taps - 1u));
		tmp[n] = sinc * window;
		sum += tmp[n];
	}
	for (size_t n = 0; n < taps; n++) {
		double c = tmp[n] / sum;
		long q = lrint(c * 32768.0);
		if (q > 2147483647L) {
			q = 2147483647L;
		}
		coeffs[n] = (int32_t)q;
	}
	free(tmp);
	return 0;
}

int zb_decimate_to_4m(const int16_t *in, size_t n_in, unsigned rate_hz, int16_t **out,
		      size_t *n_out, char *err, size_t errlen)
{
	if (rate_hz % ZB_OUT_RATE_HZ != 0u) {
		char msg[160];
		snprintf(msg, sizeof(msg),
			 "rate %u Hz is not an integer multiple of %u Hz", rate_hz,
			 ZB_OUT_RATE_HZ);
		set_err(err, errlen, msg);
		return -1;
	}
	unsigned ratio = rate_hz / ZB_OUT_RATE_HZ;
	if (ratio == 0u) {
		set_err(err, errlen, "rate below 4 MS/s is not supported");
		return -1;
	}

	if (ratio == 1u) {
		int16_t *copy = malloc(n_in * 2u * sizeof(int16_t));
		if (!copy) {
			set_err(err, errlen, "out of memory");
			return -1;
		}
		memcpy(copy, in, n_in * 2u * sizeof(int16_t));
		*out = copy;
		*n_out = n_in;
		return 0;
	}

	int32_t coeffs[ZB_DECIM_TAPS];
	if (build_decimator(ratio, coeffs, ZB_DECIM_TAPS) != 0) {
		set_err(err, errlen, "out of memory");
		return -1;
	}

	size_t out_count = (n_in + ratio - 1u) / ratio;
	size_t taps = ZB_DECIM_TAPS;
	size_t half = taps / 2u;
	int16_t *result = malloc(out_count * 2u * sizeof(int16_t));
	if (!result) {
		set_err(err, errlen, "out of memory");
		return -1;
	}

	for (size_t d = 0; d < out_count; d++) {
		ptrdiff_t center = (ptrdiff_t)(d * ratio) + (ptrdiff_t)half;
		int64_t acc_i = 0;
		int64_t acc_q = 0;

		for (size_t t = 0; t < taps; t++) {
			ptrdiff_t idx = center - (ptrdiff_t)t;
			if (idx < 0 || (size_t)idx >= n_in) {
				continue;
			}
			acc_i += (int64_t)coeffs[t] * in[2u * (size_t)idx];
			acc_q += (int64_t)coeffs[t] * in[2u * (size_t)idx + 1u];
		}
		int64_t i = acc_i >> 15;
		int64_t q = acc_q >> 15;
		if (i > 32767) {
			i = 32767;
		} else if (i < -32768) {
			i = -32768;
		}
		if (q > 32767) {
			q = 32767;
		} else if (q < -32768) {
			q = -32768;
		}
		result[2u * d] = (int16_t)i;
		result[2u * d + 1u] = (int16_t)q;
	}

	*out = result;
	*n_out = out_count;
	return 0;
}

struct decode_cb_ctx {
	zb_frame_cb_t cb;
	void *user;
	struct ieee154_phy_rx *rx;
};

static void decode_all_cb(const uint8_t *psdu, uint8_t len, int lqi, bool fcs_ok, void *user)
{
	struct decode_cb_ctx *ctx = user;

	if (ctx->cb) {
		uint32_t end_pos = ieee154_phy_rx_position_i(ctx->rx);
		uint32_t start_pos = ieee154_phy_rx_frame_start_i(ctx->rx);
		if (start_pos > end_pos) {
			start_pos = 0;
		}
		ctx->cb(psdu, len, lqi, fcs_ok, start_pos, end_pos, ctx->user);
	}
}

void zb_decode_4m(const int16_t *iq, size_t n_samples, zb_frame_cb_t cb, void *user,
		  struct zb_decode_stats *stats)
{
	static bool phy_ready;
	struct ieee154_phy_rx rx;
	struct decode_cb_ctx ctx = {
		.cb = cb,
		.user = user,
		.rx = &rx,
	};

	if (!phy_ready) {
		ieee154_phy_init();
		phy_ready = true;
	}
	ieee154_phy_rx_init(&rx);
	ieee154_phy_set_all_cb_i(&rx, decode_all_cb, &ctx);

	/* Feed in blocks like a streaming driver would, e.g. one 64 us unit. */
	const size_t block_samples = 1024u;
	for (size_t off = 0; off < n_samples; off += block_samples) {
		size_t n = n_samples - off;
		if (n > block_samples) {
			n = block_samples;
		}
		ieee154_phy_rx_block_i(&rx, iq + 2u * off, n);
	}

	ieee154_phy_rx_counts_i(&rx, &stats->phy);
	stats->fcs_good = stats->phy.fcs_good;
	stats->fcs_bad = stats->phy.fcs_bad;
	stats->frames = stats->phy.fcs_good + stats->phy.fcs_bad;
}
