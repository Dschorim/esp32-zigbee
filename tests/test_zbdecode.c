/*
 * Host tests for the Path 1 receive chain:
 * synthetic 16 MS/s ESP-SDR captures -> CAP16/CAP20 parsing -> 4 MS/s
 * decimation -> zsdr 802.15.4 PHY decode, including CFO, DC, AWGN and the
 * DATA header CRC32 path.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#define _POSIX_C_SOURCE 200809L
#include "zbdecode.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CAP_RATE_HZ  16000000u
#define PHY_RATE_HZ  4000000u
#define UPSAMPLE     4u
#define PI           3.14159265358979323846

static uint32_t rng_state = 0x12345678u;

static uint32_t rng_next(void)
{
	uint32_t x = rng_state;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	rng_state = x;
	return x;
}

static double rng_uniform(void)
{
	return (double)(rng_next() >> 8) / 16777216.0;
}

static double rng_gauss(void)
{
	/* Box-Muller, deterministic. */
	double u1 = rng_uniform();
	double u2 = rng_uniform();
	if (u1 < 1e-12) {
		u1 = 1e-12;
	}
	return sqrt(-2.0 * log(u1)) * cos(2.0 * PI * u2);
}

static uint32_t test_crc32(const uint8_t *data, size_t len)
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

struct bit_writer {
	uint8_t *buf;
	size_t len;
	uint64_t acc;
	unsigned bits;
};

static void bw_put(struct bit_writer *w, uint32_t value, unsigned nbits)
{
	w->acc |= (uint64_t)value << w->bits;
	w->bits += nbits;
	while (w->bits >= 8u) {
		w->buf[w->len++] = (uint8_t)(w->acc & 0xffu);
		w->acc >>= 8u;
		w->bits -= 8u;
	}
}

static void bw_flush(struct bit_writer *w)
{
	if (w->bits > 0u) {
		w->buf[w->len++] = (uint8_t)(w->acc & 0xffu);
		w->acc = 0;
		w->bits = 0;
	}
}

static size_t build_iq_frame(const uint8_t *psdu_payload, size_t payload_len,
			     int16_t **iq_4m_out, uint8_t *psdu_out, uint8_t *psdu_len_out)
{
	uint8_t psdu[IEEE154_PHY_PSDU_MAX];
	memcpy(psdu, psdu_payload, payload_len);
	size_t len = ieee154_phy_append_fcs(psdu, payload_len);

	size_t max_samples = IEEE154_PHY_MOD_SAMPLES(len);
	int16_t *iq_4m = malloc(max_samples * 2u * sizeof(int16_t));
	assert(iq_4m);
	size_t n = ieee154_phy_modulate(psdu, (uint8_t)len, 1500, iq_4m, max_samples);
	assert(n > 0);

	*iq_4m_out = iq_4m;
	if (psdu_out) {
		memcpy(psdu_out, psdu, len);
	}
	if (psdu_len_out) {
		*psdu_len_out = (uint8_t)len;
	}
	return n;
}

static int16_t clamp_i16(long v)
{
	if (v > 32767) {
		return 32767;
	}
	if (v < -32768) {
		return -32768;
	}
	return (int16_t)v;
}

/* Upsample 4 MS/s IQ to 16 MS/s, add lead/trail, CFO, DC and AWGN. */
static size_t make_16msps_impaired(const int16_t *iq_4m, size_t n_4m, int16_t **out,
				   size_t lead, size_t trail, double cfo_hz, double dc,
				   double snr_db)
{
	size_t n16 = n_4m * UPSAMPLE;
	size_t total = lead + n16 + trail;
	int16_t *buf = calloc(total * 2u, sizeof(int16_t));
	assert(buf);

	double sigma = 1500.0 / sqrt(2.0 * pow(10.0, snr_db / 10.0));
	double phase = 0.0;
	double dphase = 2.0 * PI * cfo_hz / (double)CAP_RATE_HZ;

	for (size_t k = 0; k < total; k++) {
		double i = 0.0;
		double q = 0.0;

		if (k >= lead && k < lead + n16) {
			size_t pos = k - lead;
			size_t src = pos / UPSAMPLE;
			unsigned frac = (unsigned)(pos % UPSAMPLE);
			double t = (double)frac / (double)UPSAMPLE;
			double i0 = (double)iq_4m[2u * src];
			double q0 = (double)iq_4m[2u * src + 1u];
			double i1 = src + 1u < n_4m ? (double)iq_4m[2u * (src + 1u)] : 0.0;
			double q1 = src + 1u < n_4m ? (double)iq_4m[2u * (src + 1u) + 1u] : 0.0;
			i = i0 * (1.0 - t) + i1 * t;
			q = q0 * (1.0 - t) + q1 * t;
		}

		double c = cos(phase);
		double s = sin(phase);
		phase += dphase;
		double ri = i * c - q * s + dc + sigma * rng_gauss();
		double rq = i * s + q * c + dc * 0.5 + sigma * rng_gauss();
		buf[2u * k] = clamp_i16(lrint(ri));
		buf[2u * k + 1u] = clamp_i16(lrint(rq));
	}

	*out = buf;
	return total;
}

static void write_raw_cap16(const char *path, const int16_t *iq, size_t samples)
{
	FILE *f = fopen(path, "wb");
	assert(f);
	for (size_t k = 0; k < samples; k++) {
		long i = lrint((double)iq[2u * k] / 16.0);
		long q = lrint((double)iq[2u * k + 1u] / 16.0);
		if (i > 127) {
			i = 127;
		} else if (i < -128) {
			i = -128;
		}
		if (q > 127) {
			q = 127;
		} else if (q < -128) {
			q = -128;
		}
		uint8_t b[2] = { (uint8_t)(int8_t)i, (uint8_t)(int8_t)(-q) };
		assert(fwrite(b, 1, 2, f) == 2);
	}
	fclose(f);
}

static void encode_cap20_payload(const int16_t *iq, size_t samples, uint8_t **payload_out,
				 size_t *len_out)
{
	size_t bytes = (samples * 20u + 7u) / 8u;
	uint8_t *payload = calloc(bytes, 1);
	assert(payload);
	struct bit_writer w = { .buf = payload, .len = 0 };

	for (size_t k = 0; k < samples; k++) {
		long i = lrint((double)iq[2u * k] / 4.0);
		long q = lrint((double)iq[2u * k + 1u] / 4.0);
		if (i > 511) {
			i = 511;
		} else if (i < -512) {
			i = -512;
		}
		if (q > 511) {
			q = 511;
		} else if (q < -512) {
			q = -512;
		}
		uint32_t word = ((uint32_t)i & 0x3ffu) | (((uint32_t)(-q) & 0x3ffu) << 10u);
		bw_put(&w, word, 20u);
	}
	bw_flush(&w);
	assert(w.len == bytes);
	*payload_out = payload;
	*len_out = bytes;
}

static void write_data_log(const char *path, const uint8_t *payload, size_t samples,
			   size_t payload_len, uint32_t capture_us, bool corrupt_crc)
{
	uint32_t crc = test_crc32(payload, payload_len);
	if (corrupt_crc) {
		crc ^= 0x1u;
	}
	FILE *f = fopen(path, "wb");
	assert(f);
	fprintf(f, "DATA %zu %08x %u\n", samples, crc, capture_us);
	assert(fwrite(payload, 1, payload_len, f) == payload_len);
	fclose(f);
}

struct capture_result {
	uint8_t expect[IEEE154_PHY_PSDU_MAX];
	uint8_t expect_len;
	int good_matches;
	int bad_frames;
};

static void check_frame_cb(const uint8_t *psdu, uint8_t len, int lqi, bool fcs_ok,
			   uint32_t start_sample, uint32_t end_sample, void *user)
{
	struct capture_result *res = user;
	(void)lqi;
	(void)start_sample;
	(void)end_sample;

	if (!fcs_ok) {
		res->bad_frames++;
		return;
	}
	if (len == res->expect_len && memcmp(psdu, res->expect, len) == 0) {
		res->good_matches++;
	}
}

static void run_decode(const char *path, enum zb_capture_format format,
		       const uint8_t *expect, uint8_t expect_len, bool expect_ok)
{
	char err[256];
	struct zb_capture cap;
	int rc = zb_load_capture(path, format, CAP_RATE_HZ, true, &cap, err, sizeof(err));
	if (!expect_ok) {
		assert(rc != 0);
		fprintf(stderr, "  expected load failure: %s\n", err);
		return;
	}
	if (rc != 0) {
		fprintf(stderr, "load failed: %s\n", err);
		abort();
	}
	assert(cap.samples > 0);
	assert(cap.rate_hz == CAP_RATE_HZ);

	int16_t *iq4m = NULL;
	size_t n4m = 0;
	if (zb_decimate_to_4m(cap.iq, cap.samples, cap.rate_hz, &iq4m, &n4m, err,
			      sizeof(err)) != 0) {
		fprintf(stderr, "decimate failed: %s\n", err);
		abort();
	}

	struct capture_result res;
	memset(&res, 0, sizeof(res));
	memcpy(res.expect, expect, expect_len);
	res.expect_len = expect_len;
	struct zb_decode_stats stats;
	memset(&stats, 0, sizeof(stats));
	zb_decode_4m(iq4m, n4m, check_frame_cb, &res, &stats);

	fprintf(stderr,
		"  decode: input=%zu @ %u Hz, 4M=%zu, frames=%u good=%u bad=%u, matches=%d\n",
		cap.samples, cap.rate_hz, n4m, stats.frames, stats.fcs_good, stats.fcs_bad,
		res.good_matches);
	assert(res.good_matches == 1);
	assert(res.bad_frames == 0);

	free(iq4m);
	zb_capture_free(&cap);
}

static void test_cap16_raw_16msps_with_impairments(void)
{
	fprintf(stderr, "test: CAP16 raw, 16 MS/s, CFO+DC+AWGN\n");
	uint8_t payload[32];
	for (size_t i = 0; i < sizeof(payload); i++) {
		payload[i] = (uint8_t)(0x40u + i * 3u);
	}
	int16_t *iq4m = NULL;
	uint8_t psdu[IEEE154_PHY_PSDU_MAX];
	uint8_t psdu_len = 0;
	size_t n4m = build_iq_frame(payload, sizeof(payload), &iq4m, psdu, &psdu_len);

	int16_t *iq16 = NULL;
	size_t n16 = make_16msps_impaired(iq4m, n4m, &iq16, 1200, 600, 40000.0, 80.0, 16.0);

	char path[] = "/tmp/zbdecode_test_cap16_XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	write_raw_cap16(path, iq16, n16);
	run_decode(path, ZB_FORMAT_CAP16, psdu, psdu_len, true);
	unlink(path);

	free(iq16);
	free(iq4m);
}

static void test_cap20_data_log_16msps(void)
{
	fprintf(stderr, "test: CAP20 DATA-log, 16 MS/s, CRC32\n");
	uint8_t payload[40];
	for (size_t i = 0; i < sizeof(payload); i++) {
		payload[i] = (uint8_t)(0xa0u ^ (i * 7u));
	}
	int16_t *iq4m = NULL;
	uint8_t psdu[IEEE154_PHY_PSDU_MAX];
	uint8_t psdu_len = 0;
	size_t n4m = build_iq_frame(payload, sizeof(payload), &iq4m, psdu, &psdu_len);

	int16_t *iq16 = NULL;
	size_t n16 = make_16msps_impaired(iq4m, n4m, &iq16, 900, 500, -30000.0, -120.0, 18.0);

	uint8_t *cap20 = NULL;
	size_t cap20_len = 0;
	encode_cap20_payload(iq16, n16, &cap20, &cap20_len);

	char path[] = "/tmp/zbdecode_test_cap20_XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0);
	close(fd);
	write_data_log(path, cap20, n16, cap20_len, 1234, false);
	run_decode(path, ZB_FORMAT_CAP20, psdu, psdu_len, true);
	unlink(path);

	/* Corrupt CRC must be rejected. */
	write_data_log(path, cap20, n16, cap20_len, 1234, true);
	run_decode(path, ZB_FORMAT_CAP20, psdu, psdu_len, false);
	unlink(path);

	free(cap20);
	free(iq16);
	free(iq4m);
}

static void test_max_length_frame_at_4msps_direct(void)
{
	fprintf(stderr, "test: max 127-byte PSDU through PHY (4 MS/s)\n");
	uint8_t payload[125];
	for (size_t i = 0; i < sizeof(payload); i++) {
		payload[i] = (uint8_t)(i * 11u + 5u);
	}
	int16_t *iq4m = NULL;
	uint8_t psdu[IEEE154_PHY_PSDU_MAX];
	uint8_t psdu_len = 0;
	size_t n4m = build_iq_frame(payload, sizeof(payload), &iq4m, psdu, &psdu_len);
	assert(psdu_len == 127);

	struct capture_result res;
	memset(&res, 0, sizeof(res));
	memcpy(res.expect, psdu, psdu_len);
	res.expect_len = psdu_len;
	struct zb_decode_stats stats;
	memset(&stats, 0, sizeof(stats));
	zb_decode_4m(iq4m, n4m, check_frame_cb, &res, &stats);
	fprintf(stderr, "  decode: 4M=%zu, good=%u, matches=%d\n", n4m, stats.fcs_good,
		res.good_matches);
	assert(res.good_matches == 1);
	free(iq4m);
}

int main(void)
{
	ieee154_phy_init();

	test_cap16_raw_16msps_with_impairments();
	test_cap20_data_log_16msps();
	test_max_length_frame_at_4msps_direct();

	fprintf(stderr, "all tests passed\n");
	return 0;
}
