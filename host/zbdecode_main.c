/*
 * zbdecode: decode IEEE 802.15.4 / Zigbee frames from an ESP-SDR CAP16 or
 * CAP20 IQ capture using the portable zsdr software PHY.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zbdecode.h"
#include "zb_mac.h"
#include "zb_nwk.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s [options] <capture>\n"
		"\n"
		"Decode an ESP-SDR IQ capture as IEEE 802.15.4 / Zigbee.\n"
		"\n"
		"options:\n"
		"  --format cap16|cap20  sample format (default: cap16)\n"
		"  --rate MSPS           capture rate in MS/s (default: 16; 4, 8, 16, 20, 40, 80)\n"
		"  --no-invert-q         input is already standard (I,Q); default flips ESP-SDR's (I,-Q)\n"
		"  --show-bad            also print frames whose FCS failed\n"
		"  --quiet               print only frames, no summary\n"
		"  -h, --help            show this help\n",
		argv0);
}

struct cli_ctx {
	bool show_bad;
	unsigned frames;
};

static void print_hex(const uint8_t *data, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		printf("%02x", data[i]);
	}
}

static void on_frame(const uint8_t *psdu, uint8_t len, int lqi, bool fcs_ok,
		     uint32_t start_sample, uint32_t end_sample, void *user)
{
	struct cli_ctx *ctx = user;

	if (!fcs_ok && !ctx->show_bad) {
		return;
	}
	/* Positions are at the 4 MS/s PHY rate, i.e. 0.25 us per sample. */
	printf("FRAME fcs=%s len=%u lqi=%d start=%u end=%u",
	       fcs_ok ? "ok" : "bad", len, lqi, start_sample, end_sample);
	struct zb_mac_info mac;
	if (zb_mac_parse(psdu, len, &mac)) {
		char mac_text[192];
		char nwk_text[256];
		zb_mac_describe(&mac, mac_text, sizeof(mac_text));
		printf("%s", mac_text);
		if (mac.type == 1u && mac.payload_len >= 8u) {
			struct zb_nwk_info nwk;
			if (zb_nwk_parse(psdu + mac.header_len, mac.payload_len, &nwk)) {
				zb_nwk_describe(&nwk, nwk_text, sizeof(nwk_text));
				printf("%s", nwk_text);
			}
		}
	}
	printf(" psdu=");
	print_hex(psdu, len);
	printf("\n");
	ctx->frames++;
}

int main(int argc, char **argv)
{
	enum zb_capture_format format = ZB_FORMAT_CAP16;
	unsigned rate_msps = 16;
	bool invert_q = true;
	bool quiet = false;
	bool show_bad = false;
	const char *input = NULL;

	for (int i = 1; i < argc; i++) {
		const char *arg = argv[i];
		if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else if (strcmp(arg, "--format") == 0) {
			if (++i >= argc || zb_parse_format(argv[i], &format) != 0) {
				fprintf(stderr, "zbdecode: unknown format\n");
				return 2;
			}
		} else if (strcmp(arg, "--rate") == 0) {
			if (++i >= argc) {
				fprintf(stderr, "zbdecode: --rate needs a value\n");
				return 2;
			}
			char *end = NULL;
			unsigned long value = strtoul(argv[i], &end, 10);
			if (!end || *end != '\0' || value == 0 || value > 1000) {
				fprintf(stderr, "zbdecode: invalid --rate\n");
				return 2;
			}
			rate_msps = (unsigned)value;
		} else if (strcmp(arg, "--no-invert-q") == 0) {
			invert_q = false;
		} else if (strcmp(arg, "--show-bad") == 0) {
			show_bad = true;
		} else if (strcmp(arg, "--quiet") == 0) {
			quiet = true;
		} else if (arg[0] == '-') {
			fprintf(stderr, "zbdecode: unknown option %s\n", arg);
			return 2;
		} else if (!input) {
			input = arg;
		} else {
			fprintf(stderr, "zbdecode: only one input file is supported\n");
			return 2;
		}
	}

	if (!input) {
		usage(argv[0]);
		return 2;
	}

	char err[256];
	struct zb_capture capture;
	unsigned rate_hz = rate_msps * 1000000u;
	if (zb_load_capture(input, format, rate_hz, invert_q, &capture, err, sizeof(err)) != 0) {
		fprintf(stderr, "zbdecode: %s: %s\n", input, err);
		return 1;
	}

	int16_t *iq4m = NULL;
	size_t n4m = 0;
	if (zb_decimate_to_4m(capture.iq, capture.samples, rate_hz, &iq4m, &n4m, err,
			      sizeof(err)) != 0) {
		fprintf(stderr, "zbdecode: %s\n", err);
		zb_capture_free(&capture);
		return 1;
	}

	struct cli_ctx ctx = { .show_bad = show_bad };
	struct zb_decode_stats stats;
	memset(&stats, 0, sizeof(stats));
	zb_decode_4m(iq4m, n4m, on_frame, &ctx, &stats);

	if (!quiet) {
		fprintf(stderr,
			"zbdecode: %zu IQ samples @ %u Hz (%u us)%s -> %zu samples @ 4 MS/s; "
			"printed=%u fcs_good=%u fcs_bad=%u preamble=%u sfd=%u psdu=%u "
			"drop_shr=%u drop_frame=%u short_phr=%u\n",
			capture.samples, capture.rate_hz, capture.capture_us,
			capture.had_data_header ? " [DATA header]" : "", n4m, ctx.frames,
			stats.fcs_good, stats.fcs_bad, stats.phy.preamble, stats.phy.sfd,
			stats.phy.psdu, stats.phy.drop_shr, stats.phy.drop_frame,
			stats.phy.short_phr);
	}

	free(iq4m);
	zb_capture_free(&capture);
	return ctx.frames > 0 ? 0 : 3;
}
