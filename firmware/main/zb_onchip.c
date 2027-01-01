/*
 * On-chip IEEE 802.15.4 receiver for the ESP32-C3 ESP-SDR snapshot engine.
 *
 * Unpacks raw 10-bit dump words, undoes ESP-SDR's (I, -Q) convention,
 * decimates to 4 MS/s with a boxcar sum, and runs the portable zsdr
 * 802.15.4 O-QPSK PHY on the result.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_onchip.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <sdkconfig.h>
#include <esp_cpu.h>
#include <esp_attr.h>

#include "zb_join.h"
#include "zb_mac.h"
#include "zb_nwk.h"
#include "zb_sec.h"

/* Feed the PHY in blocks of this many 4 MS/s complex samples. */
#define ZB_BLOCK_SAMPLES 1024u
#define ZB_PHY_RATE_HZ   4000000u

static struct ieee154_phy_rx g_rx;
static struct zb_onchip_stats g_stats;
static bool g_initialized;

static uint8_t g_nwk_key[16];
static bool g_nwk_key_set;
static uint8_t g_nwk_key_seq;
static uint8_t g_nwk_sec_level = ZB_SEC_LEVEL_ENC_MIC32;
static uint8_t g_link_key[16];
static bool g_link_key_set;
static uint64_t g_tc_ext;
static bool g_tc_ext_set;

void zb_onchip_set_tc_ext(uint64_t ext, bool has_ext)
{
	g_tc_ext = ext;
	g_tc_ext_set = has_ext;
}

void zb_onchip_set_nwk_key(const uint8_t key[16], uint8_t key_seq, uint8_t sec_level)
{
	memcpy(g_nwk_key, key, 16u);
	g_nwk_key_set = true;
	g_nwk_key_seq = key_seq;
	g_nwk_sec_level = (uint8_t)(sec_level & 7u);
}

void zb_onchip_clear_nwk_key(void)
{
	memset(g_nwk_key, 0, sizeof(g_nwk_key));
	g_nwk_key_set = false;
	g_nwk_key_seq = 0;
	g_nwk_sec_level = ZB_SEC_LEVEL_ENC_MIC32;
}

void zb_onchip_set_link_key(const uint8_t key[16])
{
	memcpy(g_link_key, key, 16u);
	g_link_key_set = true;
}

void zb_onchip_clear_link_key(void)
{
	memset(g_link_key, 0, sizeof(g_link_key));
	g_link_key_set = false;
}

static const uint8_t *onchip_link_key(void)
{
	return g_link_key_set ? g_link_key : zb_sec_default_tc_link_key;
}

void zb_onchip_describe_keys(char *out, size_t cap)
{
	static const char hex[] = "0123456789abcdef";
	size_t off = (size_t)snprintf(out, cap, "ZBKEY nwk=");
	if (!g_nwk_key_set) {
		if (off < cap) {
			off += (size_t)snprintf(out + off, cap - off, "none");
		}
	} else {
		for (unsigned i = 0; i < 16u && off + 2u < cap; i++) {
			out[off++] = hex[g_nwk_key[i] >> 4];
			out[off++] = hex[g_nwk_key[i] & 15u];
		}
	}
	if (off < cap) {
		off += (size_t)snprintf(out + off, cap - off, " seq=%u level=%u link=",
					(unsigned)g_nwk_key_seq, (unsigned)g_nwk_sec_level);
	}
	const uint8_t *lk = onchip_link_key();
	if (!g_link_key_set && off < cap) {
		off += (size_t)snprintf(out + off, cap - off, "default:");
	}
	for (unsigned i = 0; i < 16u && off + 2u < cap; i++) {
		out[off++] = hex[lk[i] >> 4];
		out[off++] = hex[lk[i] & 15u];
	}
	if (off < cap) {
		if (g_tc_ext_set) {
			off += (size_t)snprintf(out + off, cap - off, " tc=%016llx",
						(unsigned long long)g_tc_ext);
		} else if (off + 1u < cap) {
			off += (size_t)snprintf(out + off, cap - off, " tc=none");
		}
	}
	if (off < cap) {
		off += (size_t)snprintf(out + off, cap - off, "\n");
	}
	out[cap - 1u] = '\0';
}

static void line_append(char *line, size_t cap, size_t *used, const char *text)
{
	size_t n = strlen(text);
	if (*used + 1u >= cap) {
		return;
	}
	if (*used + n >= cap) {
		n = cap - 1u - *used;
	}
	memcpy(line + *used, text, n);
	*used += n;
	line[*used] = '\0';
}

static void line_append_hex(char *line, size_t cap, size_t *used, const uint8_t *data,
			    unsigned len)
{
	static const char hex[] = "0123456789abcdef";
	for (unsigned i = 0; i < len && *used + 3u < cap; i++) {
		line[(*used)++] = hex[data[i] >> 4];
		line[(*used)++] = hex[data[i] & 15u];
	}
	line[*used] = '\0';
}

/* Reuse the 1024-sample output scratch between calls; decode is single
 * threaded (called from the serial command handler). */
static int16_t g_block[ZB_BLOCK_SAMPLES * 2u];

static inline int sign_extend_10(unsigned value)
{
	return (int)((value ^ 0x200u) - 0x200u);
}

struct decode_ctx {
	zb_onchip_emit_t emit;
	void *user;
	bool show_bad;
};

static void append_aps_plain(const struct zb_aps_info *aps, const uint8_t *aplain,
			     unsigned aplen, char *line, size_t cap, size_t *used)
{
	char tmp[160];
	if (aps->type == 1u) {
		/* The APS command identifier is the first payload octet. */
		if (aplen < 1u) {
			line_append(line, cap, used, " acmdname=unknown");
			return;
		}
		uint8_t cmd_id = aplain[0];
		const uint8_t *cmd_payload = aplain + 1;
		unsigned cmd_len = aplen - 1u;
		const char *cn = zb_aps_cmd_name(cmd_id);
		snprintf(tmp, sizeof(tmp), " acmdname=%s", cn ? cn : "unknown");
		line_append(line, cap, used, tmp);
		if (cmd_id == ZB_APS_CMD_TRANSPORT_KEY) {
			struct zb_transport_key tk;
			if (zb_aps_parse_transport_key(cmd_payload, cmd_len, &tk)) {
				snprintf(tmp, sizeof(tmp), " tkeytype=%u tkey=",
					 (unsigned)tk.key_type);
				line_append(line, cap, used, tmp);
				line_append_hex(line, cap, used, tk.key, 16u);
				if (tk.has_seq) {
					snprintf(tmp, sizeof(tmp), " tseq=%u",
						 (unsigned)tk.seq);
					line_append(line, cap, used, tmp);
				}
				if (tk.has_dst) {
					snprintf(tmp, sizeof(tmp), " tdst=%016llx",
						 (unsigned long long)tk.dst_ext);
					line_append(line, cap, used, tmp);
				}
				if (tk.has_src) {
					snprintf(tmp, sizeof(tmp), " tsrc=%016llx",
						 (unsigned long long)tk.src_ext);
					line_append(line, cap, used, tmp);
				}
				if (tk.has_partner) {
					snprintf(tmp, sizeof(tmp), " tpartner=%016llx",
						 (unsigned long long)tk.partner_ext);
					line_append(line, cap, used, tmp);
				}
				if (tk.has_initiator) {
					snprintf(tmp, sizeof(tmp), " tinit=%u",
						 (unsigned)tk.initiator_flag);
					line_append(line, cap, used, tmp);
				}
			}
		} else if (cmd_id == ZB_APS_CMD_REQUEST_KEY) {
			struct zb_request_key rk;
			if (zb_aps_parse_request_key(cmd_payload, cmd_len, &rk)) {
				snprintf(tmp, sizeof(tmp), " rkeytype=%u",
					 (unsigned)rk.key_type);
				line_append(line, cap, used, tmp);
				if (rk.has_partner) {
					snprintf(tmp, sizeof(tmp), " rpartner=%016llx",
						 (unsigned long long)rk.partner_ext);
					line_append(line, cap, used, tmp);
				}
			}
		} else if (cmd_id == ZB_APS_CMD_VERIFY_KEY) {
			struct zb_verify_key vk;
			if (zb_aps_parse_verify_key(cmd_payload, cmd_len, &vk)) {
				snprintf(tmp, sizeof(tmp), " vkeytype=%u vsrc=%016llx vhash=",
					 (unsigned)vk.key_type,
					 (unsigned long long)vk.src_ext);
				line_append(line, cap, used, tmp);
				line_append_hex(line, cap, used, vk.hash, 16u);
			}
		} else if (cmd_id == ZB_APS_CMD_CONFIRM_KEY) {
			struct zb_confirm_key ck;
			if (zb_aps_parse_confirm_key(cmd_payload, cmd_len, &ck)) {
				snprintf(tmp, sizeof(tmp),
					 " ckstatus=%u ckkeytype=%u cdst=%016llx",
					 (unsigned)ck.status, (unsigned)ck.key_type,
					 (unsigned long long)ck.dst_ext);
				line_append(line, cap, used, tmp);
			}
		} else if (cmd_id == ZB_APS_CMD_RELAY_DOWNSTREAM ||
			   cmd_id == ZB_APS_CMD_RELAY_UPSTREAM) {
			struct zb_aps_relay rel;
			if (zb_aps_parse_relay(cmd_payload, cmd_len, &rel)) {
				snprintf(tmp, sizeof(tmp), " relay_eui=%016llx relay_len=%u",
					 (unsigned long long)rel.eui64, rel.inner_len);
				line_append(line, cap, used, tmp);
				struct zb_aps_info iaps;
				if (zb_aps_parse(rel.inner_aps, rel.inner_len, &iaps)) {
					if (iaps.type == 0u && iaps.has_cluster) {
						const char *zn = (iaps.has_profile &&
								  iaps.profile_id == 0x0000u)
									 ? zb_zdo_cluster_name(
										   iaps.cluster_id)
									 : NULL;
						if (zn) {
							snprintf(tmp, sizeof(tmp),
								 " relay_zdo=%s", zn);
						} else {
							snprintf(tmp, sizeof(tmp),
								 " relay_cluster=0x%04x",
								 (unsigned)iaps.cluster_id);
						}
						line_append(line, cap, used, tmp);
					} else if (iaps.type == 1u && iaps.has_cmd) {
						const char *icn = zb_aps_cmd_name(iaps.cmd_id);
						snprintf(tmp, sizeof(tmp), " relay_acmd=%s",
							 icn ? icn : "unknown");
						line_append(line, cap, used, tmp);
					}
					if (iaps.security) {
						line_append(line, cap, used, " relay_apssec=1");
					}
				}
			}
			line_append(line, cap, used, " acmdpayload=");
			line_append_hex(line, cap, used, aplain, aplen);
		} else {
			line_append(line, cap, used, " acmdpayload=");
			line_append_hex(line, cap, used, aplain, aplen);
		}
	} else {
		if (aps->has_profile && aps->profile_id == 0x0000u && aps->has_cluster) {
			const char *zn = zb_zdo_cluster_name(aps->cluster_id);
			if (zn) {
				snprintf(tmp, sizeof(tmp), " zdo=%s", zn);
				line_append(line, cap, used, tmp);
			}
		} else if (aps->has_profile && aps->profile_id == 0x0104u && aplen >= 3u) {
			uint8_t zfc = aplain[0];
			unsigned zoff = (zfc & 0x04u) ? 3u : 1u;
			if (zoff + 2u <= aplen) {
				snprintf(tmp, sizeof(tmp), " zclfc=0x%02x zclseq=%u zclcmd=0x%02x",
					 (unsigned)zfc, (unsigned)aplain[zoff],
					 (unsigned)aplain[zoff + 1u]);
				line_append(line, cap, used, tmp);
			}
		}
		snprintf(tmp, sizeof(tmp), " apsdlen=%u", aplen);
		line_append(line, cap, used, tmp);
		if (aplen <= 80u) {
			line_append(line, cap, used, " apsdata=");
			line_append_hex(line, cap, used, aplain, aplen);
		}
	}
}

static void append_aps_secure(const struct zb_aps_info *aps, const uint8_t *aps_frame,
			      unsigned aps_frame_len, uint64_t src_ext, bool has_src,
			      char *line, size_t cap, size_t *used)
{
	struct zb_sec_aux aaux;
	if (aps_frame_len <= aps->header_len) {
		return;
	}
	if (!zb_sec_parse_aux(aps_frame + aps->header_len,
			      aps_frame_len - aps->header_len, &aaux)) {
		return;
	}
	const uint8_t *akey = NULL;
	if (aaux.key_id == ZB_SEC_KEY_NETWORK) {
		if (g_nwk_key_set) {
			akey = g_nwk_key;
		}
	} else {
		akey = onchip_link_key();
	}
	if (!akey) {
		return;
	}
	if (!has_src && !aaux.extended_nonce && g_tc_ext_set) {
		src_ext = g_tc_ext;
		has_src = true;
	}
	uint8_t aplain[128];
	unsigned aplen = 0;
	if (zb_sec_aps_decrypt(akey, aps_frame, aps_frame_len, aps->header_len,
			       aps->frame_control, g_nwk_sec_level, src_ext, has_src,
			       aplain, sizeof(aplain), &aplen, NULL)) {
		line_append(line, cap, used, " apsdec=1");
		if (aaux.verified_fc) {
			line_append(line, cap, used, " apsverfc=1");
		}
		append_aps_plain(aps, aplain, aplen, line, cap, used);
	} else {
		line_append(line, cap, used, " apsdecfail=1");
	}
}

static IRAM_ATTR void decode_frame_cb(const uint8_t *psdu, uint8_t len, int lqi, bool fcs_ok, void *user)
{
	struct decode_ctx *ctx = user;
	char line[1280];
	char mac_text[192];
	char nwk_text[384];
	char aps_text[192];
	size_t used;
	struct zb_mac_info mac;
	bool mac_ok = zb_mac_parse(psdu, len, &mac);

	if (fcs_ok) {
		g_stats.frames_good++;
	} else {
		g_stats.frames_bad++;
		if (!ctx->show_bad) {
			return;
		}
	}

	uint32_t end_pos = ieee154_phy_rx_position_i(&g_rx);
	uint32_t start_pos = ieee154_phy_rx_frame_start_i(&g_rx);
	/* A frame caught mid-preamble at the window start has a "negative"
	 * start; clamp it to the start of the capture. */
	if (start_pos > end_pos) {
		start_pos = 0;
	}
	used = (size_t)snprintf(line, sizeof(line),
				"ZBFRAME fcs=%s len=%u lqi=%d start=%u end=%u",
				fcs_ok ? "ok" : "bad", (unsigned)len, lqi,
				(unsigned)start_pos, (unsigned)end_pos);
	if (used >= sizeof(line)) {
		used = sizeof(line) - 1u;
	}
	if (mac_ok) {
		zb_mac_describe(&mac, mac_text, sizeof(mac_text));
		line_append(line, sizeof(line), &used, mac_text);
	}
	if (mac_ok && mac.type == 1u && mac.payload_len >= 8u) {
		struct zb_nwk_info nwk;
		if (zb_nwk_parse(psdu + mac.header_len, mac.payload_len, &nwk)) {
			zb_nwk_describe(&nwk, nwk_text, sizeof(nwk_text));
			line_append(line, sizeof(line), &used, nwk_text);
			if (nwk.security && nwk.aux_valid) {
				if (g_nwk_key_set) {
					uint8_t plain[128];
					unsigned plain_len = 0;
					uint64_t fb = 0;
					bool has_fb = mac.has_src && mac.src_mode == 3u;
					if (has_fb) {
						fb = mac.src_addr;
					}
					if (zb_sec_nwk_decrypt(g_nwk_key, psdu + mac.header_len,
							       mac.payload_len, nwk.header_len,
							       g_nwk_sec_level, fb, has_fb,
							       plain, sizeof(plain), &plain_len,
							       NULL)) {
						char tmp[128];
						line_append(line, sizeof(line), &used, " dec=1");
						if (nwk.type == 1u && plain_len >= 1u) {
							const char *nm =
								zb_nwk_cmd_name(plain[0]);
							snprintf(tmp, sizeof(tmp), " decncmd=%s",
								 nm ? nm : "unknown");
							line_append(line, sizeof(line), &used, tmp);
							line_append(line, sizeof(line), &used,
								    " decpayload=");
							line_append_hex(line, sizeof(line), &used,
									plain, plain_len);
						} else if (nwk.type == 0u) {
							struct zb_aps_info aps;
							if (zb_aps_parse(plain, plain_len, &aps)) {
								zb_aps_describe(&aps, aps_text,
										sizeof(aps_text));
								line_append(line, sizeof(line),
									    &used, aps_text);
								if (aps.security) {
									uint64_t src =
										nwk.sec_has_source_ext ?
											nwk.sec_source_ext :
											fb;
									bool has_src =
										nwk.sec_has_source_ext ||
										has_fb;
									append_aps_secure(
										&aps, plain, plain_len,
										src, has_src, line,
										sizeof(line), &used);
								} else if (aps.type == 1u || aps.type == 0u) {
									append_aps_plain(
										&aps,
										plain + aps.header_len,
										aps.payload_len, line,
										sizeof(line), &used);
								}
							}
						}
					} else {
						line_append(line, sizeof(line), &used,
							    " decfail=1");
					}
				}
			} else if (!nwk.security && nwk.aps_valid && nwk.aps.security) {
				uint64_t src = 0;
				bool has_src = false;
				if (nwk.src_ieee_present) {
					src = nwk.src_ieee;
					has_src = true;
				} else if (mac.has_src && mac.src_mode == 3u) {
					src = mac.src_addr;
					has_src = true;
				}
				append_aps_secure(&nwk.aps, psdu + mac.header_len + nwk.header_len,
						  nwk.payload_len, src, has_src, line,
						  sizeof(line), &used);
			} else if (!nwk.security && nwk.aps_valid &&
				   (nwk.aps.type == 1u || nwk.aps.type == 0u)) {
				append_aps_plain(&nwk.aps,
						 psdu + mac.header_len + nwk.header_len +
							 nwk.aps.header_len,
						 nwk.aps.payload_len, line, sizeof(line), &used);
			} else if (!nwk.security && nwk.type == 1u && nwk.has_cmd &&
				   nwk.payload_len >= 2u) {
				const uint8_t *np = psdu + mac.header_len + nwk.header_len + 1u;
				unsigned nplen = nwk.payload_len - 1u;
				char tmp[96];
				if (nwk.cmd_id == 0x0eu) {
					struct zb_nwk_comm_req creq;
					if (zb_nwk_parse_comm_req(np, nplen, &creq)) {
						snprintf(tmp, sizeof(tmp),
							 " comm_type=%u comm_cap=0x%02x comm_tlvs=%u",
							 (unsigned)creq.comm_type,
							 (unsigned)creq.capability,
							 creq.tlvs_len);
						line_append(line, sizeof(line), &used, tmp);
					}
				} else if (nwk.cmd_id == 0x0fu) {
					struct zb_nwk_comm_rsp crsp;
					if (zb_nwk_parse_comm_rsp(np, nplen, &crsp)) {
						snprintf(tmp, sizeof(tmp),
							 " comm_addr=0x%04x comm_status=%u",
							 (unsigned)crsp.nwk_addr,
							 (unsigned)crsp.status);
						line_append(line, sizeof(line), &used, tmp);
					}
				}
			}
		}
	}
	if (mac_ok && mac.type == 3u && mac.cmd_id == 0x02u) {
		struct zb_assoc_rsp rsp;
		if (zb_mac_parse_assoc_rsp(&mac, psdu, &rsp)) {
			const char *name = zb_mac_assoc_status_name(rsp.status);
			char tmp[160];
			if (rsp.has_short_addr) {
				snprintf(tmp, sizeof(tmp),
					 " assoc_status=%s status=%u assoc_addr=0x%04x",
					 name ? name : "unknown", (unsigned)rsp.status,
					 (unsigned)rsp.short_addr);
			} else {
				snprintf(tmp, sizeof(tmp), " assoc_status=%s status=%u",
					 name ? name : "unknown", (unsigned)rsp.status);
			}
			line_append(line, sizeof(line), &used, tmp);
		}
	}
	if (mac_ok && mac.type == 0u) {
		struct zb_beacon_info bcn;
		if (zb_beacon_parse(psdu + mac.header_len, mac.payload_len, &bcn)) {
			if (bcn.pan_coordinator && mac.has_src && mac.src_mode == 3u) {
				zb_onchip_set_tc_ext(mac.src_addr, true);
			}
			zb_beacon_describe(&bcn, nwk_text, sizeof(nwk_text));
			line_append(line, sizeof(line), &used, nwk_text);
		}
	}
	line_append(line, sizeof(line), &used, " psdu=");
	line_append_hex(line, sizeof(line), &used, psdu, len);
	if (used + 1u < sizeof(line)) {
		line[used++] = '\n';
	}
	line[used] = '\0';
	if (ctx->emit) {
		ctx->emit(line, ctx->user);
	}
}

void zb_onchip_init(void)
{
	if (!g_initialized) {
		ieee154_phy_init();
		ieee154_phy_rx_init(&g_rx);
		g_initialized = true;
	}
}

void zb_onchip_reset_stats(void)
{
	memset(&g_stats, 0, sizeof(g_stats));
	ieee154_phy_rx_counts_clear_i(&g_rx);
}

void zb_onchip_get_stats(struct zb_onchip_stats *out)
{
	struct ieee154_phy_counts counts;

	ieee154_phy_rx_counts_i(&g_rx, &counts);
	g_stats.phy = counts;
	*out = g_stats;
}

/* Decimate one block of R input samples per output sample. */
static IRAM_ATTR unsigned decimate_block(const uint32_t *words, unsigned in_off, unsigned ratio,
			       int16_t *out, unsigned max_out)
{
	unsigned out_n = max_out;

	/* Caller guarantees in_off + out_n * ratio <= n_samples. */
	if (ratio == 1u) {
		for (unsigned k = 0; k < out_n; k++) {
			uint32_t w = words[in_off + k];
			int i = sign_extend_10(w & 0x3ffu);
			int nq = sign_extend_10((w >> 10) & 0x3ffu);
			out[2u * k] = (int16_t)(i * 4);
			out[2u * k + 1u] = (int16_t)(-nq * 4);
		}
	} else if (ratio == 4u) {
		for (unsigned k = 0; k < out_n; k++) {
			const uint32_t *p = &words[in_off + 4u * k];
			uint32_t w0 = p[0], w1 = p[1], w2 = p[2], w3 = p[3];
			/* Unsigned 10-bit fields differ from signed by +512, so
			 * the bias cancels after summing. Avoids four sign extends. */
			int sum_i = (int)(((w0 & 0x3ffu) + (w1 & 0x3ffu) +
					   (w2 & 0x3ffu) + (w3 & 0x3ffu)) - 2048u);
			int sum_q = 2048 - (int)((((w0 >> 10) & 0x3ffu) +
						  ((w1 >> 10) & 0x3ffu) +
						  ((w2 >> 10) & 0x3ffu) +
						  ((w3 >> 10) & 0x3ffu)));
			out[2u * k] = (int16_t)sum_i; /* sum/4 * 4 = sum */
			out[2u * k + 1u] = (int16_t)sum_q;
		}
	} else if (ratio == 2u) {
		for (unsigned k = 0; k < out_n; k++) {
			const uint32_t *p = &words[in_off + 2u * k];
			uint32_t w0 = p[0], w1 = p[1];
			int sum_i = (int)((w0 & 0x3ffu) + (w1 & 0x3ffu)) - 1024;
			int sum_q = 1024 - (int)(((w0 >> 10) & 0x3ffu) +
						 ((w1 >> 10) & 0x3ffu));
			/* sum/2 * 4 = 2*sum */
			out[2u * k] = (int16_t)(sum_i * 2);
			out[2u * k + 1u] = (int16_t)(sum_q * 2);
		}
	} else {
		for (unsigned k = 0; k < out_n; k++) {
			const uint32_t *p = &words[in_off + ratio * k];
			int sum_i = 0;
			int sum_q = 0;
			for (unsigned j = 0; j < ratio; j++) {
				uint32_t w = p[j];
				int i = sign_extend_10(w & 0x3ffu);
				int nq = sign_extend_10((w >> 10) & 0x3ffu);
				sum_i += i;
				sum_q -= nq;
			}
			/* Average then scale to about +/-2048 (10-bit * 4). */
			out[2u * k] = (int16_t)((sum_i * 4) / (int)ratio);
			out[2u * k + 1u] = (int16_t)((sum_q * 4) / (int)ratio);
		}
	}
	return out_n;
}

static inline uint32_t ring_word(const uint32_t *words, unsigned mask, unsigned pos)
{
	return words[pos & mask];
}

/* Decimate R consecutive samples from a cyclic ring starting at pos. */
static IRAM_ATTR unsigned decimate_ring_block(const uint32_t *words, unsigned mask, unsigned pos,
					      unsigned ratio, int16_t *out, unsigned max_out)
{
	unsigned out_n = max_out;

	if (ratio == 4u) {
		const unsigned size = mask + 1u;
		unsigned k = 0;
		int16_t *dst = out;
		while (k < out_n) {
			unsigned p = pos & mask;
			unsigned avail = (size - p) / 4u;
			if (avail == 0u) {
				/* One group straddles the ring wrap. */
				uint32_t w0 = words[p];
				uint32_t w1 = words[(p + 1u) & mask];
				uint32_t w2 = words[(p + 2u) & mask];
				uint32_t w3 = words[(p + 3u) & mask];
				int sum_i = (int)(((w0 & 0x3ffu) + (w1 & 0x3ffu) +
						   (w2 & 0x3ffu) + (w3 & 0x3ffu)) - 2048u);
				int sum_q = 2048 - (int)((((w0 >> 10) & 0x3ffu) +
							  ((w1 >> 10) & 0x3ffu) +
							  ((w2 >> 10) & 0x3ffu) +
							  ((w3 >> 10) & 0x3ffu)));
				dst[0] = (int16_t)sum_i;
				dst[1] = (int16_t)sum_q;
				dst += 2;
				k++;
				pos = (p + 4u) & mask;
				continue;
			}
			unsigned n = out_n - k;
			if (n > avail) n = avail;
			const uint32_t *src = &words[p];
			for (unsigned j = 0; j < n; j++) {
				uint32_t w0 = src[0], w1 = src[1], w2 = src[2], w3 = src[3];
				src += 4;
				int sum_i = (int)(((w0 & 0x3ffu) + (w1 & 0x3ffu) +
						   (w2 & 0x3ffu) + (w3 & 0x3ffu)) - 2048u);
				int sum_q = 2048 - (int)((((w0 >> 10) & 0x3ffu) +
							  ((w1 >> 10) & 0x3ffu) +
							  ((w2 >> 10) & 0x3ffu) +
							  ((w3 >> 10) & 0x3ffu)));
				dst[0] = (int16_t)sum_i;
				dst[1] = (int16_t)sum_q;
				dst += 2;
			}
			k += n;
			pos = (p + 4u * n) & mask;
		}
	} else if (ratio == 2u) {
		for (unsigned k = 0; k < out_n; k++) {
			unsigned p = pos + 2u * k;
			uint32_t w0 = ring_word(words, mask, p);
			uint32_t w1 = ring_word(words, mask, p + 1u);
			int sum_i = (int)((w0 & 0x3ffu) + (w1 & 0x3ffu)) - 1024;
			int sum_q = 1024 - (int)(((w0 >> 10) & 0x3ffu) +
						 ((w1 >> 10) & 0x3ffu));
			out[2u * k] = (int16_t)(sum_i * 2);
			out[2u * k + 1u] = (int16_t)(sum_q * 2);
		}
	} else if (ratio == 1u) {
		for (unsigned k = 0; k < out_n; k++) {
			uint32_t w = ring_word(words, mask, pos + k);
			int i = sign_extend_10(w & 0x3ffu);
			int nq = sign_extend_10((w >> 10) & 0x3ffu);
			out[2u * k] = (int16_t)(i * 4);
			out[2u * k + 1u] = (int16_t)(-nq * 4);
		}
	} else {
		for (unsigned k = 0; k < out_n; k++) {
			int sum_i = 0, sum_q = 0;
			for (unsigned j = 0; j < ratio; j++) {
				uint32_t w = ring_word(words, mask, pos + ratio * k + j);
				sum_i += sign_extend_10(w & 0x3ffu);
				sum_q -= sign_extend_10((w >> 10) & 0x3ffu);
			}
			out[2u * k] = (int16_t)((sum_i * 4) / (int)ratio);
			out[2u * k + 1u] = (int16_t)((sum_q * 4) / (int)ratio);
		}
	}
	return out_n;
}

IRAM_ATTR void zb_onchip_decode(const uint32_t *words, unsigned n_samples, unsigned rate_hz, bool show_bad,
		      zb_onchip_emit_t emit, void *user)
{
	struct decode_ctx ctx = { .emit = emit, .user = user, .show_bad = show_bad };

	if (!g_initialized) {
		zb_onchip_init();
	}
	if (rate_hz < ZB_PHY_RATE_HZ || rate_hz % ZB_PHY_RATE_HZ != 0u) {
		return;
	}
	unsigned ratio = rate_hz / ZB_PHY_RATE_HZ;
	unsigned out_total = n_samples / ratio;
	if (out_total == 0u) {
		return;
	}

	g_stats.snapshots++;
	ieee154_phy_rx_reset_i(&g_rx);
	ieee154_phy_set_all_cb_i(&g_rx, decode_frame_cb, &ctx);
	g_rx.pos = 0;
	g_rx.n_total = 0;

	unsigned in_off = 0;
	unsigned out_done = 0;
	while (out_done < out_total) {
		unsigned out_n = out_total - out_done;
		if (out_n > ZB_BLOCK_SAMPLES) {
			out_n = ZB_BLOCK_SAMPLES;
		}
		unsigned c0 = esp_cpu_get_cycle_count();
		decimate_block(words, in_off, ratio, g_block, out_n);
		unsigned c1 = esp_cpu_get_cycle_count();
		ieee154_phy_rx_block_i(&g_rx, g_block, out_n);
		unsigned c2 = esp_cpu_get_cycle_count();
		g_stats.dec_cycles += c1 - c0;
		g_stats.phy_cycles += c2 - c1;
		in_off += out_n * ratio;
		out_done += out_n;
	}
}

IRAM_ATTR void zb_onchip_decode_segments(const uint32_t *const *words, const unsigned *starts,
					const unsigned *lens, const unsigned *masks, unsigned nsegments,
					unsigned rate_hz, bool show_bad, zb_onchip_emit_t emit, void *user)
{
	struct decode_ctx ctx = { .emit = emit, .user = user, .show_bad = show_bad };

	if (!g_initialized) {
		zb_onchip_init();
	}
	if (rate_hz < ZB_PHY_RATE_HZ || rate_hz % ZB_PHY_RATE_HZ != 0u) {
		return;
	}
	unsigned ratio = rate_hz / ZB_PHY_RATE_HZ;
	unsigned total_out = 0;
	for (unsigned s = 0; s < nsegments; s++) total_out += lens[s] / ratio;
	if (total_out == 0u) {
		return;
	}

	g_stats.snapshots++;
	ieee154_phy_rx_reset_i(&g_rx);
	ieee154_phy_set_all_cb_i(&g_rx, decode_frame_cb, &ctx);
	g_rx.pos = 0;
	g_rx.n_total = 0;

	for (unsigned s = 0; s < nsegments; s++) {
		unsigned seg_out = lens[s] / ratio;
		unsigned in_off = 0;
		unsigned out_done = 0;
		while (out_done < seg_out) {
			unsigned out_n = seg_out - out_done;
			if (out_n > ZB_BLOCK_SAMPLES) {
				out_n = ZB_BLOCK_SAMPLES;
			}
			unsigned c0 = esp_cpu_get_cycle_count();
			decimate_ring_block(words[s], masks[s], starts[s] + in_off, ratio, g_block,
					    out_n);
			unsigned c1 = esp_cpu_get_cycle_count();
			ieee154_phy_rx_block_i(&g_rx, g_block, out_n);
			unsigned c2 = esp_cpu_get_cycle_count();
			g_stats.dec_cycles += c1 - c0;
			g_stats.phy_cycles += c2 - c1;
			in_off += out_n * ratio;
			out_done += out_n;
		}
	}
}

IRAM_ATTR void zb_onchip_decode_iq_segments(const int16_t *const *segs, const unsigned *lens,
					    unsigned nsegments, bool show_bad,
					    zb_onchip_emit_t emit, void *user)
{
	struct decode_ctx ctx = { .emit = emit, .user = user, .show_bad = show_bad };

	if (!g_initialized) {
		zb_onchip_init();
	}
	unsigned total_out = 0;
	for (unsigned s = 0; s < nsegments; s++) total_out += lens[s];
	if (total_out == 0u) {
		return;
	}

	g_stats.snapshots++;
	ieee154_phy_rx_reset_i(&g_rx);
	ieee154_phy_set_all_cb_i(&g_rx, decode_frame_cb, &ctx);
	g_rx.pos = 0;
	g_rx.n_total = 0;

	for (unsigned s = 0; s < nsegments; s++) {
		unsigned done = 0;
		unsigned len = lens[s];
		const int16_t *iq = segs[s];
		while (done < len) {
			unsigned n = len - done;
			if (n > ZB_BLOCK_SAMPLES) {
				n = ZB_BLOCK_SAMPLES;
			}
			unsigned c0 = esp_cpu_get_cycle_count();
			ieee154_phy_rx_block_i(&g_rx, iq + 2u * done, n);
			unsigned c1 = esp_cpu_get_cycle_count();
			g_stats.phy_cycles += c1 - c0;
			done += n;
		}
	}
}

/* ---- Early header decode for the real-time ACK path ---------------------- */

struct hdr_slot {
	bool used;
	uint8_t len;
	uint8_t have;
	uint8_t bytes[16];
	uint32_t end_pos;
};

struct hdr_ctx {
	struct hdr_slot slot[2];
	zb_onchip_hdr_decide_t decide;
	void *user;
	bool stopped;
	struct zb_onchip_hdr result;
};

static struct ieee154_phy_rx g_hdr_rx;

static struct hdr_slot *hdr_slot_for(struct hdr_ctx *ctx, uint8_t len, uint32_t end_pos)
{
	struct hdr_slot *free_slot = NULL;
	for (unsigned i = 0; i < 2u; i++) {
		struct hdr_slot *s = &ctx->slot[i];
		if (s->used && s->len == len) {
			int32_t d = (int32_t)(end_pos - s->end_pos);
			if (d >= -4 && d <= 4) {
				return s;
			}
		}
		if (!s->used && !free_slot) {
			free_slot = s;
		}
	}
	if (!free_slot) {
		free_slot = &ctx->slot[0];
	}
	memset(free_slot, 0, sizeof(*free_slot));
	free_slot->used = true;
	free_slot->len = len;
	free_slot->end_pos = end_pos;
	return free_slot;
}

static bool hdr_cb(const uint8_t *psdu, uint8_t have, uint8_t len, uint32_t end_pos,
		   void *user)
{
	struct hdr_ctx *ctx = user;
	if (ctx->stopped) {
		return false;
	}
	struct hdr_slot *slot = hdr_slot_for(ctx, len, end_pos);
	if (have == 0u) {
		slot->have = 0;
		return true;
	}
	if (have > sizeof(slot->bytes)) {
		return false;
	}
	for (unsigned i = 0; i < have; i++) {
		slot->bytes[i] = psdu[i];
	}
	slot->have = have;
	struct zb_onchip_hdr view;
	view.len = len;
	view.have = have;
	memset(view.bytes, 0, sizeof(view.bytes));
	memcpy(view.bytes, slot->bytes, have);
	view.end_pos = end_pos;
	view.frame_start = (int32_t)end_pos - (int32_t)IEEE154_PHY_FRAME_SAMPLES(len);
	if (ctx->decide && ctx->decide(&view, ctx->user)) {
		ctx->stopped = true;
		ctx->result = view;
		return false;
	}
	return true;
}

IRAM_ATTR bool zb_onchip_decode_header(const uint32_t *words, unsigned n_samples,
				       unsigned rate_hz, zb_onchip_hdr_decide_t decide,
				       void *user, struct zb_onchip_hdr *out)
{
	if (!g_initialized) {
		zb_onchip_init();
	}
	memset(out, 0, sizeof(*out));
	if (rate_hz < ZB_PHY_RATE_HZ || rate_hz % ZB_PHY_RATE_HZ != 0u) {
		return false;
	}
	unsigned ratio = rate_hz / ZB_PHY_RATE_HZ;
	unsigned out_total = n_samples / ratio;
	if (out_total == 0u) {
		return false;
	}
	struct hdr_ctx ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.decide = decide;
	ctx.user = user;

	ieee154_phy_rx_init(&g_hdr_rx);
	ieee154_phy_set_hdr_cb_i(&g_hdr_rx, hdr_cb, &ctx);
	ieee154_phy_set_all_cb_i(&g_hdr_rx, NULL, NULL);

	unsigned in_off = 0;
	unsigned out_done = 0;
	while (out_done < out_total && !ctx.stopped) {
		unsigned block = 128u;
		if (block > out_total - out_done) {
			block = out_total - out_done;
		}
		decimate_block(words, in_off, ratio, g_block, block);
		ieee154_phy_rx_block_i(&g_hdr_rx, g_block, block);
		in_off += block * ratio;
		out_done += block;
		if (out_done >= 1120u && !ctx.slot[0].used && !ctx.slot[1].used) {
			/* No PHR within ~280 us after the energy trigger: not a frame. */
			break;
		}
	}
	if (!ctx.stopped) {
		return false;
	}
	*out = ctx.result;
	return true;
}

IRAM_ATTR bool zb_onchip_decode_header_segments(const uint32_t *const *words,
						const unsigned *starts, const unsigned *lens,
						const unsigned *masks, unsigned nsegments,
						unsigned rate_hz, unsigned max_out,
						zb_onchip_hdr_decide_t decide, void *user,
						struct zb_onchip_hdr *out)
{
	if (!g_initialized) {
		zb_onchip_init();
	}
	memset(out, 0, sizeof(*out));
	if (rate_hz < ZB_PHY_RATE_HZ || rate_hz % ZB_PHY_RATE_HZ != 0u) {
		return false;
	}
	unsigned ratio = rate_hz / ZB_PHY_RATE_HZ;
	if (ratio == 0u || max_out == 0u) {
		return false;
	}
	unsigned total_out = 0;
	for (unsigned s = 0; s < nsegments; s++) total_out += lens[s] / ratio;
	if (total_out > max_out) total_out = max_out;
	if (total_out == 0u) {
		return false;
	}

	struct hdr_ctx ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.decide = decide;
	ctx.user = user;
	ieee154_phy_rx_init(&g_hdr_rx);
	ieee154_phy_set_hdr_cb_i(&g_hdr_rx, hdr_cb, &ctx);
	ieee154_phy_set_all_cb_i(&g_hdr_rx, NULL, NULL);

	unsigned out_done = 0;
	for (unsigned s = 0; s < nsegments && out_done < total_out && !ctx.stopped; s++) {
		unsigned seg_out = lens[s] / ratio;
		if (seg_out > total_out - out_done) seg_out = total_out - out_done;
		unsigned in_off = 0;
		unsigned seg_done = 0;
		while (seg_done < seg_out && !ctx.stopped) {
			unsigned block = 128u;
			if (block > seg_out - seg_done) block = seg_out - seg_done;
			decimate_ring_block(words[s], masks[s], starts[s] + in_off, ratio,
					    g_block, block);
			ieee154_phy_rx_block_i(&g_hdr_rx, g_block, block);
			in_off += block * ratio;
			seg_done += block;
			out_done += block;
		}
	}
	if (!ctx.stopped) {
		return false;
	}
	*out = ctx.result;
	return true;
}

IRAM_ATTR bool zb_onchip_decode_header_iq_segments(const int16_t *const *segs,
						   const unsigned *lens, unsigned nsegments,
						   unsigned max_out,
						   zb_onchip_hdr_decide_t decide, void *user,
						   struct zb_onchip_hdr *out)
{
	if (!g_initialized) {
		zb_onchip_init();
	}
	memset(out, 0, sizeof(*out));
	if (max_out == 0u) {
		return false;
	}
	unsigned total_out = 0;
	for (unsigned s = 0; s < nsegments; s++) total_out += lens[s];
	if (total_out > max_out) total_out = max_out;
	if (total_out == 0u) {
		return false;
	}

	struct hdr_ctx ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.decide = decide;
	ctx.user = user;
	ieee154_phy_rx_init(&g_hdr_rx);
	ieee154_phy_set_hdr_cb_i(&g_hdr_rx, hdr_cb, &ctx);
	ieee154_phy_set_all_cb_i(&g_hdr_rx, NULL, NULL);

	unsigned out_done = 0;
	for (unsigned s = 0; s < nsegments && out_done < total_out && !ctx.stopped; s++) {
		unsigned seg_done = 0;
		unsigned seg_len = lens[s];
		if (seg_len > total_out - out_done) seg_len = total_out - out_done;
		const int16_t *iq = segs[s];
		while (seg_done < seg_len && !ctx.stopped) {
			unsigned block = 128u;
			if (block > seg_len - seg_done) block = seg_len - seg_done;
			ieee154_phy_rx_block_i(&g_hdr_rx, iq + 2u * seg_done, block);
			seg_done += block;
			out_done += block;
		}
	}
	if (!ctx.stopped) {
		return false;
	}
	*out = ctx.result;
	return true;
}
