/*
 * Minimal Zigbee NWK/APS header parser for ESP-SDR Zigbee frames.
 *
 * Parses the Zigbee network and APS headers carried inside an 802.15.4 MAC
 * data frame payload. Optional NWK fields (extended addresses, multicast,
 * source route) are handled. Security-protected payloads are reported but
 * not decrypted; APS parsing stops at the auxiliary security header.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZB_NWK_H_
#define ZB_NWK_H_

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct zb_aps_info {
	uint8_t frame_control;
	uint8_t type;          /* 0 data, 1 command, 2 ACK */
	uint8_t delivery_mode; /* 0 unicast, 2 broadcast, 3 group */
	bool ack_format;
	bool security;
	bool ack_request;
	bool ext_header;
	bool has_dst_ep;
	bool has_group;
	uint8_t dst_ep;
	uint16_t group_addr;
	bool has_cluster;
	bool has_profile;
	bool has_src_ep;
	bool has_counter;
	bool has_cmd;
	uint16_t cluster_id;
	uint16_t profile_id;
	uint8_t src_ep;
	uint8_t counter;
	uint8_t cmd_id;
	/* APS Extended Header fragmentation sub-fields (R23.2 §2.2.5.1.8). */
	bool has_ext_fc;
	uint8_t ext_fc;
	uint8_t frag_type;
	bool has_block_num;
	uint8_t block_num;
	bool has_ack_bitfield;
	uint8_t ack_bitfield;
	unsigned header_len;
	unsigned payload_len;
};

struct zb_nwk_info {
	uint16_t frame_control;
	uint8_t type; /* 0 data, 1 NWK command, 3 inter-PAN */
	uint8_t version;
	uint8_t discover_route;
	bool multicast;
	bool security;
	bool source_route;
	bool dst_ieee_present;
	bool src_ieee_present;
	bool end_device_initiator;
	uint16_t dst_addr;
	uint16_t src_addr;
	uint8_t radius;
	uint8_t seq;
	uint64_t dst_ieee;
	uint64_t src_ieee;
	uint8_t multicast_control;
	bool has_src_route;
	uint8_t relay_count;
	uint8_t relay_index;
	bool has_cmd;
	uint8_t cmd_id;
	bool aps_valid;
	struct zb_aps_info aps;
	unsigned header_len;
	unsigned payload_len;
	/* NWK auxiliary security header (when security is set). */
	bool aux_valid;
	uint8_t sec_control;
	uint8_t sec_level;
	uint8_t sec_key_id;
	bool sec_ext_nonce;
	uint32_t sec_frame_counter;
	uint64_t sec_source_ext;
	bool sec_has_source_ext;
	uint8_t sec_key_seq;
	bool sec_has_key_seq;
	unsigned sec_aux_len;
};

static inline uint16_t zb_nwk_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static inline uint64_t zb_nwk_le64(const uint8_t *p)
{
	uint64_t v = 0;
	for (unsigned i = 0; i < 8u; i++) {
		v |= (uint64_t)p[i] << (8u * i);
	}
	return v;
}

static inline const char *zb_nwk_type_name(uint8_t type)
{
	switch (type) {
	case 0: return "data";
	case 1: return "cmd";
	case 3: return "interpan";
	default: return "reserved";
	}
}

static inline const char *zb_nwk_cmd_name(uint8_t id)
{
	switch (id) {
	case 0x01: return "route-request";
	case 0x02: return "route-reply";
	case 0x03: return "network-status";
	case 0x04: return "leave";
	case 0x05: return "route-record";
	case 0x06: return "rejoin-request";
	case 0x07: return "rejoin-response";
	case 0x08: return "link-status";
	case 0x09: return "network-report";
	case 0x0a: return "network-update";
	case 0x0b: return "ed-timeout-request";
	case 0x0c: return "ed-timeout-response";
	case 0x0d: return "link-power-delta";
	case 0x0e: return "commissioning-request";
	case 0x0f: return "commissioning-response";
	default: return NULL;
	}
}

static inline const char *zb_zdo_cluster_name(uint16_t cluster_id)
{
	switch (cluster_id) {
	case 0x0000: return "nwk-addr-req";
	case 0x0001: return "ieee-addr-req";
	case 0x0002: return "node-desc-req";
	case 0x0003: return "power-desc-req";
	case 0x0004: return "simple-desc-req";
	case 0x0005: return "active-ep-req";
	case 0x0006: return "match-desc-req";
	case 0x0013: return "device-annce";
	case 0x0036: return "mgmt-permit-joining-req";
	case 0x0040: return "sec-key-neg-req";
	case 0x0041: return "sec-auth-token-req";
	case 0x0042: return "sec-auth-level-req";
	case 0x0043: return "sec-set-config-req";
	case 0x0044: return "sec-get-config-req";
	case 0x0045: return "sec-key-update-req";
	case 0x0046: return "sec-decommission-req";
	case 0x0047: return "sec-challenge-req";
	case 0x8000: return "nwk-addr-rsp";
	case 0x8001: return "ieee-addr-rsp";
	case 0x8002: return "node-desc-rsp";
	case 0x8003: return "power-desc-rsp";
	case 0x8004: return "simple-desc-rsp";
	case 0x8005: return "active-ep-rsp";
	case 0x8006: return "match-desc-rsp";
	case 0x8036: return "mgmt-permit-joining-rsp";
	case 0x8040: return "sec-key-neg-rsp";
	case 0x8041: return "sec-auth-token-rsp";
	case 0x8042: return "sec-auth-level-rsp";
	case 0x8043: return "sec-set-config-rsp";
	case 0x8044: return "sec-get-config-rsp";
	case 0x8045: return "sec-key-update-rsp";
	case 0x8046: return "sec-decommission-rsp";
	case 0x8047: return "sec-challenge-rsp";
	default: return NULL;
	}
}

static inline const char *zb_aps_type_name(uint8_t type)
{
	switch (type) {
	case 0: return "data";
	case 1: return "cmd";
	case 2: return "ack";
	default: return "reserved";
	}
}

/* Parse the APS header at the start of an NWK data payload. */
static inline bool zb_aps_parse(const uint8_t *p, unsigned len, struct zb_aps_info *out)
{
	memset(out, 0, sizeof(*out));
	if (len < 1u) {
		return false;
	}
	out->frame_control = p[0];
	out->type = (uint8_t)(p[0] & 0x03u);
	out->delivery_mode = (uint8_t)((p[0] >> 2) & 0x03u);
	out->ack_format = (p[0] >> 4) & 1u;
	out->security = (p[0] >> 5) & 1u;
	out->ack_request = (p[0] >> 6) & 1u;
	out->ext_header = (p[0] >> 7) & 1u;
	if (out->type > 2u) {
		return false;
	}

	unsigned pos = 1u;
	if (out->type == 0u) {
		if (out->delivery_mode == 3u) {
			if (pos + 2u > len) {
				return false;
			}
			out->group_addr = zb_nwk_le16(p + pos);
			out->has_group = true;
			pos += 2u;
		} else {
			if (pos + 1u > len) {
				return false;
			}
			out->dst_ep = p[pos++];
			out->has_dst_ep = true;
		}
		if (pos + 5u > len) {
			return false;
		}
		out->cluster_id = zb_nwk_le16(p + pos);
		out->has_cluster = true;
		pos += 2u;
		out->profile_id = zb_nwk_le16(p + pos);
		out->has_profile = true;
		pos += 2u;
		out->src_ep = p[pos++];
		out->has_src_ep = true;
		if (pos + 1u > len) {
			return false;
		}
		out->counter = p[pos++];
		out->has_counter = true;
		if (out->ext_header) {
			if (pos + 1u > len) {
				return false;
			}
			out->ext_fc = p[pos++];
			out->frag_type = (uint8_t)(out->ext_fc & 0x03u);
			out->has_ext_fc = true;
			if (out->frag_type != 0u) {
				if (pos + 1u > len) {
					return false;
				}
				out->block_num = p[pos++];
				out->has_block_num = true;
			}
		}
	} else if (out->type == 1u) {
		if (pos + 1u > len) {
			return false;
		}
		out->counter = p[pos++];
		out->has_counter = true;
		/* The APS command header is frame control + APS counter only
		 * (spec R23 Figure 2-8). The command identifier is the first
		 * payload octet; it is only visible here for unsecured frames
		 * (on secured frames the auxiliary header follows instead). */
		if (!out->security && pos < len) {
			out->cmd_id = p[pos];
			out->has_cmd = true;
		}
	} else {
		/* APS ACK (R23.2 §2.2.5.2.3): ack_format=0 carries addressing
		 * fields plus counter; ack_format=1 carries counter only. */
		if (!out->ack_format && pos + 7u <= len) {
			out->dst_ep = p[pos++];
			out->has_dst_ep = true;
			out->cluster_id = zb_nwk_le16(p + pos);
			out->has_cluster = true;
			pos += 2u;
			out->profile_id = zb_nwk_le16(p + pos);
			out->has_profile = true;
			pos += 2u;
			out->src_ep = p[pos++];
			out->has_src_ep = true;
			out->counter = p[pos++];
			out->has_counter = true;
		} else if (pos + 1u <= len) {
			out->counter = p[pos++];
			out->has_counter = true;
		}
		if (out->ext_header && pos + 1u <= len) {
			out->ext_fc = p[pos++];
			out->frag_type = (uint8_t)(out->ext_fc & 0x03u);
			out->has_ext_fc = true;
			if (out->frag_type != 0u && pos + 2u <= len) {
				out->block_num = p[pos++];
				out->has_block_num = true;
				out->ack_bitfield = p[pos++];
				out->has_ack_bitfield = true;
			}
		}
		out->header_len = pos;
		out->payload_len = len - pos;
		return true;
	}

	out->header_len = pos;
	out->payload_len = len - pos;
	return true;
}

/* Parse a Zigbee NWK header at the start of a MAC data frame payload. */
static inline bool zb_nwk_parse(const uint8_t *p, unsigned len, struct zb_nwk_info *out)
{
	memset(out, 0, sizeof(*out));
	if (len < 8u) {
		return false;
	}
	out->frame_control = zb_nwk_le16(p);
	out->type = (uint8_t)(out->frame_control & 3u);
	out->version = (uint8_t)((out->frame_control >> 2) & 0x0fu);
	out->discover_route = (uint8_t)((out->frame_control >> 6) & 3u);
	out->multicast = (out->frame_control >> 8) & 1u;
	out->security = (out->frame_control >> 9) & 1u;
	out->source_route = (out->frame_control >> 10) & 1u;
	out->dst_ieee_present = (out->frame_control >> 11) & 1u;
	out->src_ieee_present = (out->frame_control >> 12) & 1u;
	out->end_device_initiator = (out->frame_control >> 13) & 1u;

	unsigned pos = 2u;
	out->dst_addr = zb_nwk_le16(p + pos);
	pos += 2u;
	out->src_addr = zb_nwk_le16(p + pos);
	pos += 2u;
	out->radius = p[pos++];
	out->seq = p[pos++];

	if (out->dst_ieee_present) {
		if (pos + 8u > len) {
			return false;
		}
		out->dst_ieee = zb_nwk_le64(p + pos);
		pos += 8u;
	}
	if (out->src_ieee_present) {
		if (pos + 8u > len) {
			return false;
		}
		out->src_ieee = zb_nwk_le64(p + pos);
		pos += 8u;
	}
	if (out->multicast) {
		if (pos + 1u > len) {
			return false;
		}
		out->multicast_control = p[pos++];
	}
	if (out->source_route) {
		if (pos + 2u > len) {
			return false;
		}
		out->relay_count = p[pos++];
		out->relay_index = p[pos++];
		out->has_src_route = true;
		unsigned relay_bytes = 2u * (unsigned)out->relay_count;
		if (pos + relay_bytes > len) {
			return false;
		}
		pos += relay_bytes;
	}

	out->header_len = pos;
	out->payload_len = len - pos;
	if (out->security) {
		/* Parse the auxiliary security header; the payload is encrypted
		 * (or authenticated), so no APS parse is attempted. */
		const uint8_t *a = p + pos;
		unsigned alen = out->payload_len;
		if (alen >= 5u) {
			unsigned ap = 5u;
			bool ok = true;
			out->sec_control = a[0];
			out->sec_level = (uint8_t)(a[0] & 7u);
			out->sec_key_id = (uint8_t)((a[0] >> 3) & 3u);
			out->sec_ext_nonce = ((a[0] >> 5) & 1u) != 0;
			out->sec_frame_counter = (uint32_t)a[1] |
						 ((uint32_t)a[2] << 8) |
						 ((uint32_t)a[3] << 16) |
						 ((uint32_t)a[4] << 24);
			if (out->sec_ext_nonce) {
				if (ap + 8u > alen) {
					ok = false;
				} else {
					out->sec_source_ext = zb_nwk_le64(a + ap);
					out->sec_has_source_ext = true;
					ap += 8u;
				}
			}
			if (ok && out->sec_key_id == 1u) {
				if (ap + 1u > alen) {
					ok = false;
				} else {
					out->sec_key_seq = a[ap++];
					out->sec_has_key_seq = true;
				}
			}
			if (ok) {
				out->aux_valid = true;
				out->sec_aux_len = ap;
			}
		}
		return true;
	}
	if (out->type == 0u) {
		out->aps_valid = zb_aps_parse(p + pos, out->payload_len, &out->aps);
	} else if (out->type == 1u && out->payload_len >= 1u) {
		out->cmd_id = p[pos];
		out->has_cmd = true;
	}
	return true;
}

/* Append compact " aps=... dep=... cluster=..." fields to out. */
static inline size_t zb_aps_describe(const struct zb_aps_info *a, char *out, size_t cap)
{
	size_t off = 0;
	if (cap == 0u) {
		return 0;
	}
#define ZB_APS_ADD(...)                                                              \
	do {                                                                         \
		if (off + 1u < cap) {                                                 \
			int n_ = snprintf(out + off, cap - off, __VA_ARGS__);         \
			if (n_ > 0) {                                                 \
				off += (size_t)n_;                                    \
				if (off >= cap) {                                     \
					off = cap - 1u;                               \
				}                                                     \
			}                                                             \
		}                                                                     \
	} while (0)
	ZB_APS_ADD(" aps=%s", zb_aps_type_name(a->type));
	if (a->type == 0u) {
		if (a->has_dst_ep) {
			ZB_APS_ADD(" dep=%u", (unsigned)a->dst_ep);
		}
		if (a->has_group) {
			ZB_APS_ADD(" agrp=0x%04x", (unsigned)a->group_addr);
		}
		if (a->has_cluster) {
			ZB_APS_ADD(" cluster=0x%04x", (unsigned)a->cluster_id);
		}
		if (a->has_profile) {
			ZB_APS_ADD(" profile=0x%04x", (unsigned)a->profile_id);
		}
		if (a->has_src_ep) {
			ZB_APS_ADD(" sep=%u", (unsigned)a->src_ep);
		}
		if (a->has_counter) {
			ZB_APS_ADD(" aseq=%u", (unsigned)a->counter);
		}
	} else if (a->type == 1u) {
		ZB_APS_ADD(" aseq=%u", (unsigned)a->counter);
		if (a->has_cmd) {
			ZB_APS_ADD(" acmd=0x%02x", (unsigned)a->cmd_id);
		}
	} else if (a->has_counter) {
		ZB_APS_ADD(" aseq=%u", (unsigned)a->counter);
	}
	if (a->has_ext_fc) {
		ZB_APS_ADD(" frag=%u", (unsigned)a->frag_type);
		if (a->has_block_num) {
			ZB_APS_ADD(" blk=%u", (unsigned)a->block_num);
		}
		if (a->has_ack_bitfield) {
			ZB_APS_ADD(" ackbits=0x%02x", (unsigned)a->ack_bitfield);
		}
	}
	if (a->ack_request) {
		ZB_APS_ADD(" apsack=1");
	}
	if (a->security) {
		ZB_APS_ADD(" apssec=1");
	}
	ZB_APS_ADD(" apslen=%u", a->payload_len);
#undef ZB_APS_ADD
	out[off] = '\0';
	return off;
}

/* Append compact " nwk=... ndst=... ..." fields to out. */
static inline size_t zb_nwk_describe(const struct zb_nwk_info *n, char *out, size_t cap)
{
	size_t off = 0;
	if (cap == 0u) {
		return 0;
	}
#define ZB_NWK_ADD(...)                                                              \
	do {                                                                         \
		if (off + 1u < cap) {                                                 \
			int n_ = snprintf(out + off, cap - off, __VA_ARGS__);         \
			if (n_ > 0) {                                                 \
				off += (size_t)n_;                                    \
				if (off >= cap) {                                     \
					off = cap - 1u;                               \
				}                                                     \
			}                                                             \
		}                                                                     \
	} while (0)
	ZB_NWK_ADD(" nwk=%s nver=%u ndst=0x%04x nsrc=0x%04x nrad=%u nseq=%u",
		   zb_nwk_type_name(n->type), (unsigned)n->version,
		   (unsigned)n->dst_addr, (unsigned)n->src_addr,
		   (unsigned)n->radius, (unsigned)n->seq);
	if (n->discover_route) {
		ZB_NWK_ADD(" ndisc=%u", (unsigned)n->discover_route);
	}
	if (n->multicast) {
		ZB_NWK_ADD(" nmcast=0x%02x", (unsigned)n->multicast_control);
	}
	if (n->security) {
		ZB_NWK_ADD(" nsec=1");
		if (n->aux_valid) {
			ZB_NWK_ADD(" seckey=%u secfc=%" PRIu32 " auxlen=%u",
				   (unsigned)n->sec_key_id, n->sec_frame_counter,
				   n->sec_aux_len);
			if (n->sec_ext_nonce && n->sec_has_source_ext) {
				ZB_NWK_ADD(" secsrc=%016llx",
					   (unsigned long long)n->sec_source_ext);
			}
			if (n->sec_has_key_seq) {
				ZB_NWK_ADD(" secseq=%u", (unsigned)n->sec_key_seq);
			}
		}
	}
	if (n->source_route) {
		ZB_NWK_ADD(" nsrcrt=%u/%u", (unsigned)n->relay_index,
			   (unsigned)n->relay_count);
	}
	if (n->dst_ieee_present) {
		ZB_NWK_ADD(" ndstieee=%016llx", (unsigned long long)n->dst_ieee);
	}
	if (n->src_ieee_present) {
		ZB_NWK_ADD(" nsrcieee=%016llx", (unsigned long long)n->src_ieee);
	}
	if (n->end_device_initiator) {
		ZB_NWK_ADD(" nenddev=1");
	}
	if (n->has_cmd) {
		const char *name = zb_nwk_cmd_name(n->cmd_id);
		if (name) {
			ZB_NWK_ADD(" ncmd=%s", name);
		} else {
			ZB_NWK_ADD(" ncmd=0x%02x", (unsigned)n->cmd_id);
		}
	}
	if (n->aps_valid) {
		off += zb_aps_describe(&n->aps, out + off, cap - off);
	}
#undef ZB_NWK_ADD
	out[off] = '\0';
	return off;
}

#endif /* ZB_NWK_H_ */
