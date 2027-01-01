/*
 * Minimal IEEE 802.15.4 MAC header parser for ESP-SDR Zigbee frames.
 *
 * Parses the MAC header from a PSDU (including the two FCS bytes at the end)
 * and formats the useful addressing fields for ZBFRAME output. Security is
 * reported but encrypted payloads and auxiliary security headers are not
 * decrypted here.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZB_MAC_H_
#define ZB_MAC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct zb_mac_info {
	uint16_t frame_control;
	uint8_t type;          /* 0 beacon, 1 data, 2 ACK, 3 MAC command */
	bool security;
	bool frame_pending;
	bool ack_request;
	bool pan_compress;
	bool seq_suppress;
	bool ie_present;
	uint8_t version;
	bool has_seq;
	uint8_t seq;
	bool has_cmd;
	uint8_t cmd_id;        /* MAC command identifier for type=cmd */
	uint8_t dst_mode;
	uint8_t src_mode;
	bool has_dst;
	bool has_src;
	bool has_dst_pan;
	bool has_src_pan;
	uint16_t dst_pan;
	uint16_t src_pan;
	uint64_t dst_addr;
	uint64_t src_addr;
	unsigned header_len;
	unsigned payload_len;
};

static inline uint16_t zb_mac_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static inline uint64_t zb_mac_le64(const uint8_t *p)
{
	uint64_t v = 0;
	for (unsigned i = 0; i < 8u; i++) {
		v |= (uint64_t)p[i] << (8u * i);
	}
	return v;
}

static inline const char *zb_mac_type_name(uint8_t type)
{
	switch (type) {
	case 0: return "beacon";
	case 1: return "data";
	case 2: return "ack";
	case 3: return "cmd";
	default: return "reserved";
	}
}

/* Parse an 802.15.4 PSDU; len includes the final two FCS bytes. */
static inline bool zb_mac_parse(const uint8_t *psdu, uint8_t len, struct zb_mac_info *out)
{
	memset(out, 0, sizeof(*out));
	if (len < 2u) {
		return false;
	}
	const unsigned end = (unsigned)len - 2u; /* MAC payload ends before FCS */
	if (end < 2u) {
		return false;
	}

	out->frame_control = zb_mac_le16(psdu);
	out->type = (uint8_t)(out->frame_control & 7u);
	out->security = (out->frame_control >> 3) & 1u;
	out->frame_pending = (out->frame_control >> 4) & 1u;
	out->ack_request = (out->frame_control >> 5) & 1u;
	out->pan_compress = (out->frame_control >> 6) & 1u;
	out->seq_suppress = (out->frame_control >> 8) & 1u;
	out->ie_present = (out->frame_control >> 9) & 1u;
	out->dst_mode = (uint8_t)((out->frame_control >> 10) & 3u);
	out->version = (uint8_t)((out->frame_control >> 12) & 3u);
	out->src_mode = (uint8_t)((out->frame_control >> 14) & 3u);

	unsigned pos = 2u;
	if (!out->seq_suppress) {
		if (pos >= end) {
			return false;
		}
		out->seq = psdu[pos++];
		out->has_seq = true;
	}

	bool beacon = out->type == 0u;
	if (!beacon && out->dst_mode != 0u) {
		if (out->dst_mode != 2u && out->dst_mode != 3u) {
			return false;
		}
		if (pos + 2u > end) {
			return false;
		}
		out->dst_pan = zb_mac_le16(&psdu[pos]);
		out->has_dst_pan = true;
		pos += 2u;
		unsigned n = out->dst_mode == 2u ? 2u : 8u;
		if (pos + n > end) {
			return false;
		}
		out->dst_addr = n == 2u ? zb_mac_le16(&psdu[pos]) : zb_mac_le64(&psdu[pos]);
		out->has_dst = true;
		pos += n;
	}

	if (out->src_mode != 0u) {
		if (out->src_mode != 2u && out->src_mode != 3u) {
			return false;
		}
		/* Beacons always carry the source PAN. Otherwise PAN ID
		 * compression omits it when a destination PAN was present. */
		bool src_pan_present = beacon || !out->pan_compress || !out->has_dst_pan;
		if (src_pan_present) {
			if (pos + 2u > end) {
				return false;
			}
			out->src_pan = zb_mac_le16(&psdu[pos]);
			out->has_src_pan = true;
			pos += 2u;
		} else {
			out->src_pan = out->dst_pan;
			out->has_src_pan = true;
		}
		unsigned n = out->src_mode == 2u ? 2u : 8u;
		if (pos + n > end) {
			return false;
		}
		out->src_addr = n == 2u ? zb_mac_le16(&psdu[pos]) : zb_mac_le64(&psdu[pos]);
		out->has_src = true;
		pos += n;
	}

	out->header_len = pos;
	out->payload_len = end >= pos ? end - pos : 0u;
	if (out->type == 3u && out->payload_len >= 1u) {
		out->cmd_id = psdu[pos];
		out->has_cmd = true;
	}
	return true;
}

struct zb_beacon_info {
	uint16_t superframe_spec;
	bool pan_coordinator;
	bool association_permit;
	uint8_t gts_spec;
	uint8_t pending_spec;
	unsigned payload_len;
	bool has_zigbee_payload;
	uint8_t protocol_id;
	uint8_t stack_profile;
	uint8_t protocol_version;
	bool router_capacity;
	uint8_t device_depth;
	bool end_device_capacity;
	uint64_t extended_pan_id;
	uint32_t tx_offset;
	uint8_t update_id;
	/* Zigbee Core R23.2 Beacon Appendix TLVs (§3.6.8), optional. */
	bool has_appendix_tlvs;
	unsigned appendix_len;
	bool has_router_info;
	uint16_t router_info;
	bool has_key_neg;
	uint8_t key_neg_proto_mask;
	uint8_t key_neg_secret_mask;
};

/* Parse the MAC payload of a beacon frame: superframe spec, optional GTS
 * fields, pending address fields, then the 15-octet Zigbee beacon payload. */
static inline bool zb_beacon_parse(const uint8_t *p, unsigned len, struct zb_beacon_info *out)
{
	memset(out, 0, sizeof(*out));
	if (len < 4u) {
		return false;
	}
	out->superframe_spec = zb_mac_le16(p);
	out->pan_coordinator = (out->superframe_spec >> 14) & 1u;
	out->association_permit = (out->superframe_spec >> 15) & 1u;

	unsigned pos = 2u;
	out->gts_spec = p[pos++];
	if (out->gts_spec & 0x80u) {
		if (pos + 1u > len) {
			return false;
		}
		pos++; /* GTS direction */
		unsigned count = out->gts_spec & 7u;
		/* Each GTS descriptor is 3 octets: short address + slot/length. */
		if (pos + 3u * count > len) {
			return false;
		}
		pos += 3u * count;
	}
	if (pos + 1u > len) {
		return false;
	}
	out->pending_spec = p[pos++];
	unsigned short_pending = out->pending_spec & 7u;
	unsigned ext_pending = (out->pending_spec >> 4) & 7u;
	if (pos + 2u * short_pending + 8u * ext_pending > len) {
		return false;
	}
	pos += 2u * short_pending + 8u * ext_pending;
	out->payload_len = len - pos;
	if (out->payload_len < 15u) {
		return true;
	}
	const uint8_t *b = p + pos;
	out->protocol_id = b[0];
	out->stack_profile = b[1] & 0x0fu;
	out->protocol_version = (b[1] >> 4) & 0x0fu;
	out->router_capacity = (b[2] & 0x04u) != 0;
	out->device_depth = (b[2] >> 3) & 0x0fu;
	out->end_device_capacity = (b[2] & 0x80u) != 0;
	out->extended_pan_id = zb_mac_le64(b + 3);
	out->tx_offset = (uint32_t)b[11] | ((uint32_t)b[12] << 8) |
			 ((uint32_t)b[13] << 16);
	out->update_id = b[14];
	out->has_zigbee_payload = out->protocol_id == 0u;
	if (out->has_zigbee_payload && out->payload_len > 15u) {
		const uint8_t *ap = b + 15u;
		unsigned ap_len = out->payload_len - 15u;
		unsigned apos = 0u;
		bool ok = true;
		bool have_rinfo = false;
		uint16_t rinfo = 0u;
		bool have_kneg = false;
		uint8_t kproto = 0u;
		uint8_t ksec = 0u;
		while (apos < ap_len) {
			if (apos + 2u > ap_len) {
				ok = false;
				break;
			}
			uint8_t tag = ap[apos];
			unsigned vlen = (unsigned)ap[apos + 1u] + 1u;
			apos += 2u;
			if (apos + vlen > ap_len) {
				ok = false;
				break;
			}
			if (tag == 70u && vlen >= 2u) {
				have_rinfo = true;
				rinfo = zb_mac_le16(ap + apos);
			} else if (tag == 65u && vlen >= 2u) {
				have_kneg = true;
				kproto = ap[apos];
				ksec = ap[apos + 1u];
			}
			apos += vlen;
		}
		if (ok && apos == ap_len) {
			out->has_appendix_tlvs = true;
			out->appendix_len = ap_len;
			out->has_router_info = have_rinfo;
			out->router_info = rinfo;
			out->has_key_neg = have_kneg;
			out->key_neg_proto_mask = kproto;
			out->key_neg_secret_mask = ksec;
		}
	}
	return true;
}

static inline const char *zb_mac_assoc_status_name(uint8_t status)
{
	switch (status) {
	case 0x00: return "success";
	case 0x01: return "pan-at-capacity";
	case 0x02: return "pan-access-denied";
	default: return NULL;
	}
}

/* Build a MAC association request command PSDU body (without FCS):
 * extended source address, compressed PAN, short destination address. */
static inline unsigned zb_mac_build_assoc_request(uint8_t *out, size_t cap, uint8_t seq,
						  uint16_t pan, uint16_t dst_short,
						  uint64_t src_ext, uint8_t capability)
{
	if (cap < 17u) {
		return 0;
	}
	out[0] = 0x63; /* cmd, ack req, PAN compress, short dst, extended src */
	out[1] = 0xc8;
	out[2] = seq;
	out[3] = (uint8_t)(pan & 0xffu);
	out[4] = (uint8_t)(pan >> 8);
	out[5] = (uint8_t)(dst_short & 0xffu);
	out[6] = (uint8_t)(dst_short >> 8);
	for (unsigned i = 0; i < 8u; i++) {
		out[7u + i] = (uint8_t)(src_ext >> (8u * i));
	}
	out[15] = 0x01; /* association request */
	out[16] = capability;
	return 17u;
}

/* Build a MAC beacon request command PSDU body (without FCS), broadcast. */
static inline unsigned zb_mac_build_beacon_request(uint8_t *out, size_t cap, uint8_t seq)
{
	if (cap < 8u) {
		return 0;
	}
	out[0] = 0x03; /* MAC command */
	out[1] = 0x08; /* short destination, no source */
	out[2] = seq;
	out[3] = 0xff;
	out[4] = 0xff;
	out[5] = 0xff;
	out[6] = 0xff;
	out[7] = 0x07; /* beacon request */
	return 8u;
}

struct zb_assoc_rsp {
	uint8_t status;
	uint16_t short_addr;
	bool has_short_addr;
};

/* Parse an association response MAC command payload.
 * IEEE 802.15.4 5.3.2: Command Frame Identifier (0x02), Short Address
 * (2 octets, little-endian), Association Status (1 octet). */
static inline bool zb_mac_parse_assoc_rsp(const struct zb_mac_info *m, const uint8_t *psdu,
					  struct zb_assoc_rsp *out)
{
	memset(out, 0, sizeof(*out));
	if (!m || m->type != 3u || !m->has_cmd || m->cmd_id != 0x02u ||
	    m->payload_len < 4u) {
		return false;
	}
	const uint8_t *p = psdu + m->header_len;
	out->short_addr = zb_mac_le16(p + 1);
	out->has_short_addr = true;
	out->status = p[3];
	return true;
}

static inline const char *zb_mac_cmd_name(uint8_t id)
{
	switch (id) {
	case 0x01: return "assoc-request";
	case 0x02: return "assoc-response";
	case 0x03: return "disassoc";
	case 0x04: return "data-request";
	case 0x05: return "pan-conflict";
	case 0x06: return "orphan";
	case 0x07: return "beacon-request";
	case 0x08: return "coord-realign";
	case 0x09: return "gts-request";
	default: return NULL;
	}
}

/* Append a compact "type=... seq=... pan=... dst=... src=... plen=..."
 * description to out. */
static inline size_t zb_mac_describe(const struct zb_mac_info *m, char *out, size_t cap)
{
	size_t off = 0;
	if (cap == 0u) {
		return 0;
	}
#define ZB_MAC_ADD(...)                                                              \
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
	ZB_MAC_ADD(" type=%s", zb_mac_type_name(m->type));
	if (m->has_cmd) {
		const char *name = zb_mac_cmd_name(m->cmd_id);
		if (name) {
			ZB_MAC_ADD(" cmd=%s", name);
		} else {
			ZB_MAC_ADD(" cmd=0x%02x", (unsigned)m->cmd_id);
		}
	}
	if (m->has_seq) {
		ZB_MAC_ADD(" seq=%u", (unsigned)m->seq);
	}
	if (m->security) {
		ZB_MAC_ADD(" sec=1");
	}
	if (m->ack_request) {
		ZB_MAC_ADD(" ackreq=1");
	}
	if (m->frame_pending) {
		ZB_MAC_ADD(" pending=1");
	}
	if (m->has_dst_pan) {
		ZB_MAC_ADD(" pan=0x%04x", (unsigned)m->dst_pan);
	} else if (m->has_src_pan) {
		ZB_MAC_ADD(" pan=0x%04x", (unsigned)m->src_pan);
	}
	if (m->has_dst) {
		if (m->dst_mode == 2u) {
			ZB_MAC_ADD(" dst=0x%04x", (unsigned)m->dst_addr);
		} else {
			ZB_MAC_ADD(" dst=%016llx", (unsigned long long)m->dst_addr);
		}
	}
	if (m->has_src) {
		if (m->has_dst_pan && m->has_src_pan && m->src_pan != m->dst_pan) {
			ZB_MAC_ADD(" span=0x%04x", (unsigned)m->src_pan);
		}
		if (m->src_mode == 2u) {
			ZB_MAC_ADD(" src=0x%04x", (unsigned)m->src_addr);
		} else {
			ZB_MAC_ADD(" src=%016llx", (unsigned long long)m->src_addr);
		}
	}
	ZB_MAC_ADD(" plen=%u", m->payload_len);
#undef ZB_MAC_ADD
	out[off] = '\0';
	return off;
}

/* Append compact beacon fields to out. */
static inline size_t zb_beacon_describe(const struct zb_beacon_info *b, char *out, size_t cap)
{
	size_t off = 0;
	if (cap == 0u) {
		return 0;
	}
#define ZB_BCN_ADD(...)                                                              \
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
	ZB_BCN_ADD(" permit=%u pcoord=%u", (unsigned)b->association_permit,
		   (unsigned)b->pan_coordinator);
	if (b->has_zigbee_payload) {
		ZB_BCN_ADD(" bcn=zigbee prof=%u ver=%u rcap=%u edcap=%u depth=%u"
			   " extpan=%016llx txoff=0x%06x upd=%u",
			   (unsigned)b->stack_profile, (unsigned)b->protocol_version,
			   (unsigned)b->router_capacity, (unsigned)b->end_device_capacity,
			   (unsigned)b->device_depth,
			   (unsigned long long)b->extended_pan_id,
			   (unsigned)b->tx_offset, (unsigned)b->update_id);
		if (b->has_appendix_tlvs) {
			ZB_BCN_ADD(" r23=1");
			if (b->has_router_info) {
				ZB_BCN_ADD(" rinfo=0x%04x", (unsigned)b->router_info);
			}
			if (b->has_key_neg) {
				ZB_BCN_ADD(" kneg=0x%02x/0x%02x",
					   (unsigned)b->key_neg_proto_mask,
					   (unsigned)b->key_neg_secret_mask);
			}
		}
	} else {
		ZB_BCN_ADD(" bcn=raw plen=%u", b->payload_len);
	}
#undef ZB_BCN_ADD
	out[off] = '\0';
	return off;
}

#endif /* ZB_MAC_H_ */
