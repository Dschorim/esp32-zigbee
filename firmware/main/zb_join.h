/*
 * Zigbee APS command / Trust Center join payload helpers.
 *
 * Parses and builds the payload of an APSME-TRANSPORT-KEY command (APS
 * command identifier 0x05) and names the other APS commands seen during
 * joining. Header-only so both firmware and host tests can use it.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef ZB_JOIN_H_
#define ZB_JOIN_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ZB_APS_CMD_TRANSPORT_KEY 0x05u
#define ZB_APS_CMD_UPDATE_DEVICE 0x06u
#define ZB_APS_CMD_REMOVE_DEVICE 0x07u
#define ZB_APS_CMD_REQUEST_KEY   0x08u
#define ZB_APS_CMD_SWITCH_KEY    0x09u
#define ZB_APS_CMD_AUTH_KEY      0x0au
#define ZB_APS_CMD_TP_KEY        0x0bu
#define ZB_APS_CMD_TP_KEY_RSP      0x0cu
#define ZB_APS_CMD_TUNNEL          0x0eu
#define ZB_APS_CMD_VERIFY_KEY      0x0fu
#define ZB_APS_CMD_CONFIRM_KEY     0x10u
#define ZB_APS_CMD_RELAY_DOWNSTREAM 0x11u
#define ZB_APS_CMD_RELAY_UPSTREAM   0x12u

/* StandardKeyType values (R23 Table 4-9). Note that an APS Request Key
 * command uses a different enumeration for its RequestKeyType field
 * (0x02 application link key, 0x04 Trust Center link key). */
#define ZB_KEY_TYPE_NETWORK      0x01u
#define ZB_KEY_TYPE_APP_MASTER   0x02u
#define ZB_KEY_TYPE_APP_LINK     0x03u
#define ZB_KEY_TYPE_TC_LINK      0x04u

#define ZB_REQUEST_KEY_TYPE_APP_LINK 0x02u
#define ZB_REQUEST_KEY_TYPE_TC_LINK  0x04u

#define ZB_APS_STATUS_SUCCESS        0x00u

static inline const char *zb_aps_cmd_name(uint8_t id)
{
	switch (id) {
	case ZB_APS_CMD_TRANSPORT_KEY: return "transport-key";
	case ZB_APS_CMD_UPDATE_DEVICE: return "update-device";
	case ZB_APS_CMD_REMOVE_DEVICE: return "remove-device";
	case ZB_APS_CMD_REQUEST_KEY: return "request-key";
	case ZB_APS_CMD_SWITCH_KEY: return "switch-key";
	case ZB_APS_CMD_AUTH_KEY: return "auth-key";
	case ZB_APS_CMD_TP_KEY: return "tp-key";
	case ZB_APS_CMD_TP_KEY_RSP: return "tp-key-rsp";
	case ZB_APS_CMD_TUNNEL: return "tunnel";
	case ZB_APS_CMD_VERIFY_KEY: return "verify-key";
	case ZB_APS_CMD_CONFIRM_KEY: return "confirm-key";
	case ZB_APS_CMD_RELAY_DOWNSTREAM: return "relay-downstream";
	case ZB_APS_CMD_RELAY_UPSTREAM: return "relay-upstream";
	default: return NULL;
	}
}

static inline uint16_t zb_join_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}

static inline uint64_t zb_join_le64(const uint8_t *p)
{
	uint64_t v = 0;
	for (unsigned i = 0; i < 8u; i++) {
		v |= (uint64_t)p[i] << (8u * i);
	}
	return v;
}

static inline void zb_join_put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static inline void zb_join_put_le64(uint8_t *p, uint64_t v)
{
	for (unsigned i = 0; i < 8u; i++) {
		p[i] = (uint8_t)(v >> (8u * i));
	}
}

struct zb_transport_key {
	uint8_t key_type;
	uint8_t key[16];
	bool has_seq;
	uint8_t seq;
	bool has_dst;
	uint64_t dst_ext;
	bool has_src;
	uint64_t src_ext;
	bool has_partner;
	uint64_t partner_ext;
	bool has_initiator;
	uint8_t initiator_flag;
};

/* Parse an APS Transport Key command payload (the octets after the APS
 * command identifier). Standard layouts (R23 Figures 4-9/4-10/4-11):
 *   network key (0x01): key || seq || dst ext || src ext
 *   TC link key (0x04): key || dst ext || src ext   (no sequence number)
 *   app link key (0x03): key || partner ext || initiator flag
 * The key type octet precedes the descriptor. */
static inline bool zb_aps_parse_transport_key(const uint8_t *p, unsigned len,
					      struct zb_transport_key *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 17u) {
		return false;
	}
	out->key_type = p[0];
	memcpy(out->key, p + 1, 16u);
	unsigned pos = 17u;

	if (out->key_type == ZB_KEY_TYPE_NETWORK) {
		/* Standard network key: key || seq || dst ext || src ext. */
		if (len < 34u) {
			return false;
		}
		out->seq = p[pos++];
		out->has_seq = true;
	} else if (out->key_type == ZB_KEY_TYPE_TC_LINK) {
		/* Trust Center link key: key || dst ext || src ext (no seq). */
		if (len < 33u) {
			return false;
		}
	} else if (out->key_type == ZB_KEY_TYPE_APP_LINK) {
		/* Application link key: key || partner ext || initiator flag. */
		if (len < 26u) {
			return false;
		}
		out->partner_ext = zb_join_le64(p + pos);
		out->has_partner = true;
		pos += 8u;
		out->initiator_flag = p[pos++];
		out->has_initiator = true;
		return true;
	}
	if (len >= pos + 8u) {
		out->dst_ext = zb_join_le64(p + pos);
		out->has_dst = true;
		pos += 8u;
	}
	if (len >= pos + 8u) {
		out->src_ext = zb_join_le64(p + pos);
		out->has_src = true;
		pos += 8u;
	}
	return true;
}

/* Build an APS Transport Key command payload. Returns its length or 0 if
 * the output buffer is too small. */
static inline unsigned zb_aps_build_transport_key(uint8_t *out, size_t cap, uint8_t key_type,
						  const uint8_t key[16], bool has_seq,
						  uint8_t seq, bool has_dst, uint64_t dst_ext,
						  bool has_src, uint64_t src_ext)
{
	unsigned need = 1u + 16u + (has_seq ? 1u : 0u) + (has_dst ? 8u : 0u) +
			(has_src ? 8u : 0u);
	if (!out || cap < need) {
		return 0;
	}
	unsigned pos = 0;
	out[pos++] = key_type;
	memcpy(out + pos, key, 16u);
	pos += 16u;
	if (has_seq) {
		out[pos++] = seq;
	}
	if (has_dst) {
		zb_join_put_le64(out + pos, dst_ext);
		pos += 8u;
	}
	if (has_src) {
		zb_join_put_le64(out + pos, src_ext);
		pos += 8u;
	}
	return pos;
}

/* APS Request Key (0x08) payload after the command id (R23 Fig 4-15):
 * RequestKeyType (1) || [PartnerAddress (8) only for application links]. */
struct zb_request_key {
	uint8_t key_type;
	bool has_partner;
	uint64_t partner_ext;
};

static inline bool zb_aps_parse_request_key(const uint8_t *p, unsigned len,
					    struct zb_request_key *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 1u) {
		return false;
	}
	out->key_type = p[0];
	if (out->key_type == ZB_REQUEST_KEY_TYPE_APP_LINK) {
		if (len < 9u) {
			return false;
		}
		out->partner_ext = zb_join_le64(p + 1);
		out->has_partner = true;
	}
	return true;
}

static inline unsigned zb_aps_build_request_key(uint8_t *out, size_t cap,
						uint8_t req_key_type, bool has_partner,
						uint64_t partner_ext)
{
	unsigned need = 1u + (has_partner ? 8u : 0u);
	if (!out || cap < need) {
		return 0;
	}
	out[0] = req_key_type;
	if (has_partner) {
		zb_join_put_le64(out + 1, partner_ext);
	}
	return need;
}

/* APS Verify Key (0x0F) payload after the command id (R23 Fig 4-18):
 * StandardKeyType (1) || SourceAddress (8) || InitiatorVerifyKeyHash (16).
 * The hash is derived from the (new) link key with domain input 0x03. */
struct zb_verify_key {
	uint8_t key_type;
	uint64_t src_ext;
	uint8_t hash[16];
};

static inline bool zb_aps_parse_verify_key(const uint8_t *p, unsigned len,
					   struct zb_verify_key *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 25u) {
		return false;
	}
	out->key_type = p[0];
	out->src_ext = zb_join_le64(p + 1);
	memcpy(out->hash, p + 9, 16u);
	return true;
}

static inline unsigned zb_aps_build_verify_key(uint8_t *out, size_t cap, uint8_t key_type,
					       uint64_t src_ext, const uint8_t hash[16])
{
	if (!out || cap < 25u) {
		return 0;
	}
	out[0] = key_type;
	zb_join_put_le64(out + 1, src_ext);
	memcpy(out + 9, hash, 16u);
	return 25u;
}

/* APS Confirm Key (0x10) payload after the command id (R23 Fig 4-19):
 * Status (1) || StandardKeyType (1) || DestinationAddress (8). */
struct zb_confirm_key {
	uint8_t status;
	uint8_t key_type;
	uint64_t dst_ext;
};

static inline bool zb_aps_parse_confirm_key(const uint8_t *p, unsigned len,
					    struct zb_confirm_key *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 10u) {
		return false;
	}
	out->status = p[0];
	out->key_type = p[1];
	out->dst_ext = zb_join_le64(p + 2);
	return true;
}

static inline unsigned zb_aps_build_confirm_key(uint8_t *out, size_t cap, uint8_t status,
						uint8_t key_type, uint64_t dst_ext)
{
	if (!out || cap < 10u) {
		return 0;
	}
	out[0] = status;
	out[1] = key_type;
	zb_join_put_le64(out + 2, dst_ext);
	return 10u;
}

/* Zigbee Core R23.2 TLV walker (Annex I: tag(1B), (len - 1)(1B), value). */
struct zb_tlv {
	uint8_t tag;
	uint16_t len;
	const uint8_t *val;
};

static inline bool zb_tlv_next(const uint8_t *buf, unsigned buf_len, unsigned *pos,
			       struct zb_tlv *out)
{
	if (!buf || !pos || !out || *pos >= buf_len) {
		return false;
	}
	if (*pos + 2u > buf_len) {
		return false;
	}
	uint8_t tag = buf[*pos];
	unsigned vlen = (unsigned)buf[*pos + 1u] + 1u;
	if (*pos + 2u + vlen > buf_len) {
		return false;
	}
	out->tag = tag;
	out->len = (uint16_t)vlen;
	out->val = buf + *pos + 2u;
	*pos += 2u + vlen;
	return true;
}

/* APS Relay Message Downstream (0x11) / Upstream (0x12) Local TLV 0
 * (R23.2 Figures 4-21 / 4-23): EUI64 (8B LE) || inner APS frame. */
struct zb_aps_relay {
	uint64_t eui64;
	const uint8_t *inner_aps;
	unsigned inner_len;
};

static inline bool zb_aps_parse_relay(const uint8_t *p, unsigned len,
				      struct zb_aps_relay *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 11u) {
		return false;
	}
	unsigned pos = 0u;
	struct zb_tlv tlv;
	bool found = false;
	while (pos < len) {
		if (!zb_tlv_next(p, len, &pos, &tlv)) {
			return false;
		}
		if (tlv.tag == 0u && tlv.len >= 9u) {
			out->eui64 = zb_join_le64(tlv.val);
			out->inner_aps = tlv.val + 8u;
			out->inner_len = (unsigned)tlv.len - 8u;
			found = true;
		}
	}
	return found;
}

static inline unsigned zb_aps_build_relay(uint8_t *out, size_t cap, uint64_t eui64,
					  const uint8_t *inner_aps, unsigned inner_len)
{
	if (!out || !inner_aps || inner_len == 0u || inner_len > 248u) {
		return 0u;
	}
	unsigned vlen = 8u + inner_len;
	unsigned need = 2u + vlen;
	if (cap < need) {
		return 0u;
	}
	out[0] = 0x00u; /* Local TLV 0: Relay Message TLV */
	out[1] = (uint8_t)(vlen - 1u);
	zb_join_put_le64(out + 2, eui64);
	memcpy(out + 10, inner_aps, inner_len);
	return need;
}

/* NWK Commissioning Request (0x0e) & Response (0x0f) (R23.2 §3.4.14-15). */
struct zb_nwk_comm_req {
	uint8_t comm_type;
	uint8_t capability;
	const uint8_t *tlvs;
	unsigned tlvs_len;
};

static inline bool zb_nwk_parse_comm_req(const uint8_t *p, unsigned len,
					 struct zb_nwk_comm_req *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 2u) {
		return false;
	}
	out->comm_type = p[0];
	out->capability = p[1];
	out->tlvs = p + 2u;
	out->tlvs_len = len - 2u;
	return true;
}

struct zb_nwk_comm_rsp {
	uint16_t nwk_addr;
	uint8_t status;
};

static inline bool zb_nwk_parse_comm_rsp(const uint8_t *p, unsigned len,
					 struct zb_nwk_comm_rsp *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 3u) {
		return false;
	}
	out->nwk_addr = zb_join_le16(p);
	out->status = p[2];
	return true;
}

#endif /* ZB_JOIN_H_ */
