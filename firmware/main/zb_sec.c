/*
 * Zigbee NWK/APS auxiliary security header handling and CCM* frame
 * protection (Zigbee specification chapter 4, Annex A).
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_sec.h"

#include <string.h>

#include "zb_aes.h"

/* "ZigBeeAlliance09" */
const uint8_t zb_sec_default_tc_link_key[16] = {
	0x5a, 0x69, 0x67, 0x42, 0x65, 0x65, 0x41,
	0x6c, 0x6c, 0x69, 0x61, 0x6e, 0x63, 0x65, 0x30, 0x39,
};

struct mmo_ctx {
	uint8_t h[16];
	uint8_t buf[16];
	unsigned used;
	unsigned total;
};

static void mmo_compress(uint8_t h[16], const uint8_t block[16])
{
	struct zb_aes128 aes;
	uint8_t enc[16];
	zb_aes128_init(&aes, h);
	zb_aes128_encrypt_block(&aes, block, enc);
	for (unsigned i = 0; i < 16u; i++) {
		h[i] = (uint8_t)(enc[i] ^ block[i]);
	}
}

static void mmo_init(struct mmo_ctx *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
}

static void mmo_update(struct mmo_ctx *ctx, const uint8_t *data, unsigned len)
{
	ctx->total += len;
	while (len > 0u) {
		unsigned room = 16u - ctx->used;
		unsigned n = len < room ? len : room;
		memcpy(ctx->buf + ctx->used, data, n);
		ctx->used += n;
		data += n;
		len -= n;
		if (ctx->used == 16u) {
			mmo_compress(ctx->h, ctx->buf);
			ctx->used = 0u;
		}
	}
}

static void mmo_final(struct mmo_ctx *ctx, uint8_t out[16])
{
	uint64_t bits = (uint64_t)ctx->total * 8u;
	ctx->buf[ctx->used++] = 0x80u;
	if (ctx->total < 8192u) {
		/* Short form: pad to 14 mod 16, then 16-bit big-endian bit length. */
		if (ctx->used <= 14u) {
			memset(ctx->buf + ctx->used, 0, 14u - ctx->used);
			ctx->buf[14] = (uint8_t)(bits >> 8);
			ctx->buf[15] = (uint8_t)bits;
			mmo_compress(ctx->h, ctx->buf);
		} else {
			memset(ctx->buf + ctx->used, 0, 16u - ctx->used);
			mmo_compress(ctx->h, ctx->buf);
			uint8_t tail[16] = { 0 };
			tail[14] = (uint8_t)(bits >> 8);
			tail[15] = (uint8_t)bits;
			mmo_compress(ctx->h, tail);
		}
	} else {
		/* Long form: pad to 10 mod 16, then 32-bit bit length + two zeros. */
		if (ctx->used <= 10u) {
			memset(ctx->buf + ctx->used, 0, 10u - ctx->used);
			ctx->buf[10] = (uint8_t)(bits >> 24);
			ctx->buf[11] = (uint8_t)(bits >> 16);
			ctx->buf[12] = (uint8_t)(bits >> 8);
			ctx->buf[13] = (uint8_t)bits;
			ctx->buf[14] = 0;
			ctx->buf[15] = 0;
			mmo_compress(ctx->h, ctx->buf);
		} else {
			memset(ctx->buf + ctx->used, 0, 16u - ctx->used);
			mmo_compress(ctx->h, ctx->buf);
			uint8_t tail[16] = { 0 };
			tail[10] = (uint8_t)(bits >> 24);
			tail[11] = (uint8_t)(bits >> 16);
			tail[12] = (uint8_t)(bits >> 8);
			tail[13] = (uint8_t)bits;
			mmo_compress(ctx->h, tail);
		}
	}
	memcpy(out, ctx->h, 16u);
}

void zb_sec_aes_mmo(const uint8_t *msg, unsigned len, uint8_t out[16])
{
	struct mmo_ctx ctx;
	mmo_init(&ctx);
	if (len) {
		mmo_update(&ctx, msg, len);
	}
	mmo_final(&ctx, out);
}

void zb_sec_keyed_hash(const uint8_t key[16], const uint8_t *text, unsigned text_len,
		       uint8_t out[16])
{
	uint8_t pad[16];
	uint8_t inner[16];
	struct mmo_ctx ctx;

	for (unsigned i = 0; i < 16u; i++) {
		pad[i] = (uint8_t)(key[i] ^ 0x36u);
	}
	mmo_init(&ctx);
	mmo_update(&ctx, pad, 16u);
	if (text_len) {
		mmo_update(&ctx, text, text_len);
	}
	mmo_final(&ctx, inner);

	for (unsigned i = 0; i < 16u; i++) {
		pad[i] = (uint8_t)(key[i] ^ 0x5cu);
	}
	mmo_init(&ctx);
	mmo_update(&ctx, pad, 16u);
	mmo_update(&ctx, inner, 16u);
	mmo_final(&ctx, out);
}

void zb_sec_derive_key(const uint8_t link_key[16], uint8_t domain, uint8_t out[16])
{
	uint8_t input = domain;
	zb_sec_keyed_hash(link_key, &input, 1u, out);
}

static inline uint64_t sec_le64(const uint8_t *p)
{
	uint64_t v = 0;
	for (unsigned i = 0; i < 8u; i++) {
		v |= (uint64_t)p[i] << (8u * i);
	}
	return v;
}

static inline void sec_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline void sec_put_le64(uint8_t *p, uint64_t v)
{
	for (unsigned i = 0; i < 8u; i++) {
		p[i] = (uint8_t)(v >> (8u * i));
	}
}

bool zb_sec_parse_aux(const uint8_t *p, unsigned len, struct zb_sec_aux *out)
{
	memset(out, 0, sizeof(*out));
	if (!p || len < 5u) {
		return false;
	}
	out->security_control = p[0];
	out->security_level = (uint8_t)(p[0] & 7u);
	out->key_id = (uint8_t)((p[0] >> 3) & 3u);
	out->extended_nonce = ((p[0] >> 5) & 1u) != 0;
	out->verified_fc = ((p[0] >> 6) & 1u) != 0;
	out->frame_counter = (uint32_t)p[1] | ((uint32_t)p[2] << 8) |
			     ((uint32_t)p[3] << 16) | ((uint32_t)p[4] << 24);
	unsigned pos = 5u;
	if (out->extended_nonce) {
		if (pos + 8u > len) {
			return false;
		}
		out->source_ext = sec_le64(p + pos);
		out->has_source_ext = true;
		pos += 8u;
	}
	if (out->key_id == ZB_SEC_KEY_NETWORK) {
		if (pos + 1u > len) {
			return false;
		}
		out->key_seq = p[pos++];
		out->has_key_seq = true;
	}
	out->header_len = pos;
	return true;
}

unsigned zb_sec_build_aux_ex(uint8_t *out, unsigned cap, uint8_t security_level, uint8_t key_id,
			     bool extended_nonce, bool verified_fc, uint32_t frame_counter,
			     uint64_t source_ext, uint8_t key_seq)
{
	unsigned need = 5u + (extended_nonce ? 8u : 0u) +
			(key_id == ZB_SEC_KEY_NETWORK ? 1u : 0u);
	if (!out || cap < need) {
		return 0;
	}
	out[0] = (uint8_t)((security_level & 7u) | ((key_id & 3u) << 3) |
			   (extended_nonce ? 0x20u : 0u) |
			   (verified_fc ? ZB_SEC_CTRL_VERIFIED_FC : 0u));
	sec_put_le32(out + 1, frame_counter);
	unsigned pos = 5u;
	if (extended_nonce) {
		sec_put_le64(out + pos, source_ext);
		pos += 8u;
	}
	if (key_id == ZB_SEC_KEY_NETWORK) {
		out[pos++] = key_seq;
	}
	return pos;
}

unsigned zb_sec_build_aux(uint8_t *out, unsigned cap, uint8_t security_level, uint8_t key_id,
			  bool extended_nonce, uint32_t frame_counter, uint64_t source_ext,
			  uint8_t key_seq)
{
	return zb_sec_build_aux_ex(out, cap, security_level, key_id, extended_nonce, false,
				   frame_counter, source_ext, key_seq);
}

void zb_sec_build_nonce(uint8_t nonce[ZB_CCM_NONCE_LEN], uint64_t source_ext,
			uint32_t frame_counter, uint8_t security_control)
{
	sec_put_le64(nonce, source_ext);
	sec_put_le32(nonce + 8, frame_counter);
	nonce[12] = security_control;
}

/* Protect or unprotect a frame whose cleartext header (NWK or APS) is
 * frame[0..header_len). The aux header follows immediately. */
static bool sec_protect(const uint8_t key[16], const uint8_t *header, unsigned header_len,
			const uint8_t *payload, unsigned payload_len, uint8_t level,
			uint8_t key_id, bool extended_nonce, bool verified_fc, uint8_t key_seq,
			uint32_t frame_counter, uint64_t source_ext, uint8_t *out,
			unsigned out_cap, unsigned *out_len)
{
	if (level == 0u || level > 7u) {
		return false;
	}
	uint8_t aux[14];
	unsigned aux_len = zb_sec_build_aux_ex(aux, sizeof(aux), level, key_id, extended_nonce,
					       verified_fc, frame_counter, source_ext, key_seq);
	if (aux_len == 0u) {
		return false;
	}
	unsigned m = zb_ccm_mic_len(level);
	unsigned total = header_len + aux_len + payload_len + m;
	if (!out || out_cap < total) {
		return false;
	}

	uint8_t nonce[ZB_CCM_NONCE_LEN];
	zb_sec_build_nonce(nonce, source_ext, frame_counter, aux[0]);

	uint8_t aad[256];
	bool encrypts = level >= 4u;
	if (encrypts) {
		if (header_len + aux_len > sizeof(aad)) {
			return false;
		}
		memcpy(aad, header, header_len);
		memcpy(aad + header_len, aux, aux_len);
	} else {
		if (header_len + aux_len + payload_len > sizeof(aad)) {
			return false;
		}
		memcpy(aad, header, header_len);
		memcpy(aad + header_len, aux, aux_len);
		if (payload_len) {
			memcpy(aad + header_len + aux_len, payload, payload_len);
		}
	}

	uint8_t derived[16];
	const uint8_t *use_key = key;
	if (key_id == ZB_SEC_KEY_TRANSPORT) {
		zb_sec_derive_key(key, ZB_SEC_DERIVE_TRANSPORT, derived);
		use_key = derived;
	} else if (key_id == ZB_SEC_KEY_LOAD) {
		zb_sec_derive_key(key, ZB_SEC_DERIVE_LOAD, derived);
		use_key = derived;
	}

	uint8_t mic[16];
	memset(mic, 0, sizeof(mic));
	if (encrypts) {
		if (!zb_ccm_encrypt(use_key, nonce, level, aad, header_len + aux_len,
				    payload, payload_len, out + header_len + aux_len, mic)) {
			return false;
		}
	} else {
		if (!zb_ccm_encrypt(use_key, nonce, level, aad, header_len + aux_len + payload_len,
				    NULL, 0, NULL, mic)) {
			return false;
		}
	}
	memcpy(out, header, header_len);
	memcpy(out + header_len, aux, aux_len);
	/* Sender zeroes the security level sub-field on the wire. */
	out[header_len] &= (uint8_t)~7u;
	if (!encrypts && payload_len) {
		memcpy(out + header_len + aux_len, payload, payload_len);
	}
	memcpy(out + header_len + aux_len + payload_len, mic, m);
	*out_len = total;
	return true;
}

static bool sec_unprotect(const uint8_t key[16], const uint8_t *frame, unsigned frame_len,
			  unsigned header_len, uint8_t effective_level,
			  uint64_t fallback_source_ext, bool has_fallback_source_ext,
			  uint8_t *plain, unsigned plain_cap, unsigned *plain_len,
			  struct zb_sec_aux *aux_out)
{
	struct zb_sec_aux aux;
	if (header_len > frame_len) {
		return false;
	}
	if (!zb_sec_parse_aux(frame + header_len, frame_len - header_len, &aux)) {
		return false;
	}
	if (aux_out) {
		*aux_out = aux;
	}
	unsigned secured_len = frame_len - header_len - aux.header_len;
	const uint8_t *secured = frame + header_len + aux.header_len;

	if (effective_level == 0u) {
		if (secured_len > plain_cap || (secured_len && !plain)) {
			return false;
		}
		if (secured_len) {
			memcpy(plain, secured, secured_len);
		}
		*plain_len = secured_len;
		return true;
	}
	if (effective_level > 7u) {
		return false;
	}

	uint64_t source_ext;
	bool have_source = false;
	if (aux.has_source_ext) {
		source_ext = aux.source_ext;
		have_source = true;
	} else if (has_fallback_source_ext) {
		source_ext = fallback_source_ext;
		have_source = true;
	} else {
		source_ext = 0;
	}
	if (!have_source) {
		return false;
	}

	unsigned m = zb_ccm_mic_len(effective_level);
	if (secured_len < m) {
		return false;
	}
	unsigned cipher_len = secured_len - m;
	const uint8_t *mic = secured + cipher_len;
	if (cipher_len > plain_cap || (cipher_len && !plain)) {
		return false;
	}

	uint8_t derived[16];
	const uint8_t *use_key = key;
	if (aux.key_id == ZB_SEC_KEY_TRANSPORT) {
		zb_sec_derive_key(key, ZB_SEC_DERIVE_TRANSPORT, derived);
		use_key = derived;
	} else if (aux.key_id == ZB_SEC_KEY_LOAD) {
		zb_sec_derive_key(key, ZB_SEC_DERIVE_LOAD, derived);
		use_key = derived;
	}

	uint8_t eff_ctrl = (uint8_t)((aux.security_control & (uint8_t)~7u) |
				     (effective_level & 7u));
	uint8_t nonce[ZB_CCM_NONCE_LEN];
	zb_sec_build_nonce(nonce, source_ext, aux.frame_counter, eff_ctrl);

	uint8_t aad[256];
	bool encrypts = effective_level >= 4u;
	unsigned aad_len = header_len + aux.header_len + (encrypts ? 0u : cipher_len);
	if (aad_len > sizeof(aad)) {
		return false;
	}
	memcpy(aad, frame, header_len);
	memcpy(aad + header_len, frame + header_len, aux.header_len);
	aad[header_len] = eff_ctrl; /* restore the zeroed level sub-field */

	if (encrypts) {
		if (!zb_ccm_decrypt(use_key, nonce, effective_level, aad, aad_len,
				    secured, cipher_len, mic, plain)) {
			return false;
		}
	} else {
		if (cipher_len) {
			memcpy(aad + header_len + aux.header_len, secured, cipher_len);
		}
		if (!zb_ccm_decrypt(use_key, nonce, effective_level, aad, aad_len,
				    NULL, 0, mic, NULL)) {
			return false;
		}
		if (cipher_len) {
			memcpy(plain, secured, cipher_len);
		}
	}
	*plain_len = cipher_len;
	return true;
}

bool zb_sec_nwk_encrypt(const uint8_t key[16], const uint8_t *nwk_header,
			unsigned nwk_header_len, const uint8_t *payload,
			unsigned payload_len, uint8_t security_level, uint8_t key_seq,
			uint32_t frame_counter, uint64_t source_ext, uint8_t *out,
			unsigned out_cap, unsigned *out_len)
{
	return sec_protect(key, nwk_header, nwk_header_len, payload, payload_len,
			   security_level, ZB_SEC_KEY_NETWORK, true, false, key_seq,
			   frame_counter, source_ext, out, out_cap, out_len);
}

bool zb_sec_nwk_decrypt(const uint8_t key[16], const uint8_t *frame, unsigned frame_len,
			unsigned nwk_header_len, uint8_t nwk_security_level,
			uint64_t fallback_source_ext, bool has_fallback_source_ext,
			uint8_t *plain, unsigned plain_cap, unsigned *plain_len,
			struct zb_sec_aux *aux_out)
{
	return sec_unprotect(key, frame, frame_len, nwk_header_len, nwk_security_level,
			     fallback_source_ext, has_fallback_source_ext,
			     plain, plain_cap, plain_len, aux_out);
}

bool zb_sec_aps_encrypt_ex(const uint8_t key[16], const uint8_t *aps_header,
			   unsigned aps_header_len, const uint8_t *payload,
			   unsigned payload_len, uint8_t security_level, uint8_t key_id,
			   bool extended_nonce, bool verified_fc, uint8_t key_seq,
			   uint32_t frame_counter, uint64_t source_ext, uint8_t *out,
			   unsigned out_cap, unsigned *out_len)
{
	return sec_protect(key, aps_header, aps_header_len, payload, payload_len,
			   security_level, key_id, extended_nonce, verified_fc, key_seq,
			   frame_counter, source_ext, out, out_cap, out_len);
}

bool zb_sec_aps_encrypt(const uint8_t key[16], const uint8_t *aps_header,
			unsigned aps_header_len, const uint8_t *payload,
			unsigned payload_len, uint8_t security_level, uint8_t key_id,
			bool extended_nonce, uint8_t key_seq, uint32_t frame_counter,
			uint64_t source_ext, uint8_t *out, unsigned out_cap,
			unsigned *out_len)
{
	return sec_protect(key, aps_header, aps_header_len, payload, payload_len,
			   security_level, key_id, extended_nonce, false, key_seq,
			   frame_counter, source_ext, out, out_cap, out_len);
}

uint16_t zb_sec_install_code_crc16(const uint8_t *data, unsigned len)
{
	uint16_t crc = 0xffffu;
	for (unsigned i = 0; i < len; i++) {
		crc ^= (uint16_t)data[i];
		for (unsigned b = 0; b < 8u; b++) {
			if (crc & 1u) {
				crc = (uint16_t)((crc >> 1) ^ 0x8408u);
			} else {
				crc >>= 1;
			}
		}
	}
	return (uint16_t)(~crc);
}

bool zb_sec_install_code_key(const uint8_t *code, unsigned len, uint8_t out[16])
{
	if (!code || !out) {
		return false;
	}
	uint8_t buf[18];
	unsigned use_len = 0;
	if (len == 8u || len == 10u || len == 14u || len == 18u) {
		uint16_t exp = zb_sec_install_code_crc16(code, len - 2u);
		uint16_t got = (uint16_t)code[len - 2u] | ((uint16_t)code[len - 1u] << 8);
		if (got == exp) {
			memcpy(buf, code, len);
			use_len = len;
		} else if (len == 8u || len == 16u) {
			uint16_t crc = zb_sec_install_code_crc16(code, len);
			memcpy(buf, code, len);
			buf[len] = (uint8_t)(crc & 0xffu);
			buf[len + 1u] = (uint8_t)(crc >> 8);
			use_len = len + 2u;
		} else {
			return false;
		}
	} else if (len == 6u || len == 12u || len == 16u) {
		uint16_t crc = zb_sec_install_code_crc16(code, len);
		memcpy(buf, code, len);
		buf[len] = (uint8_t)(crc & 0xffu);
		buf[len + 1u] = (uint8_t)(crc >> 8);
		use_len = len + 2u;
	} else {
		return false;
	}
	zb_sec_aes_mmo(buf, use_len, out);
	return true;
}

bool zb_sec_aps_challenge_mic(const uint8_t link_key[16], uint64_t responder_eui64,
			      const uint8_t challenge[8], uint32_t outgoing_aps_fc,
			      uint32_t challenge_fc, uint8_t mic_out[8])
{
	if (!link_key || !challenge || !mic_out) {
		return false;
	}
	uint8_t key[16];
	memcpy(key, link_key, 16u);
	key[0] ^= (uint8_t)(outgoing_aps_fc & 0xffu);
	key[4] ^= (uint8_t)((outgoing_aps_fc >> 8) & 0xffu);
	key[8] ^= (uint8_t)((outgoing_aps_fc >> 16) & 0xffu);
	key[12] ^= (uint8_t)((outgoing_aps_fc >> 24) & 0xffu);

	uint8_t nonce[ZB_CCM_NONCE_LEN];
	zb_sec_build_nonce(nonce, responder_eui64, challenge_fc, ZB_SEC_LEVEL_MIC64);

	uint8_t aad[22];
	aad[0] = 0x00u;
	aad[1] = 0x1fu;
	sec_put_le64(aad + 2, responder_eui64);
	memcpy(aad + 10, challenge, 8u);
	sec_put_le32(aad + 18, outgoing_aps_fc);

	uint8_t mic[16];
	if (!zb_ccm_encrypt(key, nonce, ZB_SEC_LEVEL_MIC64, aad, sizeof(aad),
			    NULL, 0, NULL, mic)) {
		return false;
	}
	memcpy(mic_out, mic, 8u);
	return true;
}

bool zb_sec_aps_challenge_verify(const uint8_t link_key[16], uint64_t responder_eui64,
				 const uint8_t challenge[8], uint32_t outgoing_aps_fc,
				 uint32_t challenge_fc, const uint8_t mic[8])
{
	uint8_t exp[8];
	if (!mic || !zb_sec_aps_challenge_mic(link_key, responder_eui64, challenge,
					      outgoing_aps_fc, challenge_fc, exp)) {
		return false;
	}
	uint8_t diff = 0;
	for (unsigned i = 0; i < 8u; i++) {
		diff |= (uint8_t)(exp[i] ^ mic[i]);
	}
	return diff == 0u;
}

bool zb_sec_aps_decrypt(const uint8_t key[16], const uint8_t *frame, unsigned frame_len,
			unsigned aps_header_len, uint8_t aps_frame_control,
			uint8_t nwk_security_level, uint64_t source_ext,
			bool has_source_ext, uint8_t *plain, unsigned plain_cap,
			unsigned *plain_len, struct zb_sec_aux *aux_out)
{
	(void)aps_frame_control;
	uint8_t effective = (uint8_t)(nwk_security_level & 7u);
	return sec_unprotect(key, frame, frame_len, aps_header_len, effective,
			     source_ext, has_source_ext, plain, plain_cap, plain_len,
			     aux_out);
}
