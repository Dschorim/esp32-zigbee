/*
 * Zigbee CCM* (Annex A of the Zigbee specification) with L=2, 13-byte nonce.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_ccm.h"

#include <string.h>

#include "zb_aes.h"

unsigned zb_ccm_mic_len(uint8_t security_level)
{
	switch (security_level & 7u) {
	case 1:
	case 5:
		return 4u;
	case 2:
	case 6:
		return 8u;
	case 3:
	case 7:
		return 16u;
	default:
		return 0u;
	}
}

static bool ccm_level_encrypts(uint8_t security_level)
{
	return (security_level & 7u) >= 4u;
}

static void cbc_xor_aes(const struct zb_aes128 *aes, uint8_t x[16], const uint8_t block[16])
{
	for (unsigned i = 0; i < 16u; i++) {
		x[i] ^= block[i];
	}
	uint8_t out[16];
	zb_aes128_encrypt_block(aes, x, out);
	memcpy(x, out, 16);
}

/* Feed data as zero-padded 16-byte blocks into the CBC-MAC state x. */
static void cbc_mac_padded(const struct zb_aes128 *aes, uint8_t x[16],
			   const uint8_t *data, unsigned len)
{
	unsigned pos = 0;
	while (pos < len) {
		uint8_t block[16] = { 0 };
		unsigned n = len - pos;
		if (n > 16u) {
			n = 16u;
		}
		memcpy(block, data + pos, n);
		cbc_xor_aes(aes, x, block);
		pos += n;
	}
}

/* Feed the 2-byte big-endian length prefix followed by aad, padded together
 * to a 16-byte boundary. */
static void cbc_mac_aad(const struct zb_aes128 *aes, uint8_t x[16],
			const uint8_t *aad, unsigned aad_len)
{
	uint8_t block[16];
	unsigned used = 0;
	block[used++] = (uint8_t)(aad_len >> 8);
	block[used++] = (uint8_t)(aad_len & 0xffu);
	unsigned pos = 0;
	while (pos < aad_len) {
		if (used == 16u) {
			cbc_xor_aes(aes, x, block);
			memset(block, 0, sizeof(block));
			used = 0;
		}
		block[used++] = aad[pos++];
	}
	if (used > 0u) {
		while (used < 16u) {
			block[used++] = 0;
		}
		cbc_xor_aes(aes, x, block);
	}
}

static void ctr_block(const struct zb_aes128 *aes, const uint8_t nonce[ZB_CCM_NONCE_LEN],
		      unsigned counter, uint8_t out[16])
{
	uint8_t a[16];
	a[0] = 0x01; /* L' = L-1 = 1, zero M field */
	memcpy(&a[1], nonce, ZB_CCM_NONCE_LEN);
	a[14] = (uint8_t)(counter >> 8);
	a[15] = (uint8_t)(counter & 0xffu);
	zb_aes128_encrypt_block(aes, a, out);
}

static bool ccm_core(const uint8_t key[16], const uint8_t nonce[ZB_CCM_NONCE_LEN],
		     uint8_t security_level, const uint8_t *aad, unsigned aad_len,
		     const uint8_t *in, unsigned len, uint8_t *out,
		     uint8_t mic_out[16], bool encrypt)
{
	unsigned m = zb_ccm_mic_len(security_level);
	bool do_enc = ccm_level_encrypts(security_level);
	if (len > 0xffffu || aad_len > 0xffffu) {
		return false;
	}
	if (!do_enc && len != 0u) {
		return false;
	}

	struct zb_aes128 aes;
	zb_aes128_init(&aes, key);

	uint8_t b0[16] = { 0 };
	unsigned flags = 0;
	if (aad_len > 0u) {
		flags |= 0x40u;
	}
	if (m > 0u) {
		flags |= ((m - 2u) / 2u) << 3;
	}
	flags |= 1u; /* L-1 = 1 (L = 2) */
	b0[0] = (uint8_t)flags;
	memcpy(&b0[1], nonce, ZB_CCM_NONCE_LEN);
	b0[14] = (uint8_t)(len >> 8);
	b0[15] = (uint8_t)(len & 0xffu);

	uint8_t x[16];
	zb_aes128_encrypt_block(&aes, b0, x);
	if (aad_len > 0u) {
		cbc_mac_aad(&aes, x, aad, aad_len);
	}
	if (len > 0u) {
		cbc_mac_padded(&aes, x, in, len);
	}

	uint8_t s0[16];
	ctr_block(&aes, nonce, 0, s0);
	for (unsigned i = 0; i < m; i++) {
		mic_out[i] = (uint8_t)(x[i] ^ s0[i]);
	}

	if (do_enc && encrypt && len > 0u) {
		unsigned block_no = 1;
		unsigned pos = 0;
		while (pos < len) {
			uint8_t si[16];
			ctr_block(&aes, nonce, block_no++, si);
			unsigned n = len - pos;
			if (n > 16u) {
				n = 16u;
			}
			for (unsigned i = 0; i < n; i++) {
				out[pos + i] = (uint8_t)(in[pos + i] ^ si[i]);
			}
			pos += n;
		}
	}
	return true;
}

bool zb_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[ZB_CCM_NONCE_LEN],
		    uint8_t security_level, const uint8_t *aad, unsigned aad_len,
		    const uint8_t *plain, unsigned plain_len,
		    uint8_t *cipher, uint8_t *mic_out)
{
	unsigned m = zb_ccm_mic_len(security_level);
	bool do_enc = ccm_level_encrypts(security_level);
	if (m > 0u && !mic_out) {
		return false;
	}
	if (do_enc && plain_len > 0u && (!plain || !cipher)) {
		return false;
	}
	uint8_t mic[16] = { 0 };
	if (!ccm_core(key, nonce, security_level, aad, aad_len, plain, plain_len,
		      cipher, mic, true)) {
		return false;
	}
	if (m > 0u) {
		memcpy(mic_out, mic, m);
	}
	return true;
}

bool zb_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[ZB_CCM_NONCE_LEN],
		    uint8_t security_level, const uint8_t *aad, unsigned aad_len,
		    const uint8_t *cipher, unsigned cipher_len,
		    const uint8_t *mic_in, uint8_t *plain_out)
{
	unsigned m = zb_ccm_mic_len(security_level);
	bool do_enc = ccm_level_encrypts(security_level);
	if (m > 0u && !mic_in) {
		return false;
	}
	if (do_enc && cipher_len > 0u && (!cipher || !plain_out)) {
		return false;
	}
	if (!do_enc && cipher_len != 0u) {
		return false;
	}

	struct zb_aes128 aes;
	zb_aes128_init(&aes, key);

	if (do_enc && cipher_len > 0u) {
		unsigned block_no = 1;
		unsigned pos = 0;
		while (pos < cipher_len) {
			uint8_t si[16];
			ctr_block(&aes, nonce, block_no++, si);
			unsigned n = cipher_len - pos;
			if (n > 16u) {
				n = 16u;
			}
			for (unsigned i = 0; i < n; i++) {
				plain_out[pos + i] = (uint8_t)(cipher[pos + i] ^ si[i]);
			}
			pos += n;
		}
	}

	uint8_t expected[16] = { 0 };
	if (!ccm_core(key, nonce, security_level, aad, aad_len, plain_out, cipher_len,
		      NULL, expected, false)) {
		return false;
	}
	if (m > 0u) {
		uint8_t diff = 0;
		for (unsigned i = 0; i < m; i++) {
			diff |= (uint8_t)(expected[i] ^ mic_in[i]);
		}
		if (diff != 0u) {
			return false;
		}
	}
	return true;
}
