/*
 * Unit tests for AES-128 and Zigbee CCM* (Annex A).
 *
 * Test vectors:
 *  - AES-128: FIPS-197 appendix C.1.
 *  - ENC-MIC-32: the worked Zigbee frame from lucidar.me
 *    ("ZigBee frame encryption with AES-128-CCM*").
 *  - Other security levels / lengths: generated with the Python
 *    cryptography AESCCM (standard CCM, L=2) and an independent CBC-MAC
 *    implementation for the authentication-only Zigbee modes.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_aes.h"
#include "zb_ccm.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void unhex(const char *hex, uint8_t *out, unsigned *out_len)
{
	unsigned n = 0;
	while (hex[0] && hex[1]) {
		unsigned v = 0;
		for (unsigned k = 0; k < 2u; k++) {
			char c = hex[k];
			v <<= 4;
			if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
			else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
			else assert(0);
		}
		out[n++] = (uint8_t)v;
		hex += 2;
	}
	if (out_len) *out_len = n;
}

static void expect_hex(const uint8_t *buf, unsigned len, const char *hex)
{
	uint8_t want[128];
	unsigned want_len = 0;
	unhex(hex, want, &want_len);
	assert(len == want_len);
	assert(memcmp(buf, want, len) == 0);
}

static void test_aes128_fips197(void)
{
	uint8_t key[16], pt[16], ct[16];
	unhex("000102030405060708090a0b0c0d0e0f", key, NULL);
	unhex("00112233445566778899aabbccddeeff", pt, NULL);
	struct zb_aes128 aes;
	zb_aes128_init(&aes, key);
	zb_aes128_encrypt_block(&aes, pt, ct);
	expect_hex(ct, 16, "69c4e0d86a7b0430d8cdb78070b4c55a");
}

static void test_ccm_zigbee_worked_frame(void)
{
	uint8_t key[16], nonce[13], aad[22], pt[16], ct[16], mic[16];
	unhex("ad8ebbc4f96ae7000506d3fcd1627fb8", key, NULL);
	unhex("013ce801008d1500e10000002d", nonce, NULL);
	unhex("480200008a5c1e5d2de1000000013ce801008d150001", aad, NULL);
	unhex("000112000401016218c30a5500210100", pt, NULL);

	assert(zb_ccm_mic_len(5) == 4u);
	assert(zb_ccm_encrypt(key, nonce, 5, aad, sizeof(aad), pt, sizeof(pt), ct, mic));
	expect_hex(ct, sizeof(ct), "ea59de1f960eea8aee185a1189309641");
	expect_hex(mic, 4, "4e05a243");

	uint8_t out[16] = { 0 };
	assert(zb_ccm_decrypt(key, nonce, 5, aad, sizeof(aad), ct, sizeof(ct), mic, out));
	expect_hex(out, sizeof(out), "000112000401016218c30a5500210100");

	/* Any corruption of ciphertext or MIC must fail authentication. */
	ct[3] ^= 0x01;
	assert(!zb_ccm_decrypt(key, nonce, 5, aad, sizeof(aad), ct, sizeof(ct), mic, out));
	ct[3] ^= 0x01;
	mic[0] ^= 0x80;
	assert(!zb_ccm_decrypt(key, nonce, 5, aad, sizeof(aad), ct, sizeof(ct), mic, out));
}

/* Check one encryption+MIC vector at a given security level and length. */
static void check_enc_vector(uint8_t level, unsigned pt_len, const char *ct_hex, const char *mic_hex)
{
	static const uint8_t key[16] = {
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	};
	uint8_t nonce[13], aad[23], pt[33], ct[33], mic[16];
	for (unsigned i = 0; i < 8u; i++) nonce[i] = (uint8_t)(i + 1u);
	nonce[8] = 0x11; nonce[9] = 0x22; nonce[10] = 0x33; nonce[11] = 0x44;
	nonce[12] = level;
	unhex("4802aabbccddeeff2811223344010203040506070809aa", aad, NULL);
	for (unsigned i = 0; i < pt_len; i++) pt[i] = (uint8_t)(i * 7u + 3u);

	memset(ct, 0xcc, sizeof(ct));
	memset(mic, 0xcc, sizeof(mic));
	assert(zb_ccm_encrypt(key, nonce, level, aad, sizeof(aad), pt, pt_len, ct, mic));
	expect_hex(ct, pt_len, ct_hex);
	expect_hex(mic, zb_ccm_mic_len(level), mic_hex);

	uint8_t out[33] = { 0 };
	assert(zb_ccm_decrypt(key, nonce, level, aad, sizeof(aad), ct, pt_len, mic, out));
	assert(memcmp(out, pt, pt_len) == 0);
}

static void test_ccm_encrypted_levels(void)
{
	check_enc_vector(5, 0, "", "39016ace");
	check_enc_vector(5, 1, "45", "e45981e2");
	check_enc_vector(5, 15, "4548a7d67b8458270602437e8f74a0", "6a6e38b4");
	check_enc_vector(5, 16, "4548a7d67b8458270602437e8f74a04e", "72a65f04");
	check_enc_vector(5, 17, "4548a7d67b8458270602437e8f74a04e56", "f9b06bd9");
	check_enc_vector(5, 33,
			 "4548a7d67b8458270602437e8f74a04e5685ea536fdf674e090e70be1fded75f12",
			 "a77a1b2f");

	check_enc_vector(6, 0, "", "e40cce38b3033648");
	check_enc_vector(6, 1, "43", "353b098b73bbe06a");
	check_enc_vector(6, 15, "43d6c22c7dbc8d78a2f6d8c8fc0400", "5b1d35803b7529e5");
	check_enc_vector(6, 16, "43d6c22c7dbc8d78a2f6d8c8fc04001c", "6acea78553b4a642");
	check_enc_vector(6, 17, "43d6c22c7dbc8d78a2f6d8c8fc04001ccd", "934e230882ba0eb7");
	check_enc_vector(6, 33,
			 "43d6c22c7dbc8d78a2f6d8c8fc04001ccde5a9322e5a93ec2472d879021619dc45",
			 "928451cb18c1888d");

	check_enc_vector(7, 0, "", "b0f1f9dec4525d8c9910b31aaef780ef");
	check_enc_vector(7, 1, "7d", "531a21ad6cabf24b9cf193edb51d85d5");
	check_enc_vector(7, 15, "7d871582d5212f02d2c968c749333e", "1dbe638e7824f5c8641c7c3cf503040a");
	check_enc_vector(7, 16, "7d871582d5212f02d2c968c749333e75", "cccb6a70a41add4c4ea7d02df625dd4a");
	check_enc_vector(7, 17, "7d871582d5212f02d2c968c749333e75ed", "f20944cf22d040f716e1f12abf084b3c");
	check_enc_vector(7, 33,
			 "7d871582d5212f02d2c968c749333e75edda09d0ba6300baff4e258770b75a9919",
			 "845bce8a7e0c266386a51438449791b7");
}

/* Zigbee authentication-only levels put header || payload into the AAD and
 * use a zero-length message. */
static void check_auth_vector(uint8_t level, unsigned payload_len, const char *mic_hex)
{
	static const uint8_t key[16] = {
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	};
	uint8_t nonce[13], aad[23 + 33], payload[33], mic[16];
	for (unsigned i = 0; i < 8u; i++) nonce[i] = (uint8_t)(i + 1u);
	nonce[8] = 0x11; nonce[9] = 0x22; nonce[10] = 0x33; nonce[11] = 0x44;
	nonce[12] = level;
	unhex("4802aabbccddeeff2811223344010203040506070809aa", aad, NULL);
	for (unsigned i = 0; i < payload_len; i++) {
		payload[i] = (uint8_t)(i * 7u + 3u);
		aad[23u + i] = payload[i];
	}
	assert(zb_ccm_encrypt(key, nonce, level, aad, 23u + payload_len, NULL, 0, NULL, mic));
	expect_hex(mic, zb_ccm_mic_len(level), mic_hex);
	assert(zb_ccm_decrypt(key, nonce, level, aad, 23u + payload_len, NULL, 0, mic, NULL));

	mic[0] ^= 1u;
	assert(!zb_ccm_decrypt(key, nonce, level, aad, 23u + payload_len, NULL, 0, mic, NULL));
}

static void test_ccm_auth_only_levels(void)
{
	check_auth_vector(1, 0, "e5a6d40d");
	check_auth_vector(1, 1, "b8b2e37f");
	check_auth_vector(1, 15, "9fa215f3");
	check_auth_vector(1, 16, "84dce78b");
	check_auth_vector(1, 17, "0c75afe1");
	check_auth_vector(1, 33, "332c02e8");

	check_auth_vector(2, 0, "f24dc1f9ab3fff41");
	check_auth_vector(2, 1, "b3b858ea07f47cb9");
	check_auth_vector(2, 15, "905155967822f631");
	check_auth_vector(2, 16, "ea979a1698f55671");
	check_auth_vector(2, 17, "12fb97480d56b202");
	check_auth_vector(2, 33, "760ed47a5279c2e5");

	check_auth_vector(3, 0, "3a1c9245af1bf2dd05e1e841531426b9");
	check_auth_vector(3, 1, "101ceae25dc74737924b49f5f5e9620e");
	check_auth_vector(3, 15, "ba348c26869847fc06d15b2215e89c5f");
	check_auth_vector(3, 16, "656fa933ba662568379f308790480e6d");
	check_auth_vector(3, 17, "b2452be2b35734b03600b64e5365e8be");
	check_auth_vector(3, 33, "8a354e375a8e5a798804e68acaab9573");
}

static void test_ccm_encrypt_only_level(void)
{
	static const uint8_t key[16] = {
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	};
	uint8_t nonce[13], aad[23], pt[33], ct[33];
	for (unsigned i = 0; i < 8u; i++) nonce[i] = (uint8_t)(i + 1u);
	nonce[8] = 0x11; nonce[9] = 0x22; nonce[10] = 0x33; nonce[11] = 0x44;
	nonce[12] = 4;
	unhex("4802aabbccddeeff2811223344010203040506070809aa", aad, NULL);
	for (unsigned i = 0; i < sizeof(pt); i++) pt[i] = (uint8_t)(i * 7u + 3u);

	assert(zb_ccm_encrypt(key, nonce, 4, aad, sizeof(aad), pt, sizeof(pt), ct, NULL));
	expect_hex(ct, sizeof(ct),
		   "6e9a4f3d8724894b9ba011edaf2192f571adc2d15caafc15734912a617039566dd");
	uint8_t out[33] = { 0 };
	assert(zb_ccm_decrypt(key, nonce, 4, aad, sizeof(aad), ct, sizeof(ct), NULL, out));
	assert(memcmp(out, pt, sizeof(pt)) == 0);
}

static void test_ccm_invalid_args(void)
{
	uint8_t key[16] = { 0 }, nonce[13] = { 0 }, aad[4] = { 0 }, buf[16] = { 0 };
	/* Encryption level requires plaintext/cipher buffers. */
	assert(!zb_ccm_encrypt(key, nonce, 5, aad, sizeof(aad), buf, 4, NULL, buf));
	assert(!zb_ccm_decrypt(key, nonce, 5, aad, sizeof(aad), NULL, 4, buf, buf));
	/* Auth-only levels must not receive a ciphertext payload. */
	assert(!zb_ccm_encrypt(key, nonce, 2, aad, sizeof(aad), buf, 4, NULL, buf));
	assert(!zb_ccm_decrypt(key, nonce, 2, aad, sizeof(aad), buf, 4, buf, buf));
}

int main(void)
{
	test_aes128_fips197();
	test_ccm_zigbee_worked_frame();
	test_ccm_encrypted_levels();
	test_ccm_auth_only_levels();
	test_ccm_encrypt_only_level();
	test_ccm_invalid_args();
	printf("test_zb_ccm: ok\n");
	return 0;
}
