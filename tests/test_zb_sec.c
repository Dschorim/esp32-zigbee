/*
 * Unit tests for Zigbee NWK/APS auxiliary security headers and CCM* frame
 * protection.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_join.h"
#include "zb_mac.h"
#include "zb_nwk.h"
#include "zb_sec.h"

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
	uint8_t want[256];
	unsigned want_len = 0;
	unhex(hex, want, &want_len);
	assert(len == want_len);
	assert(memcmp(buf, want, len) == 0);
}

static void test_default_tc_link_key(void)
{
	expect_hex(zb_sec_default_tc_link_key, 16, "5a6967426565416c6c69616e63653039");
}

static void test_aes_mmo_and_keyed_hash(void)
{
	uint8_t msg[16], out[16];
	for (unsigned i = 0; i < 16u; i++) {
		msg[i] = (uint8_t)(0xc0u + i);
	}
	/* Zigbee spec C.5.1/C.5.2. */
	zb_sec_aes_mmo(msg, 1u, out);
	expect_hex(out, 16, "ae3a102a28d43ee0d4a09e22788b206c");
	zb_sec_aes_mmo(msg, 16u, out);
	expect_hex(out, 16, "a7977e88bc0b61e8210827109a228f2d");

	/* Zigbee spec C.6.1 keyed hash. */
	uint8_t key[16];
	unhex("404142434445464748494a4b4c4d4e4f", key, NULL);
	uint8_t c0 = 0xc0;
	zb_sec_keyed_hash(key, &c0, 1u, out);
	expect_hex(out, 16, "4512807bf94cb3400f0e2c25fb76e999");

	/* Key hierarchy from the BDB worked link key. */
	uint8_t link[16];
	unhex("66b6900981e1ee3ca4206b6b861c02bb", link, NULL);
	zb_sec_derive_key(link, ZB_SEC_DERIVE_TRANSPORT, out);
	expect_hex(out, 16, "3c6cca8977eb189efd1614c3e7f75989");
	zb_sec_derive_key(link, ZB_SEC_DERIVE_LOAD, out);
	expect_hex(out, 16, "1177a0ee2600d0020dba82d7049f53bc");
	zb_sec_derive_key(zb_sec_default_tc_link_key, ZB_SEC_DERIVE_TRANSPORT, out);
	expect_hex(out, 16, "4bab0f173e1434a2d572e1c1ef478782");
}

static void test_parse_real_aux_headers(void)
{
	/* Two real NWK-secured frames captured from the live network. */
	const uint8_t f1[] = {
		0x41, 0x88, 0xef, 0xb8, 0x8d, 0xff, 0xff, 0x08, 0x70,
		0x09, 0x12, 0xfc, 0xff, 0x00, 0x00, 0x1d, 0xb5,
		0x69, 0xdf, 0xc9, 0xfe, 0xff, 0xb6, 0xc6, 0x7c,
		0x28, 0xa9, 0xe6, 0x4b, 0x00,
		0xf6, 0xae, 0x4c, 0xfe, 0xff, 0xc0, 0x82, 0xf0,
		0x00,
		0x99, 0x66, 0x08, 0x63, 0x80, 0xda, 0x7b, 0xa3, 0x6e, 0xfd,
		0x46, 0x24,
	};
	struct zb_mac_info mac;
	struct zb_nwk_info nwk;
	assert(zb_mac_parse(f1, sizeof(f1), &mac));
	assert(mac.type == 1u && mac.header_len == 9u);
	assert(zb_nwk_parse(f1 + mac.header_len, mac.payload_len, &nwk));
	assert(nwk.security && nwk.header_len == 16u && nwk.type == 1u);
	struct zb_sec_aux aux;
	assert(zb_sec_parse_aux(f1 + mac.header_len + nwk.header_len,
				sizeof(f1) - mac.header_len - nwk.header_len, &aux));
	assert(aux.security_control == 0x28u);
	assert(aux.security_level == 0u); /* zeroed on the wire */
	assert(aux.key_id == ZB_SEC_KEY_NETWORK);
	assert(aux.extended_nonce);
	assert(aux.frame_counter == 0x004be6a9u);
	assert(aux.source_ext == 0xf082c0fffe4caef6ull);
	assert(aux.key_seq == 0x00u && aux.has_key_seq);
	assert(aux.header_len == 14u);

	const uint8_t f2[] = {
		0x61, 0x88, 0x54, 0xb8, 0x8d, 0x00, 0x00, 0xb0, 0x75,
		0x48, 0x02, 0x00, 0x00, 0xb0, 0x75, 0x1e, 0x16,
		0x28, 0x54, 0xec, 0x55, 0x00,
		0x00, 0x00, 0x72, 0x0b, 0xfe, 0xff, 0x45, 0xfd,
		0x00,
		0x3a, 0xf8, 0x22, 0x6a, 0x66, 0xe3, 0x68, 0xce,
		0x79, 0xaa, 0x85, 0x10, 0x07, 0xe2, 0x94, 0x88, 0x8f, 0x39, 0xf1, 0xd7,
		0x44, 0xd9,
	};
	assert(zb_mac_parse(f2, sizeof(f2), &mac));
	assert(mac.header_len == 9u);
	assert(zb_nwk_parse(f2 + mac.header_len, mac.payload_len, &nwk));
	assert(nwk.security && nwk.header_len == 8u && nwk.type == 0u);
	assert(zb_sec_parse_aux(f2 + mac.header_len + nwk.header_len,
				sizeof(f2) - mac.header_len - nwk.header_len, &aux));
	assert(aux.security_control == 0x28u);
	assert(aux.frame_counter == 0x0055ec54u);
	assert(aux.source_ext == 0xfd45fffe0b720000ull);
	assert(aux.key_seq == 0u);
	assert(aux.header_len == 14u);
}

static void test_nonce_lulu_vector(void)
{
	uint8_t nonce[ZB_CCM_NONCE_LEN];
	/* Source address bytes from the example: 01 3C E8 01 00 8D 15 00. */
	zb_sec_build_nonce(nonce, 0x00158d0001e83c01ull, 0x000000e1u, 0x2du);
	expect_hex(nonce, sizeof(nonce), "013ce801008d1500e10000002d");
}

static void test_nwk_encrypt_decrypt_lulu_vector(void)
{
	uint8_t key[16], header[8], payload[16], out[128], plain[64];
	unhex("ad8ebbc4f96ae7000506d3fcd1627fb8", key, NULL);
	unhex("480200008a5c1e5d", header, NULL);
	unhex("000112000401016218c30a5500210100", payload, NULL);
	unsigned out_len = 0;
	assert(zb_sec_nwk_encrypt(key, header, sizeof(header), payload, sizeof(payload),
				 ZB_SEC_LEVEL_ENC_MIC32, 0x01, 0x000000e1u,
				 0x00158d0001e83c01ull, out, sizeof(out), &out_len));
	/* Wire header has the security level zeroed (0x28, not 0x2d). */
	expect_hex(out, out_len,
		   "480200008a5c1e5d"
		   "28e1000000013ce801008d150001"
		   "ea59de1f960eea8aee185a1189309641"
		   "4e05a243");

	unsigned plain_len = 0;
	struct zb_sec_aux aux;
	assert(zb_sec_nwk_decrypt(key, out, out_len, sizeof(header),
				 ZB_SEC_LEVEL_ENC_MIC32, 0, false,
				 plain, sizeof(plain), &plain_len, &aux));
	assert(plain_len == sizeof(payload));
	expect_hex(plain, plain_len, "000112000401016218c30a5500210100");
	assert(aux.security_control == 0x28u);
	assert(aux.frame_counter == 0x000000e1u);
	assert(aux.source_ext == 0x00158d0001e83c01ull);
	assert(aux.key_seq == 1u);

	/* Wrong configured security level must fail. */
	assert(!zb_sec_nwk_decrypt(key, out, out_len, sizeof(header),
				   ZB_SEC_LEVEL_ENC_MIC128, 0, false,
				   plain, sizeof(plain), &plain_len, NULL));
	/* Tampered ciphertext must fail. */
	out[sizeof(header) + 14u] ^= 0x10u;
	assert(!zb_sec_nwk_decrypt(key, out, out_len, sizeof(header),
				   ZB_SEC_LEVEL_ENC_MIC32, 0, false,
				   plain, sizeof(plain), &plain_len, NULL));
}

static void test_nwk_roundtrip_levels(void)
{
	static const uint8_t key[16] = {
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	};
	const uint8_t header[8] = { 0x48, 0x02, 0x34, 0x12, 0x78, 0x56, 0x1e, 0x42 };
	const uint8_t payload[] = { 0x05, 0x01, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa };
	const uint8_t levels[] = { 1, 2, 3, 4, 5, 6, 7 };
	for (unsigned i = 0; i < sizeof(levels); i++) {
		uint8_t out[128], plain[64];
		unsigned out_len = 0, plain_len = 0;
		uint8_t level = levels[i];
		assert(zb_sec_nwk_encrypt(key, header, sizeof(header), payload, sizeof(payload),
					 level, 0x07, 0x12345678u, 0x0011223344556677ull,
					 out, sizeof(out), &out_len));
		/* Aux header: control byte has level zeroed, key id 1, ext nonce. */
		assert(out[sizeof(header)] == 0x28u);
		assert(out_len == sizeof(header) + 14u + sizeof(payload) + zb_ccm_mic_len(level));
		struct zb_sec_aux aux;
		assert(zb_sec_nwk_decrypt(key, out, out_len, sizeof(header), level, 0, false,
					 plain, sizeof(plain), &plain_len, &aux));
		assert(plain_len == sizeof(payload));
		assert(memcmp(plain, payload, sizeof(payload)) == 0);
		assert(aux.frame_counter == 0x12345678u);
		assert(aux.key_seq == 0x07u);
		/* Wrong level must not verify. */
		uint8_t wrong = (uint8_t)(level == 5u ? 6u : 5u);
		assert(!zb_sec_nwk_decrypt(key, out, out_len, sizeof(header), wrong, 0, false,
					   plain, sizeof(plain), &plain_len, NULL));
	}
}

static void test_aps_command_transport_key_vector(void)
{
	const uint8_t key[16] = {
		0x5a, 0x69, 0x67, 0x42, 0x65, 0x65, 0x41,
		0x6c, 0x6c, 0x69, 0x61, 0x6e, 0x63, 0x65, 0x30, 0x39,
	};
	const uint64_t coord_ext = 0x00124b0001a2b3c4ull;
	uint8_t aps[2], payload[22], out[128], plain[64];
	unhex("2142", aps, NULL);
	unhex("050100112233445566778899aabbccddeeff03000000", payload, NULL);
	unsigned out_len = 0;
	/* APS command frames use the configured nwkSecurityLevel (5,
	 * ENC-MIC-32), key id 2 (key-transport key derived from the link key
	 * with domain 0x00), no extended nonce; the nonce still uses the
	 * sender extended address. */
	assert(zb_sec_aps_encrypt(key, aps, sizeof(aps), payload, sizeof(payload),
				 ZB_SEC_LEVEL_ENC_MIC32, ZB_SEC_KEY_TRANSPORT,
				 false, 0, 0x10u, coord_ext, out, sizeof(out), &out_len));
	expect_hex(out, out_len,
		   "2142"
		   "1010000000"
		   "0ad836e39b4cd9bd77240d70c733ff82bef00f7b5864cbba98e6");

	unsigned plain_len = 0;
	struct zb_sec_aux aux;
	assert(zb_sec_aps_decrypt(key, out, out_len, sizeof(aps), aps[0],
				  ZB_SEC_LEVEL_ENC_MIC32, coord_ext, true,
				  plain, sizeof(plain), &plain_len, &aux));
	assert(plain_len == sizeof(payload));
	assert(memcmp(plain, payload, sizeof(payload)) == 0);
	assert(aux.security_control == 0x10u);
	assert(aux.key_id == ZB_SEC_KEY_TRANSPORT);
	assert(!aux.extended_nonce && !aux.has_key_seq && aux.header_len == 5u);

	/* APS commands do not force ENC-MIC-128: a wrong configured level must
	 * fail. */
	assert(!zb_sec_aps_decrypt(key, out, out_len, sizeof(aps), aps[0],
				   ZB_SEC_LEVEL_ENC_MIC128, coord_ext, true,
				   plain, sizeof(plain), &plain_len, NULL));
	/* A wrong source extended address breaks the nonce. */
	assert(!zb_sec_aps_decrypt(key, out, out_len, sizeof(aps), aps[0],
				   ZB_SEC_LEVEL_ENC_MIC32, coord_ext ^ 1u, true,
				   plain, sizeof(plain), &plain_len, NULL));
	/* Tampered MIC must fail. */
	out[out_len - 1u] ^= 0x01u;
	assert(!zb_sec_aps_decrypt(key, out, out_len, sizeof(aps), aps[0],
				   ZB_SEC_LEVEL_ENC_MIC32, coord_ext, true,
				   plain, sizeof(plain), &plain_len, NULL));
}

static void test_aps_transport_key_real_ember_frame(void)
{
	/* Real Ember NCP Transport Key frame (rounddance-commission docs):
	 * MAC (9) || NWK unsecured (8) || APS FC 0x21, counter 0x51 ||
	 * aux wire control 0x30 (level zeroed, key-transport id 2, extended
	 * nonce), counter 0x1000, TC EUI LE 68 7f 86 fe ff 62 f2 a0 ||
	 * ciphertext + MIC-32. */
	uint8_t aps[54];
	unhex("2151"
	      "3000100000687f86feff62f2a0"
	      "949afa9e00c9959d837c81fbda96097f"
	      "4529d7f055fb7b4bf3559f03942e7a86"
	      "c5e844d747b0c4", aps, NULL);
	uint8_t plain[64];
	unsigned plain_len = 0;
	struct zb_sec_aux aux;
	assert(zb_sec_aps_decrypt(zb_sec_default_tc_link_key, aps, sizeof(aps), 2u,
				  0x21u, ZB_SEC_LEVEL_ENC_MIC32, 0, false,
				  plain, sizeof(plain), &plain_len, &aux));
	expect_hex(plain, plain_len,
		   "0501"
		   "101112131415161718191a1b1c1d1e1f"
		   "00"
		   "6d4911feff138d34"
		   "687f86feff62f2a0");
	assert(plain_len == 35u);
	assert(aux.security_control == 0x30u);
	assert(aux.security_level == 0u);
	assert(aux.key_id == ZB_SEC_KEY_TRANSPORT);
	assert(aux.extended_nonce);
	assert(aux.frame_counter == 0x1000u);
	assert(aux.source_ext == 0xa0f262fffe867f68ull);
	assert(aux.header_len == 13u);

	struct zb_transport_key tk;
	assert(plain[0] == ZB_APS_CMD_TRANSPORT_KEY);
	assert(zb_aps_parse_transport_key(plain + 1, plain_len - 1u, &tk));
	assert(tk.key_type == ZB_KEY_TYPE_NETWORK);
	expect_hex(tk.key, 16u, "101112131415161718191a1b1c1d1e1f");
	assert(tk.has_seq && tk.seq == 0u);
	assert(tk.has_dst && tk.dst_ext == 0x348d13fffe11496dull);
	assert(tk.has_src && tk.src_ext == 0xa0f262fffe867f68ull);

	/* Forcing ENC-MIC-128 must fail on this level-5 frame. */
	assert(!zb_sec_aps_decrypt(zb_sec_default_tc_link_key, aps, sizeof(aps), 2u,
				   0x21u, ZB_SEC_LEVEL_ENC_MIC128, 0, false,
				   plain, sizeof(plain), &plain_len, NULL));
}

static void test_aps_data_uses_nib_level(void)
{
	const uint8_t key[16] = {
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
	};
	const uint64_t src_ext = 0x00124b0000112233ull;
	/* APS data frame: type=0, security=1 (0x20), unicast, dst ep 1,
	 * cluster 0x0006, profile 0x0104, src ep 1, counter 0x55. */
	uint8_t aps[] = { 0x20, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x55 };
	const uint8_t payload[] = { 0x18, 0x01, 0x00, 0x00, 0x00 };
	uint8_t out[128], plain[64];
	unsigned out_len = 0, plain_len = 0;
	assert(zb_sec_aps_encrypt(key, aps, sizeof(aps), payload, sizeof(payload),
				 ZB_SEC_LEVEL_ENC_MIC32, ZB_SEC_KEY_DATA, false, 0,
				 0x44u, src_ext, out, sizeof(out), &out_len));
	struct zb_sec_aux aux;
	assert(zb_sec_aps_decrypt(key, out, out_len, sizeof(aps), aps[0],
				 ZB_SEC_LEVEL_ENC_MIC32, src_ext, true,
				 plain, sizeof(plain), &plain_len, &aux));
	assert(plain_len == sizeof(payload));
	assert(memcmp(plain, payload, sizeof(payload)) == 0);
	/* Extended nonce variant carries the source address in the aux header. */
	assert(zb_sec_aps_encrypt(key, aps, sizeof(aps), payload, sizeof(payload),
				 ZB_SEC_LEVEL_ENC_MIC32, ZB_SEC_KEY_DATA, true, 0,
				 0x45u, src_ext, out, sizeof(out), &out_len));
	assert(zb_sec_aps_decrypt(key, out, out_len, sizeof(aps), aps[0],
				 ZB_SEC_LEVEL_ENC_MIC32, 0, false,
				 plain, sizeof(plain), &plain_len, &aux));
	assert(plain_len == sizeof(payload));
	assert(memcmp(plain, payload, sizeof(payload)) == 0);
	assert(aux.extended_nonce && aux.source_ext == src_ext);
}

static void test_install_code_and_challenge(void)
{
	uint8_t code[18], key[16], want[16], mic[8], want_mic[8];
	unsigned len = 0;
	unhex("83fed3407a939723a5c639b26916d505", code, &len);
	assert(zb_sec_install_code_crc16(code, len) == 0xb5c3u);
	unhex("66b6900981e1ee3ca4206b6b861c02bb", want, &len);
	/* Raw 16-byte install code: CRC is appended before AES-MMO. */
	assert(zb_sec_install_code_key(code, 16u, key));
	assert(memcmp(key, want, 16u) == 0);
	/* CRC-appended 18-byte form yields the same key. */
	code[16] = 0xc3u;
	code[17] = 0xb5u;
	assert(zb_sec_install_code_key(code, 18u, key));
	assert(memcmp(key, want, 16u) == 0);
	/* Corrupted CRC is rejected once CRC bytes are present. */
	code[17] ^= 0x01u;
	assert(!zb_sec_install_code_key(code, 18u, key));

	uint8_t challenge[8] = { '1', '2', '3', '4', '5', '6', '7', '8' };
	unhex("8459f05054d5ba80", want_mic, &len);
	assert(zb_sec_aps_challenge_mic(key, 0x348d13fffe11496dull,
					challenge, 0x1234u, 0x5678u, mic));
	assert(memcmp(mic, want_mic, 8u) == 0);
	assert(zb_sec_aps_challenge_verify(key, 0x348d13fffe11496dull,
					   challenge, 0x1234u, 0x5678u, mic));
	assert(!zb_sec_aps_challenge_verify(key, 0x348d13fffe11496dull,
					    challenge, 0x1234u, 0x5679u, mic));

	/* Verified Frame Counter bit in aux security control. */
	uint8_t aps[] = { 0x21, 0x42 };
	const uint8_t payload[] = { 'z', 'i', 'g', 'b', 'e', 'e', '4', '.', '0' };
	uint8_t out[128], plain[64];
	unsigned out_len = 0, plain_len = 0;
	assert(zb_sec_aps_encrypt_ex(key, aps, sizeof(aps), payload, sizeof(payload),
				      ZB_SEC_LEVEL_ENC_MIC32, ZB_SEC_KEY_DATA,
				      true, true, 0, 0x2au, 0x348d13fffe11496dull,
				      out, sizeof(out), &out_len));
	struct zb_sec_aux aux;
	assert(zb_sec_aps_decrypt(key, out, out_len, sizeof(aps), aps[0],
				 ZB_SEC_LEVEL_ENC_MIC32, 0x348d13fffe11496dull, true,
				 plain, sizeof(plain), &plain_len, &aux));
	assert(plain_len == sizeof(payload));
	assert(memcmp(plain, payload, sizeof(payload)) == 0);
	assert(aux.verified_fc && aux.frame_counter == 0x2au);
}

int main(void)
{
	test_default_tc_link_key();
	test_aes_mmo_and_keyed_hash();
	test_parse_real_aux_headers();
	test_nonce_lulu_vector();
	test_nwk_encrypt_decrypt_lulu_vector();
	test_nwk_roundtrip_levels();
	test_aps_command_transport_key_vector();
	test_aps_transport_key_real_ember_frame();
	test_aps_data_uses_nib_level();
	test_install_code_and_challenge();
	printf("test_zb_sec: ok\n");
	return 0;
}
