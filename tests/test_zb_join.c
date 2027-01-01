/*
 * Unit tests for the Zigbee join helpers.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_join.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void unhex(const char *hex, uint8_t *out, unsigned *out_len)
{
	unsigned n = 0;
	while (*hex) {
		unsigned v = 0;
		for (unsigned i = 0; i < 2u; i++) {
			char c = *hex++;
			v <<= 4;
			if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
			else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
			else assert(0);
		}
		out[n++] = (uint8_t)v;
	}
	if (out_len) *out_len = n;
}

static void test_transport_key_parse_network_key(void)
{
	uint8_t payload[40];
	unsigned len = 0;
	unhex("0100112233445566778899aabbccddeeff"
	      "2a"
	      "0102030405060708"
	      "1112131415161718", payload, &len);
	struct zb_transport_key tk;
	assert(zb_aps_parse_transport_key(payload, len, &tk));
	assert(tk.key_type == ZB_KEY_TYPE_NETWORK);
	static const uint8_t want_key[16] = {
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	};
	assert(memcmp(tk.key, want_key, 16) == 0);
	assert(tk.has_seq && tk.seq == 0x2a);
	assert(tk.has_dst && tk.dst_ext == 0x0807060504030201ull);
	assert(tk.has_src && tk.src_ext == 0x1817161514131211ull);

	/* Truncated standard network key payload is rejected. */
	assert(!zb_aps_parse_transport_key(payload, 17u, &tk));
	assert(!zb_aps_parse_transport_key(payload, 10u, &tk));
}

static void test_transport_key_build_roundtrip(void)
{
	static const uint8_t key[16] = {
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	};
	uint8_t out[40];
	unsigned len = zb_aps_build_transport_key(out, sizeof(out), ZB_KEY_TYPE_NETWORK, key,
						  true, 0x07, true,
						  0x0011223344556677ull, true,
						  0x8899aabbccddeeffull);
	assert(len == 34u);
	struct zb_transport_key tk;
	assert(zb_aps_parse_transport_key(out, len, &tk));
	assert(tk.key_type == ZB_KEY_TYPE_NETWORK);
	assert(memcmp(tk.key, key, 16) == 0);
	assert(tk.has_seq && tk.seq == 0x07);
	assert(tk.has_dst && tk.dst_ext == 0x0011223344556677ull);
	assert(tk.has_src && tk.src_ext == 0x8899aabbccddeeffull);
	assert(zb_aps_build_transport_key(out, 20u, ZB_KEY_TYPE_NETWORK, key, true, 0,
					  true, 0, true, 0) == 0);
}

static void test_transport_key_parse_tc_and_app_link_keys(void)
{
	uint8_t payload[40];
	unsigned len = 0;
	/* TC link key: type 0x04, key, dst ext, src ext; no sequence. */
	unhex("04aabbccddeeff00112233445566778899"
	      "0102030405060708"
	      "1112131415161718", payload, &len);
	assert(len == 33u);
	struct zb_transport_key tk;
	assert(zb_aps_parse_transport_key(payload, len, &tk));
	assert(tk.key_type == ZB_KEY_TYPE_TC_LINK);
	assert(tk.key[0] == 0xaa && tk.key[15] == 0x99);
	assert(!tk.has_seq);
	assert(tk.has_dst && tk.dst_ext == 0x0807060504030201ull);
	assert(tk.has_src && tk.src_ext == 0x1817161514131211ull);
	assert(!tk.has_partner && !tk.has_initiator);
	assert(!zb_aps_parse_transport_key(payload, 32u, &tk));

	/* Application link key: type 0x03, key, partner ext, initiator. */
	unhex("03aabbccddeeff00112233445566778899"
	      "0807060504030201"
	      "01", payload, &len);
	assert(len == 26u);
	assert(zb_aps_parse_transport_key(payload, len, &tk));
	assert(tk.key_type == ZB_KEY_TYPE_APP_LINK);
	assert(!tk.has_seq && !tk.has_dst && !tk.has_src);
	assert(tk.has_partner && tk.partner_ext == 0x0102030405060708ull);
	assert(tk.has_initiator && tk.initiator_flag == 1u);
	assert(!zb_aps_parse_transport_key(payload, 25u, &tk));
}

static void test_request_verify_confirm_key_helpers(void)
{
	uint8_t out[64];
	struct zb_request_key rk;
	unsigned len = zb_aps_build_request_key(out, sizeof(out),
						ZB_REQUEST_KEY_TYPE_TC_LINK,
						false, 0);
	assert(len == 1u && out[0] == 0x04u);
	assert(zb_aps_parse_request_key(out, len, &rk));
	assert(rk.key_type == ZB_REQUEST_KEY_TYPE_TC_LINK);
	assert(!rk.has_partner);

	len = zb_aps_build_request_key(out, sizeof(out),
				       ZB_REQUEST_KEY_TYPE_APP_LINK, true,
				       0x0807060504030201ull);
	assert(len == 9u);
	assert(zb_aps_parse_request_key(out, len, &rk));
	assert(rk.key_type == ZB_REQUEST_KEY_TYPE_APP_LINK);
	assert(rk.has_partner && rk.partner_ext == 0x0807060504030201ull);
	assert(!zb_aps_parse_request_key(out, 8u, &rk));
	assert(zb_aps_build_request_key(out, 8u, 0x02u, true, 0) == 0);

	uint8_t hash[16];
	for (unsigned i = 0; i < 16u; i++) {
		hash[i] = (uint8_t)(0xa0u + i);
	}
	len = zb_aps_build_verify_key(out, sizeof(out), ZB_KEY_TYPE_TC_LINK,
				      0x1817161514131211ull, hash);
	assert(len == 25u);
	struct zb_verify_key vk;
	assert(zb_aps_parse_verify_key(out, len, &vk));
	assert(vk.key_type == ZB_KEY_TYPE_TC_LINK);
	assert(vk.src_ext == 0x1817161514131211ull);
	assert(memcmp(vk.hash, hash, 16u) == 0);
	assert(!zb_aps_parse_verify_key(out, 24u, &vk));
	assert(zb_aps_build_verify_key(out, 24u, 0x04u, 0, hash) == 0);

	len = zb_aps_build_confirm_key(out, sizeof(out), ZB_APS_STATUS_SUCCESS,
				       ZB_KEY_TYPE_TC_LINK,
				       0x1817161514131211ull);
	assert(len == 10u);
	struct zb_confirm_key ck;
	assert(zb_aps_parse_confirm_key(out, len, &ck));
	assert(ck.status == 0x00u);
	assert(ck.key_type == ZB_KEY_TYPE_TC_LINK);
	assert(ck.dst_ext == 0x1817161514131211ull);
	assert(!zb_aps_parse_confirm_key(out, 9u, &ck));
	assert(zb_aps_build_confirm_key(out, 9u, 0, 4, 0) == 0);
}

static void test_aps_command_names(void)
{
	assert(strcmp(zb_aps_cmd_name(0x05), "transport-key") == 0);
	assert(strcmp(zb_aps_cmd_name(0x08), "request-key") == 0);
	assert(strcmp(zb_aps_cmd_name(0x0f), "verify-key") == 0);
	assert(strcmp(zb_aps_cmd_name(0x10), "confirm-key") == 0);
	assert(zb_aps_cmd_name(0x99) == NULL);
}

int main(void)
{
	test_transport_key_parse_network_key();
	test_transport_key_build_roundtrip();
	test_transport_key_parse_tc_and_app_link_keys();
	test_request_verify_confirm_key_helpers();
	test_aps_command_names();
	printf("test_zb_join: ok\n");
	return 0;
}
