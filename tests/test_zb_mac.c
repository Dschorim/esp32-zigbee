/*
 * Unit tests for the IEEE 802.15.4 MAC header parser.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_mac.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_ack(void)
{
	const uint8_t psdu[5] = { 0x02, 0x00, 0x37, 0x00, 0x00 };
	struct zb_mac_info m;
	assert(zb_mac_parse(psdu, sizeof(psdu), &m));
	assert(m.type == 2);
	assert(m.has_seq && m.seq == 0x37);
	assert(!m.has_dst && !m.has_src);
	assert(m.header_len == 3);
	assert(m.payload_len == 0);
}

static void test_data_short_compressed_pan(void)
{
	/* FC=0x8861: data, ack req, PAN compress, short dst/src. */
	const uint8_t psdu[12] = {
		0x61, 0x88, 0x42, 0x34, 0x12, 0x78, 0x56, 0xbc, 0x9a,
		0xaa, 0xbb, 0xcc,
	};
	struct zb_mac_info m;
	assert(zb_mac_parse(psdu, sizeof(psdu), &m));
	assert(m.type == 1);
	assert(m.ack_request && m.pan_compress);
	assert(m.version == 0);
	assert(m.seq == 0x42);
	assert(m.has_dst_pan && m.dst_pan == 0x1234);
	assert(m.has_src_pan && m.src_pan == 0x1234);
	assert(m.dst_mode == 2 && m.dst_addr == 0x5678);
	assert(m.src_mode == 2 && m.src_addr == 0x9abc);
	assert(m.header_len == 9);
	assert(m.payload_len == 1);
	char text[192];
	zb_mac_describe(&m, text, sizeof(text));
	assert(strstr(text, "type=data") != NULL);
	assert(strstr(text, "pan=0x1234") != NULL);
	assert(strstr(text, "dst=0x5678") != NULL);
	assert(strstr(text, "src=0x9abc") != NULL);
	assert(strstr(text, "plen=1") != NULL);
}

static void test_data_extended_uncompressed(void)
{
	/* FC=0xcc01: data, version 0, PAN compress 0, extended dst/src. */
	const uint8_t psdu[26] = {
		0x01, 0xcc, 0x05,
		0xcd, 0xab, /* dst PAN */
		1, 2, 3, 4, 5, 6, 7, 8,
		0xef, 0xbe, /* src PAN different */
		0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
		0x99, 0x99,
	};
	struct zb_mac_info m;
	assert(zb_mac_parse(psdu, sizeof(psdu), &m));
	assert(m.type == 1);
	assert(m.dst_mode == 3 && m.src_mode == 3);
	assert(m.dst_pan == 0xabcd && m.src_pan == 0xbeef);
	assert(m.dst_addr == 0x0807060504030201ULL);
	assert(m.src_addr == 0x8070605040302010ULL);
	assert(m.header_len == 23);
	assert(m.payload_len == 1);
	char text[192];
	zb_mac_describe(&m, text, sizeof(text));
	assert(strstr(text, "pan=0xabcd") != NULL);
	assert(strstr(text, "span=0xbeef") != NULL);
}

static void test_mac_command_id(void)
{
	/* Observed channel-11 MAC data request: type cmd, payload byte 0x04. */
	const uint8_t psdu[12] = {
		0x63, 0x88, 0x5d, 0xb8, 0x8d, 0xff, 0x78, 0x3c, 0x66, 0x04, 0x43, 0x16,
	};
	struct zb_mac_info m;
	assert(zb_mac_parse(psdu, sizeof(psdu), &m));
	assert(m.type == 3);
	assert(m.has_cmd && m.cmd_id == 0x04);
	assert(m.payload_len == 1);
	char text[192];
	zb_mac_describe(&m, text, sizeof(text));
	assert(strstr(text, "type=cmd") != NULL);
	assert(strstr(text, "cmd=data-request") != NULL);

	uint8_t unknown[sizeof(psdu)];
	memcpy(unknown, psdu, sizeof(unknown));
	unknown[9] = 0x7f;
	assert(zb_mac_parse(unknown, sizeof(unknown), &m));
	assert(m.has_cmd && m.cmd_id == 0x7f);
	zb_mac_describe(&m, text, sizeof(text));
	assert(strstr(text, "cmd=0x7f") != NULL);
}

static void test_beacon_and_truncated(void)
{
	/* Beacon: type 0, src short, source PAN present. */
	const uint8_t psdu[9] = {
		0x00, 0x80, 0x09, 0x34, 0x12, 0x78, 0x56, 0xaa, 0xbb,
	};
	struct zb_mac_info m;
	assert(zb_mac_parse(psdu, sizeof(psdu), &m));
	assert(m.type == 0);
	assert(m.seq == 0x09);
	assert(m.has_src_pan && m.src_pan == 0x1234);
	assert(m.has_src && m.src_addr == 0x5678);
	assert(m.header_len == 7);
	assert(m.payload_len == 0);

	/* Truncated header must fail rather than read past the PSDU. */
	const uint8_t bad[6] = { 0x61, 0x88, 0x42, 0x34 };
	assert(!zb_mac_parse(bad, sizeof(bad), &m));
}

static void test_beacon_payload(void)
{
	/* Real channel-11 beacon from router 0x7008 (captured on 2405 MHz). */
	const uint8_t psdu[28] = {
		0x00, 0x80, 0x5c, 0xb8, 0x8d, 0x08, 0x70,
		0xff, 0x0f, 0x00, 0x00,
		0x00, 0x22, 0x94, 0x3f, 0x35, 0xf3, 0x61, 0x36, 0x5c, 0x0f,
		0x14, 0xff, 0xff, 0xff, 0x00,
		0x27, 0x5b,
	};
	struct zb_mac_info m;
	struct zb_beacon_info b;
	assert(zb_mac_parse(psdu, sizeof(psdu), &m));
	assert(m.type == 0);
	assert(zb_beacon_parse(psdu + m.header_len, m.payload_len, &b));
	assert(b.superframe_spec == 0x0fff);
	assert(!b.association_permit && !b.pan_coordinator);
	assert(b.has_zigbee_payload && b.protocol_id == 0);
	assert(b.stack_profile == 2 && b.protocol_version == 2);
	assert(b.router_capacity && b.end_device_capacity && b.device_depth == 2);
	assert(b.extended_pan_id == 0x140f5c3661f3353fULL);
	assert(b.tx_offset == 0xffffff);
	assert(b.update_id == 0);
	char text[256];
	zb_beacon_describe(&b, text, sizeof(text));
	assert(strstr(text, "permit=0") != NULL);
	assert(strstr(text, "bcn=zigbee") != NULL);
	assert(strstr(text, "prof=2 ver=2") != NULL);
	assert(strstr(text, "extpan=140f5c3661f3353f") != NULL);
	assert(strstr(text, "txoff=0xffffff") != NULL);

	/* Beacon with GTS permit off, pending short+extended addresses, and
	 * association permit / PAN coordinator bits set. */
	uint8_t custom[4 + 10 + 15] = {
		0xff, 0xcf, /* superframe: permit=1, pan coordinator=1 */
		0x00,       /* GTS spec: no descriptors */
		0x11,       /* pending: 1 short, 1 extended */
		0x34, 0x12, /* pending short address */
		1, 2, 3, 4, 5, 6, 7, 8, /* pending extended address */
		0x00, 0x22, 0x84, /* protocol, version/profile, depth 0 + caps */
		0x3f, 0x35, 0xf3, 0x61, 0x36, 0x5c, 0x0f, 0x14,
		0xff, 0xff, 0xff, 0x05,
	};
	assert(zb_beacon_parse(custom, sizeof(custom), &b));
	assert(b.association_permit && b.pan_coordinator);
	assert(b.has_zigbee_payload && b.router_capacity && b.end_device_capacity);
	assert(b.device_depth == 0);
	assert(b.extended_pan_id == 0x140f5c3661f3353fULL);
	assert(b.update_id == 0x05);
}

static void test_beacon_r23_appendix(void)
{
	/* Zigbee beacon info followed by Core R23.2 Beacon Appendix TLVs:
	 * Router Info TLV 70 = 0x0005 and Supported Key Negotiation Methods
	 * TLV 65 = proto mask 0x06, secret mask 0x0e (2-byte form). */
	const uint8_t payload[] = {
		0xff, 0xcf, 0x00, 0x00,
		0x00, 0x22, 0x84,
		0x3f, 0x35, 0xf3, 0x61, 0x36, 0x5c, 0x0f, 0x14,
		0xff, 0xff, 0xff, 0x05,
		0x46, 0x01, 0x05, 0x00,
		0x41, 0x01, 0x06, 0x0e,
	};
	struct zb_beacon_info b;
	assert(zb_beacon_parse(payload, sizeof(payload), &b));
	assert(b.has_zigbee_payload && b.has_appendix_tlvs);
	assert(b.appendix_len == 8u);
	assert(b.has_router_info && b.router_info == 0x0005);
	assert(b.has_key_neg && b.key_neg_proto_mask == 0x06 &&
	       b.key_neg_secret_mask == 0x0e);
	char text[320];
	zb_beacon_describe(&b, text, sizeof(text));
	assert(strstr(text, "r23=1") != NULL);
	assert(strstr(text, "rinfo=0x0005") != NULL);
	assert(strstr(text, "kneg=0x06/0x0e") != NULL);

	/* Truncated appendix TLV: no appendix fields are trusted. */
	uint8_t bad[sizeof(payload)];
	memcpy(bad, payload, sizeof(bad));
	bad[sizeof(bad) - 3u] = 0x20; /* length byte claims 33 bytes */
	assert(zb_beacon_parse(bad, sizeof(bad), &b));
	assert(b.has_zigbee_payload && !b.has_appendix_tlvs);
	assert(!b.has_key_neg && !b.has_router_info);
}

static void test_association_frames(void)
{
	uint8_t req[17];
	unsigned n = zb_mac_build_assoc_request(req, sizeof(req), 0x60, 0x8db8, 0x7008,
						0x1122334455667788ULL, 0xc0);
	assert(n == 17);
	const uint8_t expected[17] = {
		0x63, 0xc8, 0x60, 0xb8, 0x8d, 0x08, 0x70,
		0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
		0x01, 0xc0,
	};
	assert(memcmp(req, expected, sizeof(expected)) == 0);

	uint8_t bcn[8];
	n = zb_mac_build_beacon_request(bcn, sizeof(bcn), 0x40);
	assert(n == 8);
	const uint8_t expected_bcn[8] = { 0x03, 0x08, 0x40, 0xff, 0xff, 0xff, 0xff, 0x07 };
	assert(memcmp(bcn, expected_bcn, sizeof(expected_bcn)) == 0);

	/* Association response: success with assigned short address 0x1234.
	 * Payload order per IEEE 802.15.4 5.3.2: cmd, short address, status. */
	const uint8_t rsp[15] = {
		0x63, 0x88, 0x10, 0xb8, 0x8d, 0x34, 0x12, 0x00, 0x00,
		0x02, 0x34, 0x12, 0x00, 0xaa, 0xbb,
	};
	struct zb_mac_info m;
	struct zb_assoc_rsp r;
	assert(zb_mac_parse(rsp, sizeof(rsp), &m));
	assert(zb_mac_parse_assoc_rsp(&m, rsp, &r));
	assert(r.status == 0);
	assert(r.has_short_addr && r.short_addr == 0x1234);

	/* Failure status with no assigned address (0xffff). */
	const uint8_t denied[15] = {
		0x63, 0x88, 0x11, 0xb8, 0x8d, 0x34, 0x12, 0x00, 0x00,
		0x02, 0xff, 0xff, 0x02, 0xaa, 0xbb,
	};
	assert(zb_mac_parse(denied, sizeof(denied), &m));
	assert(zb_mac_parse_assoc_rsp(&m, denied, &r));
	assert(r.status == 2 && r.short_addr == 0xffff);
	assert(strcmp(zb_mac_assoc_status_name(r.status), "pan-access-denied") == 0);
}

int main(void)
{
	test_ack();
	test_data_short_compressed_pan();
	test_data_extended_uncompressed();
	test_mac_command_id();
	test_beacon_and_truncated();
	test_beacon_payload();
	test_beacon_r23_appendix();
	test_association_frames();
	printf("test_zb_mac: ok\n");
	return 0;
}
