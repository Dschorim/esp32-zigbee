/*
 * Unit tests for the Zigbee NWK/APS header parser.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "zb_join.h"
#include "zb_mac.h"
#include "zb_nwk.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_mac_data_with_nwk_aps(void)
{
	/* MAC data frame carrying an unencrypted NWK data header and APS data
	 * header (cluster 0x0012, HA profile 0x0104). */
	const uint8_t psdu[30] = {
		0x61, 0x88, 0x42,
		0x34, 0x12, 0x78, 0x56, 0xbc, 0x9a,
		/* NWK: FC=0x0048 data/version2/discover1 */
		0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x5d,
		/* APS: FC=0x00, dep=1, cluster=0x0012, profile=0x0104,
		 * sep=1, counter=0x62, ZCL payload 18 c3 0a */
		0x00, 0x01, 0x12, 0x00, 0x04, 0x01, 0x01, 0x62,
		0x18, 0xc3, 0x0a,
		0xaa, 0xbb,
	};
	struct zb_mac_info mac;
	assert(zb_mac_parse(psdu, sizeof(psdu), &mac));
	assert(mac.type == 1);
	assert(mac.header_len == 9);
	assert(mac.payload_len == 19);

	struct zb_nwk_info nwk;
	assert(zb_nwk_parse(psdu + mac.header_len, mac.payload_len, &nwk));
	assert(nwk.type == 0);
	assert(nwk.version == 2);
	assert(nwk.discover_route == 1);
	assert(!nwk.security && !nwk.multicast && !nwk.source_route);
	assert(nwk.dst_addr == 0x0000 && nwk.src_addr == 0x0001);
	assert(nwk.radius == 0x1e && nwk.seq == 0x5d);
	assert(nwk.header_len == 8);
	assert(nwk.payload_len == 11);
	assert(nwk.aps_valid);
	const struct zb_aps_info *a = &nwk.aps;
	assert(a->type == 0);
	assert(a->delivery_mode == 0);
	assert(a->has_dst_ep && a->dst_ep == 1);
	assert(a->has_cluster && a->cluster_id == 0x0012);
	assert(a->has_profile && a->profile_id == 0x0104);
	assert(a->has_src_ep && a->src_ep == 1);
	assert(a->has_counter && a->counter == 0x62);
	assert(a->header_len == 8);
	assert(a->payload_len == 3);

	char text[384];
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "nwk=data") != NULL);
	assert(strstr(text, "nver=2") != NULL);
	assert(strstr(text, "ndst=0x0000") != NULL);
	assert(strstr(text, "nsrc=0x0001") != NULL);
	assert(strstr(text, "nrad=30") != NULL);
	assert(strstr(text, "nseq=93") != NULL);
	assert(strstr(text, "aps=data") != NULL);
	assert(strstr(text, "dep=1") != NULL);
	assert(strstr(text, "cluster=0x0012") != NULL);
	assert(strstr(text, "profile=0x0104") != NULL);
	assert(strstr(text, "sep=1") != NULL);
	assert(strstr(text, "aseq=98") != NULL);
	assert(strstr(text, "apslen=3") != NULL);
}

static void test_nwk_command(void)
{
	/* NWK command frame: version 2, type 1, route request command 0x01. */
	const uint8_t payload[9] = {
		0x09, 0x00, 0x00, 0x00, 0x34, 0x12, 0x05, 0x07, 0x01,
	};
	struct zb_nwk_info nwk;
	assert(zb_nwk_parse(payload, sizeof(payload), &nwk));
	assert(nwk.type == 1);
	assert(nwk.version == 2);
	assert(nwk.header_len == 8);
	assert(nwk.payload_len == 1);
	assert(nwk.has_cmd && nwk.cmd_id == 0x01);
	assert(!nwk.aps_valid);
	char text[256];
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "nwk=cmd") != NULL);
	assert(strstr(text, "ncmd=route-request") != NULL);
}

static void test_nwk_optional_fields(void)
{
	/* NWK command frame with destination/source IEEE, multicast and a
	 * 2-hop source route, followed by command 0x03 (network status). */
	const uint8_t payload[32] = {
		0x89, 0x1d, /* FC: type1, version2, discover2, mcast, srcrt, dst+src IEEE */
		0x11, 0x22, 0x33, 0x44, 0x07, 0x09,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x05, /* multicast control */
		0x02, 0x01, /* relay count 2, relay index 1 */
		0xaa, 0xbb, 0xcc, 0xdd, /* relay list */
		0x03, /* NWK command: network status */
	};
	struct zb_nwk_info nwk;
	assert(zb_nwk_parse(payload, sizeof(payload), &nwk));
	assert(nwk.type == 1);
	assert(nwk.version == 2);
	assert(nwk.discover_route == 2);
	assert(nwk.multicast && nwk.multicast_control == 0x05);
	assert(nwk.source_route && nwk.has_src_route);
	assert(nwk.relay_count == 2 && nwk.relay_index == 1);
	assert(nwk.dst_ieee_present && nwk.src_ieee_present);
	assert(nwk.dst_ieee == 0x0807060504030201ULL);
	assert(nwk.src_ieee == 0x1817161514131211ULL);
	assert(nwk.dst_addr == 0x2211 && nwk.src_addr == 0x4433);
	assert(nwk.header_len == 31);
	assert(nwk.payload_len == 1);
	assert(nwk.has_cmd && nwk.cmd_id == 0x03);
	char text[384];
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "nmcast=0x05") != NULL);
	assert(strstr(text, "nsrcrt=1/2") != NULL);
	assert(strstr(text, "ndstieee=0807060504030201") != NULL);
	assert(strstr(text, "nsrcieee=1817161514131211") != NULL);
	assert(strstr(text, "ncmd=network-status") != NULL);
}

static void test_nwk_security_and_aps_variants(void)
{
	/* Security bit set: ignore APS payload and report nsec. */
	const uint8_t secured[24] = {
		0x48, 0x02, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x5d,
		0x28, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03,
		0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0xde, 0xad,
	};
	struct zb_nwk_info nwk;
	assert(zb_nwk_parse(secured, sizeof(secured), &nwk));
	assert(nwk.security);
	assert(!nwk.aps_valid);
	assert(nwk.payload_len == 16);
	assert(nwk.aux_valid);
	assert(nwk.sec_control == 0x28u && nwk.sec_level == 0u);
	assert(nwk.sec_key_id == 1u && nwk.sec_ext_nonce);
	assert(nwk.sec_frame_counter == 1u);
	assert(nwk.sec_has_source_ext && nwk.sec_source_ext == 0x0807060504030201ull);
	assert(nwk.sec_has_key_seq && nwk.sec_key_seq == 1u);
	assert(nwk.sec_aux_len == 14u);
	char text[256];
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "nsec=1") != NULL);
	assert(strstr(text, "seckey=1") != NULL);
	assert(strstr(text, "secfc=1") != NULL);
	assert(strstr(text, "auxlen=14") != NULL);
	assert(strstr(text, "secsrc=0807060504030201") != NULL);
	assert(strstr(text, "secseq=1") != NULL);
	assert(strstr(text, " aps=") == NULL);

	/* Truncated auxiliary header is reported but not marked valid. */
	const uint8_t short_aux[10] = { 0x48, 0x02, 0, 0, 1, 0, 0x1e, 0x5d, 0x28, 0x01 };
	assert(zb_nwk_parse(short_aux, sizeof(short_aux), &nwk));
	assert(nwk.security && !nwk.aux_valid);

	/* APS data to a group address (delivery mode 3). */
	const uint8_t group_nwk[17] = {
		0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x5d,
		0x0c, 0x34, 0x12, 0x06, 0x00, 0x04, 0x01, 0x02,
		0x07,
	};
	assert(zb_nwk_parse(group_nwk, sizeof(group_nwk), &nwk));
	assert(nwk.aps_valid);
	assert(nwk.aps.type == 0 && nwk.aps.delivery_mode == 3);
	assert(nwk.aps.has_group && nwk.aps.group_addr == 0x1234);
	assert(nwk.aps.has_cluster && nwk.aps.cluster_id == 0x0006);
	assert(nwk.aps.profile_id == 0x0104);
	assert(nwk.aps.src_ep == 2 && nwk.aps.counter == 7);
	assert(nwk.aps.payload_len == 0);
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "agrp=0x1234") != NULL);

	/* APS command frame: header is frame control + counter; command id 1 is
	 * the first payload octet. */
	const uint8_t aps_cmd_nwk[12] = {
		0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x5d,
		0x01, 0x09, 0x01, 0xaa,
	};
	assert(zb_nwk_parse(aps_cmd_nwk, sizeof(aps_cmd_nwk), &nwk));
	assert(nwk.aps_valid);
	assert(nwk.aps.type == 1);
	assert(nwk.aps.has_counter && nwk.aps.counter == 9);
	assert(nwk.aps.has_cmd && nwk.aps.cmd_id == 1);
	assert(nwk.aps.header_len == 2 && nwk.aps.payload_len == 2);
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "aps=cmd") != NULL);
	assert(strstr(text, "acmd=0x01") != NULL);

	/* Secured APS command: the octet after the 2-byte APS header is the
	 * auxiliary security header, not a command id. */
	const uint8_t aps_sec_cmd_nwk[13] = {
		0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x5d,
		0x21, 0x51, 0x30, 0x00, 0x10,
	};
	assert(zb_nwk_parse(aps_sec_cmd_nwk, sizeof(aps_sec_cmd_nwk), &nwk));
	assert(nwk.aps_valid);
	assert(nwk.aps.type == 1 && nwk.aps.security);
	assert(nwk.aps.counter == 0x51 && !nwk.aps.has_cmd);
	assert(nwk.aps.header_len == 2 && nwk.aps.payload_len == 3);
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "aps=cmd") != NULL);
	assert(strstr(text, "apssec=1") != NULL);
	assert(strstr(text, "acmd=") == NULL);
}

static void test_nwk_r23_commissioning_commands(void)
{
	/* NWK commissioning-request (0x0e): header, cmd id, comm_type,
	 * capability, then Fragmentation Parameters TLV 71. */
	const uint8_t req[] = {
		0x09, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x80,
		0x0e, 0x00, 0xc0,
		0x47, 0x04, 0x34, 0x12, 0x01, 0x80, 0x00,
	};
	struct zb_nwk_info nwk;
	assert(zb_nwk_parse(req, sizeof(req), &nwk));
	assert(nwk.type == 1 && nwk.has_cmd && nwk.cmd_id == 0x0e);
	assert(nwk.payload_len == 10u);
	char text[384];
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "ncmd=commissioning-request") != NULL);

	struct zb_nwk_comm_req creq;
	assert(zb_nwk_parse_comm_req(req + 9, sizeof(req) - 9u, &creq));
	assert(creq.comm_type == 0u && creq.capability == 0xc0u);
	assert(creq.tlvs_len == 7u);
	unsigned pos = 0;
	struct zb_tlv tlv;
	assert(zb_tlv_next(creq.tlvs, creq.tlvs_len, &pos, &tlv));
	assert(tlv.tag == 71u && tlv.len == 5u);

	/* NWK commissioning-response (0x0f) with assigned address + status. */
	const uint8_t rsp[] = {
		0x09, 0x00, 0x34, 0x12, 0x00, 0x00, 0x01, 0x81,
		0x0f, 0x34, 0x12, 0x00,
	};
	assert(zb_nwk_parse(rsp, sizeof(rsp), &nwk));
	assert(nwk.type == 1 && nwk.has_cmd && nwk.cmd_id == 0x0f);
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "ncmd=commissioning-response") != NULL);
	struct zb_nwk_comm_rsp crsp;
	assert(zb_nwk_parse_comm_rsp(rsp + 9, sizeof(rsp) - 9u, &crsp));
	assert(crsp.nwk_addr == 0x1234u && crsp.status == 0u);
	assert(!zb_nwk_parse_comm_rsp(rsp + 9, 2u, &crsp));

	assert(strcmp(zb_nwk_cmd_name(0x0d), "link-power-delta") == 0);
	assert(strcmp(zb_nwk_cmd_name(0x0e), "commissioning-request") == 0);
	assert(strcmp(zb_nwk_cmd_name(0x0f), "commissioning-response") == 0);
	assert(strcmp(zb_zdo_cluster_name(0x0045), "sec-key-update-req") == 0);
	assert(strcmp(zb_zdo_cluster_name(0x0047), "sec-challenge-req") == 0);
	assert(strcmp(zb_zdo_cluster_name(0x8045), "sec-key-update-rsp") == 0);
	assert(strcmp(zb_zdo_cluster_name(0x8047), "sec-challenge-rsp") == 0);
	assert(strcmp(zb_zdo_cluster_name(0x0004), "simple-desc-req") == 0);
	assert(strcmp(zb_zdo_cluster_name(0x8005), "active-ep-rsp") == 0);
}

static void test_aps_extended_header(void)
{
	/* APS data frame with Extended Header bit set, fragmentation subfield
	 * present (R23.2 §2.2.5.1.8): frag type 1, block number 5. */
	const uint8_t frag_nwk[] = {
		0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x5d,
		0x80, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x55,
		0x01, 0x05, 0xaa,
	};
	struct zb_nwk_info nwk;
	assert(zb_nwk_parse(frag_nwk, sizeof(frag_nwk), &nwk));
	assert(nwk.aps_valid);
	assert(nwk.aps.type == 0 && nwk.aps.ext_header);
	assert(nwk.aps.has_ext_fc && nwk.aps.ext_fc == 0x01);
	assert(nwk.aps.frag_type == 1 && nwk.aps.has_block_num &&
	       nwk.aps.block_num == 5);
	assert(!nwk.aps.has_ack_bitfield);
	assert(nwk.aps.header_len == 10u && nwk.aps.payload_len == 1u);
	char text[384];
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "frag=1") != NULL);
	assert(strstr(text, "blk=5") != NULL);

	/* APS ACK with ack_format=1 and extended header carrying the ACK
	 * bitfield (R23.2 §2.2.5.2.3). */
	const uint8_t ack_nwk[] = {
		0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x1e, 0x5e,
		0x92, 0x55, 0x01, 0x07, 0x03,
	};
	assert(zb_nwk_parse(ack_nwk, sizeof(ack_nwk), &nwk));
	assert(nwk.aps_valid && nwk.aps.type == 2 && nwk.aps.ack_format);
	assert(nwk.aps.ext_header && nwk.aps.has_counter && nwk.aps.counter == 0x55);
	assert(nwk.aps.has_ext_fc && nwk.aps.frag_type == 1);
	assert(nwk.aps.has_block_num && nwk.aps.block_num == 7);
	assert(nwk.aps.has_ack_bitfield && nwk.aps.ack_bitfield == 0x03);
	assert(nwk.aps.header_len == 5u && nwk.aps.payload_len == 0u);
	zb_nwk_describe(&nwk, text, sizeof(text));
	assert(strstr(text, "frag=1") != NULL);
	assert(strstr(text, "blk=7") != NULL);
	assert(strstr(text, "ackbits=0x03") != NULL);
}

static void test_truncated(void)
{
	struct zb_nwk_info nwk;
	const uint8_t short_nwk[7] = { 0 };
	assert(!zb_nwk_parse(short_nwk, sizeof(short_nwk), &nwk));
	/* Destination IEEE bit set but only the 8-byte base header present. */
	const uint8_t short_ieee[9] = { 0x08, 0x08, 0, 0, 0, 0, 1, 2, 3 };
	assert(!zb_nwk_parse(short_ieee, sizeof(short_ieee), &nwk));
	/* Source route count says 4 relays but only one byte remains. */
	const uint8_t short_route[11] = {
		0x08, 0x04, 0, 0, 0, 0, 1, 2, 4, 0, 0,
	};
	assert(!zb_nwk_parse(short_route, sizeof(short_route), &nwk));
	struct zb_aps_info aps;
	const uint8_t short_aps[2] = { 0x00, 0x01 };
	assert(!zb_aps_parse(short_aps, sizeof(short_aps), &aps));
}

int main(void)
{
	test_mac_data_with_nwk_aps();
	test_nwk_command();
	test_nwk_optional_fields();
	test_nwk_security_and_aps_variants();
	test_nwk_r23_commissioning_commands();
	test_aps_extended_header();
	test_truncated();
	printf("test_zb_nwk: ok\n");
	return 0;
}
