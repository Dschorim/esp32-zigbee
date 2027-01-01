#!/usr/bin/env python3
"""Tests for the pure-Python Zigbee crypto helpers."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import zigbee_active as za  # noqa: E402
import zigbee_crypto as zc  # noqa: E402


class ZigbeeCryptoTest(unittest.TestCase):
    def test_aes128_fips197(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(
            zc.AES128(key).encrypt_block(pt).hex(),
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        )

    def test_aes_mmo_and_keyed_hash(self):
        msg = bytes(range(0xC0, 0xD0))
        self.assertEqual(zc.aes_mmo(msg[:1]).hex(), "ae3a102a28d43ee0d4a09e22788b206c")
        self.assertEqual(zc.aes_mmo(msg).hex(), "a7977e88bc0b61e8210827109a228f2d")
        key = bytes(range(0x40, 0x50))
        self.assertEqual(
            zc.keyed_hash(key, b"\xc0").hex(),
            "4512807bf94cb3400f0e2c25fb76e999",
        )

    def test_key_hierarchy(self):
        link = bytes.fromhex("66b6900981e1ee3ca4206b6b861c02bb")
        self.assertEqual(
            zc.derive_key(link, 0x00).hex(),
            "3c6cca8977eb189efd1614c3e7f75989",
        )
        self.assertEqual(
            zc.derive_key(link, 0x02).hex(),
            "1177a0ee2600d0020dba82d7049f53bc",
        )
        self.assertEqual(
            zc.derive_key(zc.DEFAULT_TC_LINK_KEY, 0x00).hex(),
            "4bab0f173e1434a2d572e1c1ef478782",
        )

    def test_nwk_encrypt_decrypt_lulu_vector(self):
        key = bytes.fromhex("ad8ebbc4f96ae7000506d3fcd1627fb8")
        header = bytes.fromhex("480200008a5c1e5d")
        payload = bytes.fromhex("000112000401016218c30a5500210100")
        out = zc.nwk_encrypt(key, header, payload, 5, 1, 0xE1, 0x00158D0001E83C01)
        self.assertEqual(
            out.hex(),
            "480200008a5c1e5d"
            "28e1000000013ce801008d150001"
            "ea59de1f960eea8aee185a1189309641"
            "4e05a243",
        )
        plain, aux = zc.nwk_decrypt(key, out, len(header), 5)
        self.assertEqual(plain, payload)
        self.assertEqual(aux["source_ext"], 0x00158D0001E83C01)
        self.assertEqual(aux["frame_counter"], 0xE1)
        self.assertEqual(aux["key_seq"], 1)
        with self.assertRaises(ValueError):
            zc.nwk_decrypt(key, out, len(header), 7)

    def test_aps_transport_key_vector(self):
        key = zc.DEFAULT_TC_LINK_KEY
        coord_ext = 0x00124B0001A2B3C4
        aps = bytes.fromhex("2142")
        payload = bytes.fromhex("050100112233445566778899aabbccddeeff03000000")
        out = zc.aps_encrypt(key, aps, payload, 5, 2, False, 0, 0x10, coord_ext)
        self.assertEqual(
            out.hex(),
            "2142"
            "1010000000"
            "0ad836e39b4cd9bd77240d70c733ff82bef00f7b5864cbba98e6",
        )
        plain, aux = zc.aps_decrypt(key, out, 2, aps[0], 5, coord_ext)
        self.assertEqual(plain, payload)
        self.assertEqual(aux["key_id"], 2)
        self.assertEqual(aux["header_len"], 5)
        with self.assertRaises(ValueError):
            zc.aps_decrypt(key, out, 2, aps[0], 7, coord_ext)

    def test_aps_transport_key_real_ember_frame(self):
        # Real Ember NCP Transport Key frame from rounddance-commission docs:
        # MAC (9) || NWK unsecured (8) || APS header (2) || aux (13) ||
        # ciphertext (35) || MIC-32 (4).
        frame = bytes.fromhex(
            "61885a01c602000000"
            "0800020000001e21"
            "2151"
            "3000100000687f86feff62f2a0"
            "949afa9e00c9959d837c81fbda96097f"
            "4529d7f055fb7b4bf3559f03942e7a86"
            "c5e844d747b0c4"
        )
        self.assertEqual(len(frame), 71)
        aps = frame[17:]
        plain, aux = zc.aps_decrypt(
            zc.DEFAULT_TC_LINK_KEY, aps, 2, 0x21, 5
        )
        self.assertEqual(
            plain.hex(),
            "0501"
            "101112131415161718191a1b1c1d1e1f"
            "00"
            "6d4911feff138d34"
            "687f86feff62f2a0",
        )
        self.assertEqual(aux["security_control"], 0x30)
        self.assertEqual(aux["security_level"], 0)
        self.assertEqual(aux["key_id"], 2)
        self.assertTrue(aux["extended_nonce"])
        self.assertEqual(aux["frame_counter"], 0x1000)
        self.assertEqual(aux["source_ext"], 0xA0F262FFFE867F68)
        self.assertEqual(aux["header_len"], 13)
        with self.assertRaises(ValueError):
            zc.aps_decrypt(zc.DEFAULT_TC_LINK_KEY, aps, 2, 0x21, 7)

    def test_transport_key_from_psdu(self):
        frame = bytes.fromhex(
            "61885a01c602000000"
            "0800020000001e21"
            "2151"
            "3000100000687f86feff62f2a0"
            "949afa9e00c9959d837c81fbda96097f"
            "4529d7f055fb7b4bf3559f03942e7a86"
            "c5e844d747b0c4"
        )
        psdu = zc.append_fcs(frame).hex()
        tk = za.decrypt_transport_key_from_psdu(psdu, zc.DEFAULT_TC_LINK_KEY)
        self.assertIsNotNone(tk)
        self.assertEqual(tk["key_type"], 1)
        self.assertEqual(tk["key"].hex(), "101112131415161718191a1b1c1d1e1f")
        self.assertEqual(tk["seq"], 0)
        self.assertEqual(tk["dst_ext"], 0x348D13FFFE11496D)
        self.assertEqual(tk["src_ext"], 0xA0F262FFFE867F68)
        line = f"ZBFRAME type=data psdu={psdu}"
        self.assertIsNotNone(
            za.transport_key_from_line(line, zc.DEFAULT_TC_LINK_KEY, 0x348D13FFFE11496D)
        )
        # A key addressed to another device is filtered out.
        self.assertIsNone(
            za.transport_key_from_line(line, zc.DEFAULT_TC_LINK_KEY, 0x1122334455667788)
        )

    def test_key_update_helpers(self):
        new_key = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        ext = 0x348D13FFFE11496D
        # Verify Key hash is the keyed hash of the new key with domain 0x03.
        self.assertEqual(za.verify_key_hash(new_key), zc.derive_key(new_key, 0x03))
        req = za.build_request_key_payload(0x04)
        self.assertEqual(req, b"\x08\x04")
        req_app = za.build_request_key_payload(0x02, 0x0807060504030201)
        self.assertEqual(len(req_app), 10)
        self.assertEqual(req_app[:2], b"\x08\x02")
        self.assertEqual(int.from_bytes(req_app[2:10], "little"),
                         0x0807060504030201)
        ver = za.build_verify_key_payload(0x04, ext, new_key)
        self.assertEqual(len(ver), 26)
        self.assertEqual(ver[:2], b"\x0f\x04")
        self.assertEqual(int.from_bytes(ver[2:10], "little"), ext)
        self.assertEqual(ver[10:], zc.derive_key(new_key, 0x03))
        conf = za.build_confirm_key_payload(0x00, 0x04, ext)
        self.assertEqual(len(conf), 11)
        self.assertEqual(conf[:3], b"\x10\x00\x04")
        self.assertEqual(int.from_bytes(conf[3:11], "little"), ext)

        parsed = za.parse_aps_command_payload(ver)
        self.assertEqual(parsed["cmd"], "verify-key")
        self.assertEqual(parsed["key_type"], 0x04)
        self.assertEqual(parsed["source_ext"], ext)
        self.assertEqual(parsed["hash"], zc.derive_key(new_key, 0x03))
        parsed = za.parse_aps_command_payload(conf)
        self.assertEqual(parsed["cmd"], "confirm-key")
        self.assertEqual(parsed["status"], 0)
        self.assertEqual(parsed["dest_ext"], ext)
        parsed = za.parse_aps_command_payload(req)
        self.assertEqual(parsed, {"cmd_id": 0x08, "cmd": "request-key",
                                  "key_type": 0x04, "partner_ext": None})

    def test_transport_key_payload_layouts(self):
        key = bytes(range(16))
        dst = 0x0102030405060708
        src = 0x1112131415161718
        # Network key: type || key || seq || dst || src.
        net = (bytes([0x01]) + key + bytes([0x2a]) +
               dst.to_bytes(8, "little") + src.to_bytes(8, "little"))
        self.assertEqual(len(net), 34)
        tk = za.parse_transport_key_payload(net)
        self.assertEqual(tk["key_type"], 0x01)
        self.assertEqual(tk["seq"], 0x2a)
        self.assertEqual(tk["dst_ext"], dst)
        self.assertEqual(tk["src_ext"], src)
        # Trust Center link key: type || key || dst || src (no sequence).
        tc = (bytes([0x04]) + key + dst.to_bytes(8, "little") +
              src.to_bytes(8, "little"))
        self.assertEqual(len(tc), 33)
        tk = za.parse_transport_key_payload(tc)
        self.assertEqual(tk["key_type"], 0x04)
        self.assertIsNone(tk["seq"])
        self.assertEqual(tk["dst_ext"], dst)
        self.assertEqual(tk["src_ext"], src)
        self.assertIsNone(za.parse_transport_key_payload(tc[:-1]))
        # Application link key: type || key || partner || initiator flag.
        app = (bytes([0x03]) + key + dst.to_bytes(8, "little") + b"\x01")
        self.assertEqual(len(app), 26)
        tk = za.parse_transport_key_payload(app)
        self.assertEqual(tk["key_type"], 0x03)
        self.assertIsNone(tk["seq"])
        self.assertEqual(tk["partner_ext"], dst)
        self.assertEqual(tk["initiator"], 1)
        self.assertIsNone(za.parse_transport_key_payload(app[:-1]))

    def test_ccm_auth_only_levels(self):
        key = bytes(range(16))
        nonce = bytes(range(13))
        aad = b"\x01\x02\x03\x04"
        payload = b"\xaa\xbb\xcc"
        for level in (1, 2, 3, 5, 6, 7):
            cipher, mic = zc.ccm_encrypt(key, nonce, level, aad, payload)
            plain = zc.ccm_decrypt(key, nonce, level, aad, cipher, mic)
            self.assertEqual(plain, payload)
            self.assertEqual(len(mic), zc.mic_len(level))
            if level < 4:
                self.assertEqual(cipher, payload)

    def test_fcs(self):
        # ACK frame from a real capture: 02 00 9b e2 9f (FCS last two bytes).
        body = bytes.fromhex("02009b")
        self.assertEqual(zc.crc16(body), 0x9FE2)
        self.assertEqual(zc.append_fcs(body).hex(), "02009be29f")

    def test_r23_tlv_codec(self):
        # Global TLV 71 (Fragmentation Parameters) and Global TLV 65
        # (Supported Key Negotiation Methods).
        frag = zc.tlv_frag_params(0x1234, 0x01, 128)
        self.assertEqual(frag.hex(), "47043412018000")
        (tag, val), = zc.decode_tlvs(frag)
        self.assertEqual(tag, zc.TLV_FRAG_PARAMS)
        fp = zc.parse_tlv_frag_params(val)
        self.assertEqual(fp["node_id"], 0x1234)
        self.assertTrue(fp["frag_supported"])
        self.assertEqual(fp["max_incoming"], 128)

        # Table I-3 minimum is two bytes for TLV 65/71, so compact 2-byte
        # forms decode while full 10-byte form carries the source EUI-64.
        short_skn = zc.tlv_supported_key_neg(0x06, 0x0E)
        self.assertEqual(short_skn.hex(), "4101060e")
        val = zc.decode_tlvs(short_skn)[0][1]
        skn = zc.parse_tlv_supported_key_neg(val)
        self.assertEqual(skn["proto_mask"], 0x06)
        self.assertEqual(skn["secret_mask"], 0x0E)
        self.assertIsNone(skn["source_eui64"])
        full_skn = zc.tlv_supported_key_neg(0x06, 0x0E, 0x348D13FFFE11496D)
        parsed = zc.parse_tlv_supported_key_neg(zc.decode_tlvs(full_skn)[0][1])
        self.assertEqual(parsed["source_eui64"], 0x348D13FFFE11496D)

        # Local TLV 0 Selected Key Negotiation Method.
        selected = zc.tlv_selected_key_neg(2, 1, 0x348D13FFFE11496D)
        self.assertEqual(selected.hex(), "000902016d4911feff138d34")
        sel = zc.parse_tlv_selected_key_neg(zc.decode_tlvs(selected)[0][1])
        self.assertEqual(sel["protocol"], zc.KEY_NEG_PROTO_SPEKE_SHA256)
        self.assertEqual(sel["secret"], zc.PSK_INSTALL_CODE)
        self.assertEqual(sel["sender_eui64"], 0x348D13FFFE11496D)

        # TLV 66 (PAN ID Conflict) requires four bytes on decode.
        self.assertEqual(
            zc.decode_tlvs(zc.encode_tlv(zc.TLV_PAN_CONFLICT, b"\x01\x02\x03\x04")),
            [(zc.TLV_PAN_CONFLICT, b"\x01\x02\x03\x04")],
        )
        with self.assertRaises(ValueError):
            zc.decode_tlvs(zc.encode_tlv(zc.TLV_PAN_CONFLICT, b"\x01\x02"))
        with self.assertRaises(ValueError):
            zc.decode_tlvs(zc.encode_tlv(zc.TLV_SUPPORTED_KEY_NEG, b"\x01"))

        # Joiner Encapsulation TLV 72 wraps the inner joiner TLVs.
        encap = zc.tlv_joiner_encap(frag + full_skn)
        tag, inner = zc.decode_tlvs(encap)[0]
        self.assertEqual(tag, zc.TLV_JOINER_ENCAP)
        self.assertEqual([t for t, _ in zc.decode_tlvs(inner, in_encap=True)],
                         [zc.TLV_FRAG_PARAMS, zc.TLV_SUPPORTED_KEY_NEG])
        with self.assertRaises(ValueError):
            zc.decode_tlvs(zc.tlv_joiner_encap(zc.tlv_joiner_encap(b"\x01")))
        dup = zc.encode_tlv(zc.TLV_ROUTER_INFO, b"\x01\x02") * 2
        with self.assertRaises(ValueError):
            zc.decode_tlvs(dup)
        self.assertEqual(len(zc.decode_tlvs(dup, allow_duplicates=True)), 2)
        mfg_dup = zc.encode_tlv(zc.TLV_MFG_SPECIFIC, b"\x01\x02") * 2
        self.assertEqual(len(zc.decode_tlvs(mfg_dup)), 2)

    def test_install_code_and_speke_dlk(self):
        code = bytes.fromhex("83FED3407A939723A5C639B26916D505")
        expected_key = bytes.fromhex("66B6900981E1EE3CA4206B6B861C02BB")
        full = zc.append_install_code_crc(code)
        self.assertEqual(full.hex(), "83fed3407a939723a5c639b26916d505c3b5")
        self.assertTrue(zc.validate_install_code(full))
        self.assertFalse(zc.validate_install_code(full[:-1] + b"\x00"))
        # Both raw 16-byte and CRC-appended install codes derive the BDB 3.1
        # §6.11 preconfigured link key.
        self.assertEqual(zc.install_code_to_link_key(full), expected_key)
        self.assertEqual(zc.install_code_to_link_key(code), expected_key)

        # RFC 7748 X25519 vector used by the Core R23.2 SPEKE construction.
        scalar = bytes.fromhex(
            "a546e36bf0527c9d3b16154b82465edd"
            "62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex(
            "e6db6867583030db3594c1a424b15f7c"
            "726624ec26b3353b10a903a6d0ab1c4c")
        self.assertEqual(
            zc.x25519_scalarmult(scalar, u).hex(),
            "c3da55379de9c6908e94ea4df28d084f"
            "32eccf03491c71f754b4075577a28552",
        )

        priv_a = bytes(range(32))
        priv_b = bytes(range(32, 64))
        proto = zc.KEY_NEG_PROTO_SPEKE_SHA256
        psk = zc.WELL_KNOWN_PSK
        self.assertEqual(
            zc.speke_generator(psk, proto).hex(),
            "09e8b790396f5bc0994be44fa73cae1a"
            "4bfedc7a712f7b32864b45bf86f9f178",
        )
        _, pub_a = zc.speke_generate_keypair(psk, proto, priv_a)
        _, pub_b = zc.speke_generate_keypair(psk, proto, priv_b)
        self.assertEqual(
            pub_a.hex(),
            "cf0bf1f422cbfac8c3205e617cb72712"
            "7c7f6a923caf68b4132135f9543be948",
        )
        eui_a = 0x348D13FFFE11496D
        eui_b = 0x00124B0000000001
        dlk_a = zc.speke_derive_link_key(
            priv_a, pub_b, eui_a, eui_b, psk, proto, own_public=pub_a)
        dlk_b = zc.speke_derive_link_key(
            priv_b, pub_a, eui_b, eui_a, psk, proto, own_public=pub_b)
        self.assertEqual(dlk_a, dlk_b)
        self.assertEqual(dlk_a.hex(), "2b9067a9322b9c249c1a32d4ae10fc20")
        # Different PSK material yields a different DLK.
        other = zc.speke_derive_link_key(
            priv_a, pub_b, eui_a, eui_b, expected_key, proto, own_public=pub_a)
        self.assertNotEqual(other, dlk_a)

    def test_aps_challenge_relay_and_ext_header(self):
        link = bytes.fromhex("66b6900981e1ee3ca4206b6b861c02bb")
        responder = 0x348D13FFFE11496D
        challenge = b"12345678"
        mic = zc.aps_challenge_mic(link, responder, challenge, 0x1234, 0x5678)
        self.assertEqual(mic.hex(), "8459f05054d5ba80")
        self.assertTrue(zc.aps_challenge_verify(
            link, responder, challenge, 0x1234, 0x5678, mic))
        self.assertFalse(zc.aps_challenge_verify(
            link, responder, challenge, 0x1234, 0x5679, mic))
        self.assertEqual(
            zc.aps_challenge_key(link, 0x01020304).hex(),
            bytes([link[0] ^ 0x04, *link[1:4], link[4] ^ 0x03, *link[5:8],
                   link[8] ^ 0x02, *link[9:12], link[12] ^ 0x01,
                   *link[13:16]]).hex(),
        )

        rsp = zc.build_challenge_rsp_payload(
            0x55, responder, challenge, 0x1234, 0x5678, link)
        self.assertEqual(rsp[:2], b"\x55\x00")
        parsed = zc.parse_challenge_rsp_payload(rsp)
        self.assertEqual(parsed["tsn"], 0x55)
        self.assertEqual(parsed["status"], 0)
        self.assertEqual(parsed["aps_fc"], 0x1234)
        self.assertEqual(parsed["challenge_fc"], 0x5678)
        self.assertEqual(parsed["mic"], mic)
        # Figure 2-90 variant omits the status byte.
        rsp_no_status = zc.build_challenge_rsp_payload(
            0x55, responder, challenge, 0x1234, 0x5678, link,
            include_status=False)
        parsed = zc.parse_challenge_rsp_payload(rsp_no_status)
        self.assertEqual(parsed["status"], 0)
        self.assertEqual(parsed["mic"], mic)

        inner = bytes.fromhex("01210002")
        relay = zc.build_aps_relay_downstream(5, responder, inner)
        self.assertEqual(relay[:3], bytes([0x01, 0x05, 0x11]))
        self.assertEqual(relay[3:], zc.tlv_relay_message(responder, inner))
        parsed = zc.parse_aps_relay(0x11, relay[3:])
        self.assertEqual(parsed["direction"], "downstream")
        self.assertEqual(parsed["eui64"], responder)
        self.assertEqual(parsed["inner_aps"], inner)
        upstream = zc.build_aps_relay_upstream(
            6, responder, inner, ack_req=True)
        self.assertEqual(upstream[:3], bytes([0x41, 0x06, 0x12]))
        parsed = zc.parse_aps_relay(0x12, upstream[3:])
        self.assertEqual(parsed["direction"], "upstream")
        self.assertEqual(parsed["inner_aps"], inner)

        # APS Extended Header fragmentation field and block number.
        ext = zc.build_aps_ext_header(frag_type=1, block_num=5)
        self.assertEqual(ext, b"\x01\x05")
        parsed, consumed = zc.parse_aps_ext_header(ext)
        self.assertEqual(consumed, 2)
        self.assertEqual(parsed["frag"], 1)
        self.assertEqual(parsed["block_num"], 5)
        ext_ack = zc.build_aps_ext_header(
            frag_type=2, block_num=7, ack_bitfield=0x03)
        parsed, consumed = zc.parse_aps_ext_header(ext_ack, is_ack=True)
        self.assertEqual(consumed, 3)
        self.assertEqual(parsed["frag"], 2)
        self.assertEqual(parsed["block_num"], 7)
        self.assertEqual(parsed["ack_bitfield"], 0x03)
        with self.assertRaises(ValueError):
            zc.build_aps_ext_header(frag_type=1)

    def test_aps_verified_frame_counter(self):
        key = bytes(range(16))
        ext = 0x348D13FFFE11496D
        header = b"\x21\x42"
        payload = b"zigbee4.0"
        out = zc.sec_protect(
            key, header, payload, 5, 0, True, 0, 0x2A, ext,
            verified_frame_counter=True)
        plain, aux = zc.sec_unprotect(key, out, len(header), 5, ext)
        self.assertEqual(plain, payload)
        self.assertTrue(aux["verified_frame_counter"])
        self.assertEqual(aux["frame_counter"], 0x2A)
        aps = zc.aps_encrypt(
            key, header, payload, 5, 0, True, 0, 0x2B, ext,
            verified_frame_counter=True)
        plain, aux = zc.aps_decrypt(key, aps, 2, header[0], 5, ext)
        self.assertEqual(plain, payload)
        self.assertTrue(aux["verified_frame_counter"])
        self.assertEqual(aux["frame_counter"], 0x2B)

    def test_key_negotiation_selection(self):
        proto, secret = zc.select_key_negotiation_method(
            zc.KEY_NEG_MASK_SPEKE_MMO | zc.KEY_NEG_MASK_SPEKE_SHA256,
            zc.PSK_MASK_INSTALL_CODE | zc.PSK_MASK_PASSCODE,
            zc.KEY_NEG_MASK_SPEKE_MMO | zc.KEY_NEG_MASK_SPEKE_SHA256,
            zc.PSK_MASK_INSTALL_CODE | zc.PSK_MASK_PASSCODE,
        )
        self.assertEqual(proto, zc.KEY_NEG_PROTO_SPEKE_SHA256)
        self.assertEqual(secret, zc.PSK_INSTALL_CODE)
        # Forcing SPEKE-MMO selects the other supported protocol.
        proto, secret = zc.select_key_negotiation_method(
            0x06, 0x02, 0x06, 0x02, prefer_proto=zc.KEY_NEG_PROTO_SPEKE_MMO)
        self.assertEqual(proto, zc.KEY_NEG_PROTO_SPEKE_MMO)
        self.assertEqual(secret, zc.PSK_INSTALL_CODE)
        # Anonymous DLK is rejected unless explicitly allowed.
        self.assertEqual(
            zc.select_key_negotiation_method(0x06, 0x00, 0x06, 0x00),
            (None, None))
        proto, secret = zc.select_key_negotiation_method(
            0x06, 0x00, 0x06, 0x00, allow_anonymous=True)
        self.assertEqual(proto, zc.KEY_NEG_PROTO_SPEKE_SHA256)
        self.assertEqual(secret, zc.PSK_ANONYMOUS)
        # Only static TCLK mutually supported falls back to Zigbee 3.0.
        self.assertEqual(
            zc.select_key_negotiation_method(0x01, 0x00, 0x01, 0x00),
            (zc.KEY_NEG_PROTO_STATIC, zc.PSK_ANONYMOUS))

    def test_beacon_and_nwk_commissioning(self):
        ext_pan = 0x00124B0000000001
        appendix = (zc.tlv_router_info(0x05) +
                    zc.tlv_supported_key_neg(0x06, 0x0E, ext_pan))
        beacon = zc.build_beacon_frame(
            0x20, 0x1A2B, 0x0000, ext_pan, protocol_version=2,
            stack_profile=2, appendix_tlvs=appendix)
        mac = za.parse_mac_psdu(zc.append_fcs(beacon))
        info = zc.parse_beacon_payload(mac["payload"])
        self.assertTrue(info["r23"])
        self.assertEqual(info["protocol_version"], 2)
        self.assertEqual(info["ext_pan_id"], ext_pan)
        self.assertEqual([t for t, _ in info["appendix_tlvs"]],
                         [zc.TLV_ROUTER_INFO, zc.TLV_SUPPORTED_KEY_NEG])
        self.assertEqual(info["router_info"], 0x05)
        self.assertEqual(info["supported_key_neg"]["proto_mask"], 0x06)
        self.assertEqual(info["supported_key_neg"]["secret_mask"], 0x0E)
        legacy = zc.build_beacon_frame(0x21, 0x1A2B, 0x0000, ext_pan)
        legacy_info = zc.parse_beacon_payload(
            za.parse_mac_psdu(zc.append_fcs(legacy))["payload"])
        self.assertFalse(legacy_info["r23"])

        joiner_ext = 0x348D13FFFE11496D
        coord_ext = 0x00124B0000000001
        inner = (zc.tlv_frag_params(0x1234, 0x01, 128) +
                 zc.tlv_supported_key_neg(0x06, 0x0E))
        req = zc.build_nwk_comm_req_frame(
            0x1A2B, 0xFFFE, 0xFFFE, joiner_ext, 0xC0, 0x80, 0x7F,
            joiner_tlvs=inner)
        mac = za.parse_mac_psdu(zc.append_fcs(req))
        nwk = za.parse_nwk_header(mac["payload"])
        self.assertFalse(nwk["security"])
        parsed = zc.parse_nwk_comm_req_payload(nwk["payload"])
        self.assertEqual(parsed["comm_type"], 0)
        self.assertEqual(parsed["capability"], 0xC0)
        self.assertEqual(
            [t for t, _ in parsed["joiner_tlvs"]],
            [zc.TLV_FRAG_PARAMS, zc.TLV_SUPPORTED_KEY_NEG])

        # Encrypted request variant (after network key is known).
        net_key = bytes.fromhex("00112233445566778899aabbccddeeff")
        enc_req = zc.build_nwk_comm_req_frame(
            0x1A2B, 0x0000, 0x1234, joiner_ext, 0xC0, 0x81, 0x7E,
            joiner_tlvs=inner, dst_ext=coord_ext, net_key=net_key,
            key_seq=0, frame_counter=2)
        mac = za.parse_mac_psdu(zc.append_fcs(enc_req))
        nwk = za.parse_nwk_header(mac["payload"])
        self.assertTrue(nwk["security"])
        plain, aux = zc.nwk_decrypt(net_key, mac["payload"], nwk["header_len"], 5)
        self.assertEqual(aux["frame_counter"], 2)
        self.assertEqual(zc.parse_nwk_comm_req_payload(plain)["capability"], 0xC0)

        rsp = zc.build_nwk_comm_rsp_frame(
            0x1A2B, 0xFFFE, 0x0000, joiner_ext, coord_ext,
            0x1234, 0, 0x82, 0x7D)
        rsp_line = f"ZBFRAME type=data psdu={zc.append_fcs(rsp).hex()}"
        parsed = za.parse_nwk_comm_response_line(rsp_line, our_ext=joiner_ext)
        self.assertEqual(parsed["status"], "success")
        self.assertEqual(parsed["short_addr"], 0x1234)
        self.assertEqual(parsed["commissioning"], "nwk")

    def test_node_descriptor_zcl8_and_commissioning_payloads(self):
        nd = zc.build_node_descriptor(
            logical_type=2, stack_rev=23, frag_supported=True, primary_tc=True)
        self.assertEqual(nd.hex(), "2240803412528000012e800000")
        parsed = zc.parse_node_descriptor(nd)
        self.assertTrue(parsed["frag_supported"])
        self.assertEqual(parsed["stack_rev"], 23)
        self.assertEqual(parsed["freq_band"], 8)
        self.assertTrue(parsed["primary_tc"])
        legacy = za.build_node_descriptor(frag_supported=False)
        self.assertEqual(legacy[0], 0x02)
        self.assertFalse(zc.parse_node_descriptor(legacy)["frag_supported"])

        req_tlvs = (zc.tlv_frag_params(0x1234, 0x01, 128) +
                    zc.tlv_supported_key_neg(0x06, 0x0E,
                                             0x348D13FFFE11496D))
        req_payload = za.build_node_desc_request_payload(0x31, 0x1234, req_tlvs)
        req = za.parse_node_desc_request_payload(req_payload)
        self.assertEqual(req["tsn"], 0x31)
        self.assertEqual(req["nwk_addr"], 0x1234)
        self.assertEqual([t for t, _ in req["tlvs"]],
                         [zc.TLV_FRAG_PARAMS, zc.TLV_SUPPORTED_KEY_NEG])
        self.assertEqual(req["frag_params"]["node_id"], 0x1234)
        self.assertEqual(req["supported_key_neg"]["proto_mask"], 0x06)

        rsp_tlvs = (zc.tlv_selected_key_neg(
            zc.KEY_NEG_PROTO_SPEKE_SHA256, zc.PSK_ANONYMOUS,
            0x348D13FFFE11496D) + zc.tlv_frag_params(0x1234, 0x01, 128))
        rsp_payload = za.build_node_desc_response_payload(
            0x31, 0, 0x1234, nd, rsp_tlvs)
        rsp = za.parse_node_desc_response_payload(rsp_payload)
        self.assertEqual(rsp["status"], 0)
        self.assertEqual(rsp["nwk_addr"], 0x1234)
        self.assertEqual(rsp["node_desc"]["stack_rev"], 23)
        self.assertTrue(rsp["node_desc"]["frag_supported"])
        self.assertEqual(rsp["selected_key_neg"]["protocol"],
                         zc.KEY_NEG_PROTO_SPEKE_SHA256)
        self.assertEqual(rsp["selected_key_neg"]["secret"], zc.PSK_ANONYMOUS)

        # R23 Security Start Key Update request (0x0045) builder/parser.
        start_payload = za.build_start_key_update_req_payload(
            0x49, zc.KEY_NEG_PROTO_SPEKE_SHA256, zc.PSK_ANONYMOUS,
            0x00124B0000000001)
        start = za.parse_start_key_update_req_payload(start_payload)
        self.assertEqual(start["tsn"], 0x49)
        self.assertEqual(start["selected_key_neg"]["protocol"], 2)
        self.assertEqual(start["selected_key_neg"]["secret"], 0xFF)
        self.assertEqual(start["frag_params"]["node_id"], 0x0000)

        # Active EP and Simple Descriptor builders.
        ep_rsp = zc.build_active_ep_rsp_payload(0x33, 0x1234, [1])
        self.assertEqual(ep_rsp, bytes.fromhex("330034120101"))
        self.assertEqual(za.parse_active_ep_req_payload(b"\x33\x34\x12")["tsn"], 0x33)
        sd_payload = zc.build_simple_desc_rsp_payload(
            0x34, 0x1234, 1, zc.ZCL_PROFILE_HA, zc.ZCL_DEVICE_ON_OFF_LIGHT,
            [zc.ZCL_CLUSTER_BASIC, zc.ZCL_CLUSTER_IDENTIFY,
             zc.ZCL_CLUSTER_ONOFF])
        self.assertEqual(sd_payload[:5], bytes.fromhex("340034120e"))
        sd = za.parse_simple_desc_req_payload(b"\x34\x34\x12\x01")
        self.assertEqual(sd["tsn"], 0x34)
        self.assertEqual(sd["nwk_addr"], 0x1234)
        self.assertEqual(sd["endpoint"], 1)

        # ZCL 8 Basic cluster Read Attributes response reports ZCLVersion 8
        # and On/Off commands update device state.
        read_req = zc.build_zcl_read_attr_req(0x41, [0x0000, 0x0005])
        dev = {"stack_rev": 23, "power_source": 1, "zcl_version": 0}
        rsp = za.handle_zcl_request(
            zc.ZCL_CLUSTER_BASIC, read_req, dev)
        self.assertEqual(dev["zcl_version"], zc.ZCL_VERSION_8)
        self.assertIsNotNone(rsp)
        zcl = zc.parse_zcl_frame(rsp)
        self.assertEqual(zcl["cmd_id"], zc.ZCL_CMD_READ_ATTR_RSP)
        self.assertEqual(zcl["seq"], 0x41)
        # First record: attr 0x0000, success, uint8, value 8.
        self.assertEqual(zcl["payload"][:5], bytes.fromhex("0000002008"))
        self.assertIn(b"ESP32C3-ZB4", zcl["payload"])

        off_req = zc.build_zcl_frame(
            0x00, 0x42, cluster_specific=True, disable_default_rsp=False)
        on_req = zc.build_zcl_frame(
            0x01, 0x43, cluster_specific=True, disable_default_rsp=True)
        toggle_req = zc.build_zcl_frame(
            0x02, 0x44, cluster_specific=True, disable_default_rsp=True)
        dev["on_off"] = False
        default_rsp = za.handle_zcl_request(zc.ZCL_CLUSTER_ONOFF, off_req, dev)
        self.assertFalse(dev["on_off"])
        self.assertEqual(zc.parse_zcl_frame(default_rsp)["cmd_id"],
                         zc.ZCL_CMD_DEFAULT_RSP)
        self.assertIsNone(za.handle_zcl_request(zc.ZCL_CLUSTER_ONOFF, on_req, dev))
        self.assertTrue(dev["on_off"])
        self.assertIsNone(za.handle_zcl_request(
            zc.ZCL_CLUSTER_ONOFF, toggle_req, dev))
        self.assertFalse(dev["on_off"])

        # Unsupported attribute status in Read Attributes response.
        bad_req = zc.build_zcl_read_attr_req(0x45, [0x1234])
        bad_rsp = za.handle_zcl_request(zc.ZCL_CLUSTER_BASIC, bad_req, dev)
        self.assertEqual(zc.parse_zcl_frame(bad_rsp)["payload"],
                         bytes.fromhex("341286"))

    def test_zdo_bind_power_and_zcl_reporting_codecs(self):
        # Group-addressed Bind_req (dst_mode=0x01) + IEEE Bind_req (dst_mode=0x03).
        grp_bind = (
            bytes([0x11]) + (0x348D13FFFE112233).to_bytes(8, "little") +
            bytes([0x01]) + (0x0006).to_bytes(2, "little") +
            bytes([0x01]) + (0x4455).to_bytes(2, "little")
        )
        gb = zc.parse_bind_req_payload(grp_bind)
        self.assertEqual(gb["dst_mode"], 0x01)
        self.assertEqual(gb["dst_group"], 0x4455)
        self.assertEqual(zc.build_bind_rsp_payload(0x11, 0x00), b"\x11\x00")
        self.assertEqual(
            zc.build_power_desc_rsp_payload(0x03, 0x1234, 0xC121),
            bytes.fromhex("0300341221c1"),
        )

        # Multi-record Configure Reporting request (uint8 + timeout direction=1).
        cfg_body = (
            b"\x00\x20\x00\x20" + (60).to_bytes(2, "little") +
            (3600).to_bytes(2, "little") + b"\x01" +
            b"\x01\x21\x00" + (7200).to_bytes(2, "little")
        )
        cfgs = zc.parse_zcl_config_report_req(cfg_body)
        self.assertEqual(len(cfgs), 2)
        self.assertEqual(cfgs[0]["reportable_change"], 1)
        self.assertEqual(cfgs[1]["direction"], 1)
        self.assertEqual(cfgs[1]["timeout"], 7200)

        # Per-record Configure Reporting failure response.
        fail_rsp = zc.parse_zcl_frame(
            zc.build_zcl_config_report_rsp(
                0x51,
                failed_records=[(zc.ZCL_STATUS_UNSUPPORTED_ATTR, 0x00, 0x9999)],
            )
        )
        self.assertEqual(fail_rsp["payload"], bytes.fromhex("86009999"))


if __name__ == "__main__":
    unittest.main()
