#!/usr/bin/env python3
"""Pure-Python AES-128, AES-MMO, Zigbee CCM*, R23 TLV, Curve25519 SPEKE DLK,
install codes, and APS Frame Counter Challenge security helpers.

Used by the host active/join/coordinator tools so they do not depend on
third-party cryptography packages.  Matches firmware/main/zb_aes.c, zb_ccm.c
and zb_sec.c (Zigbee Core R23.2 specification Annex A / C.5 / C.6 / C.7 / I / J
and BDB 3.1).

SPDX-License-Identifier: GPL-3.0-or-later
"""

import hashlib
import hmac
import os

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)
RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(x):
    return ((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF


class AES128:
    """AES-128 block encryption (FIPS-197)."""

    def __init__(self, key):
        key = bytes(key)
        if len(key) != 16:
            raise ValueError("AES-128 key must be 16 bytes")
        rk = bytearray(key)
        for i in range(4, 44):
            t = bytearray(rk[(i - 1) * 4:(i - 1) * 4 + 4])
            if i % 4 == 0:
                tmp = t[0]
                t[0] = SBOX[t[1]] ^ RCON[i // 4]
                t[1] = SBOX[t[2]]
                t[2] = SBOX[t[3]]
                t[3] = SBOX[tmp]
            for j in range(4):
                rk.append(rk[(i - 4) * 4 + j] ^ t[j])
        self.rk = bytes(rk)

    def encrypt_block(self, block):
        block = bytes(block)
        if len(block) != 16:
            raise ValueError("AES block must be 16 bytes")
        s = bytearray(a ^ b for a, b in zip(block, self.rk[:16]))
        for rnd in range(1, 11):
            t = bytearray(16)
            for c in range(4):
                for r in range(4):
                    t[r + 4 * c] = SBOX[s[r + 4 * ((c + r) & 3)]]
            if rnd != 10:
                for c in range(4):
                    a0, a1, a2, a3 = t[4 * c:4 * c + 4]
                    x = a0 ^ a1 ^ a2 ^ a3
                    t[4 * c + 0] = a0 ^ x ^ _xtime(a0 ^ a1)
                    t[4 * c + 1] = a1 ^ x ^ _xtime(a1 ^ a2)
                    t[4 * c + 2] = a2 ^ x ^ _xtime(a2 ^ a3)
                    t[4 * c + 3] = a3 ^ x ^ _xtime(a3 ^ a0)
            base = 16 * rnd
            for i in range(16):
                s[i] = t[i] ^ self.rk[base + i]
        return bytes(s)


def aes_mmo(msg):
    """AES-MMO hash (Zigbee spec C.5)."""
    msg = bytes(msg)
    h = bytes(16)

    def comp(state, block):
        enc = AES128(state).encrypt_block(block)
        return bytes(a ^ b for a, b in zip(enc, block))

    nfull = len(msg) // 16
    for i in range(nfull):
        h = comp(h, msg[16 * i:16 * i + 16])
    rem = msg[16 * nfull:]
    buf = bytearray(rem)
    buf.append(0x80)
    bits = len(msg) * 8
    if len(msg) < 8192:
        if len(buf) <= 14:
            buf.extend(b"\x00" * (14 - len(buf)))
            buf.extend(bits.to_bytes(2, "big"))
            h = comp(h, bytes(buf))
        else:
            buf.extend(b"\x00" * (16 - len(buf)))
            h = comp(h, bytes(buf))
            h = comp(h, b"\x00" * 14 + bits.to_bytes(2, "big"))
    else:
        if len(buf) <= 10:
            buf.extend(b"\x00" * (10 - len(buf)))
            buf.extend(bits.to_bytes(4, "big"))
            buf.extend(b"\x00\x00")
            h = comp(h, bytes(buf))
        else:
            buf.extend(b"\x00" * (16 - len(buf)))
            h = comp(h, bytes(buf))
            h = comp(h, b"\x00" * 10 + bits.to_bytes(4, "big") + b"\x00\x00")
    return h


def keyed_hash(key, text):
    """Zigbee keyed hash: HMAC over AES-MMO with a 16-byte block."""
    key = bytes(key)
    if len(key) != 16:
        raise ValueError("keyed hash key must be 16 bytes")
    inner = aes_mmo(bytes(k ^ 0x36 for k in key) + bytes(text))
    return aes_mmo(bytes(k ^ 0x5C for k in key) + inner)


def derive_key(link_key, domain):
    """Derive a working key from a link key and one-octet domain input."""
    return keyed_hash(link_key, bytes([domain & 0xFF]))


DEFAULT_TC_LINK_KEY = bytes.fromhex("5a6967426565416c6c69616e63653039")
WELL_KNOWN_PSK = b"ZigBeeAlliance18"

# Zigbee Core R23.2 Global TLV Tags (Annex I Table I-3)
TLV_MFG_SPECIFIC = 64
TLV_SUPPORTED_KEY_NEG = 65
TLV_PAN_CONFLICT = 66
TLV_NEXT_PAN = 67
TLV_NEXT_CHANNEL = 68
TLV_SYMMETRIC_PASSPHRASE = 69
TLV_ROUTER_INFO = 70
TLV_FRAG_PARAMS = 71
TLV_JOINER_ENCAP = 72
TLV_BEACON_APPENDIX_ENCAP = 73
TLV_BDB_ENCAP = 74
TLV_CONFIG_PARAMS = 75
TLV_DEVICE_CAP_EXT = 76

# Key Negotiation Protocol Enumeration (Table 2-80) and Bitmask (Table I-4)
KEY_NEG_PROTO_STATIC = 0
KEY_NEG_PROTO_SPEKE_MMO = 1
KEY_NEG_PROTO_SPEKE_SHA256 = 2
KEY_NEG_MASK_STATIC = 1 << 0
KEY_NEG_MASK_SPEKE_MMO = 1 << 1
KEY_NEG_MASK_SPEKE_SHA256 = 1 << 2

# Pre-Shared Secret Enumeration (Table 2-81) and Bitmask (Table I-5)
PSK_AUTH_TOKEN = 0
PSK_INSTALL_CODE = 1
PSK_PASSCODE = 2
PSK_BASIC_ACCESS = 3
PSK_ADMIN_ACCESS = 4
PSK_ANONYMOUS = 0xFF
PSK_MASK_AUTH_TOKEN = 1 << 0
PSK_MASK_INSTALL_CODE = 1 << 1
PSK_MASK_PASSCODE = 1 << 2
PSK_MASK_BASIC_ACCESS = 1 << 3
PSK_MASK_ADMIN_ACCESS = 1 << 4

# ZDP / NWK R23 status codes (Table 2-129 & Table 3-84)
ZDP_SUCCESS = 0x00
ZDP_INV_REQUESTTYPE = 0x80
ZDP_DEVICE_NOT_FOUND = 0x81
ZDP_INVALID_EP = 0x82
ZDP_NOT_ACTIVE = 0x83
ZDP_NOT_SUPPORTED = 0x84
ZDP_NO_MATCH = 0x86
ZDP_INSUFFICIENT_SPACE = 0x8A
ZDP_NOT_PERMITTED = 0x8B
ZDP_NOT_AUTHORIZED = 0x8D
ZDP_FRAME_TOO_LARGE = 0x90
ZDP_BAD_KEY_NEGOTIATION_METHOD = 0x91
ZDP_TEMPORARY_FAILURE = 0x92
ZDP_MISSING_TLV = 0xD6
ZDP_INVALID_TLV = 0xD7

# APS Aux Security Control Verified Frame Counter bit (R23.2 Table 4-41)
SEC_CTRL_VERIFIED_FC = 0x40

# R23.2 NWK / APS command IDs
NWK_CMD_LINK_POWER_DELTA = 0x0D
NWK_CMD_COMMISSIONING_REQ = 0x0E
NWK_CMD_COMMISSIONING_RSP = 0x0F

APS_CMD_TUNNEL = 0x0E
APS_CMD_VERIFY_KEY = 0x0F
APS_CMD_CONFIRM_KEY = 0x10
APS_CMD_RELAY_DOWNSTREAM = 0x11
APS_CMD_RELAY_UPSTREAM = 0x12

# Standard ZDO discovery / binding clusters
ZDO_POWER_DESC_REQ = 0x0003
ZDO_POWER_DESC_RSP = 0x8003
ZDO_BIND_REQ = 0x0021
ZDO_BIND_RSP = 0x8021
ZDO_UNBIND_REQ = 0x0022
ZDO_UNBIND_RSP = 0x8022

# R23.2 Security ZDO clusters (§2.4.3.4 / §2.4.4.4)
ZDO_SECURITY_START_KEY_NEG_REQ = 0x0040
ZDO_SECURITY_RETRIEVE_AUTH_TOKEN_REQ = 0x0041
ZDO_SECURITY_GET_AUTH_LEVEL_REQ = 0x0042
ZDO_SECURITY_SET_CONFIG_REQ = 0x0043
ZDO_SECURITY_GET_CONFIG_REQ = 0x0044
ZDO_SECURITY_START_KEY_UPDATE_REQ = 0x0045
ZDO_SECURITY_DECOMMISSION_REQ = 0x0046
ZDO_SECURITY_CHALLENGE_REQ = 0x0047
ZDO_SECURITY_START_KEY_NEG_RSP = 0x8040
ZDO_SECURITY_RETRIEVE_AUTH_TOKEN_RSP = 0x8041
ZDO_SECURITY_GET_AUTH_LEVEL_RSP = 0x8042
ZDO_SECURITY_SET_CONFIG_RSP = 0x8043
ZDO_SECURITY_GET_CONFIG_RSP = 0x8044
ZDO_SECURITY_START_KEY_UPDATE_RSP = 0x8045
ZDO_SECURITY_DECOMMISSION_RSP = 0x8046
ZDO_SECURITY_CHALLENGE_RSP = 0x8047

# Device Authentication Level TLV enums (R23.2 Table 2-121)
INIT_JOIN_ANONYMOUS = 0x00
INIT_JOIN_INSTALL_CODE_KEY = 0x01
INIT_JOIN_WELL_KNOWN_PSK = 0x02
INIT_JOIN_INSTALL_CODE_PSK = 0x03

ACTIVE_LK_NOT_UPDATED = 0x00
ACTIVE_LK_KEY_REQUEST = 0x01
ACTIVE_LK_UNAUTH_KEY_NEG = 0x02
ACTIVE_LK_AUTH_KEY_NEG = 0x03
ACTIVE_LK_CBKE = 0x04

# ZCL 8 / Home Automation profile constants
ZCL_PROFILE_HA = 0x0104
ZCL_DEVICE_ON_OFF_LIGHT = 0x0100
ZCL_DEVICE_TEMPERATURE_SENSOR = 0x0302
ZCL_CLUSTER_BASIC = 0x0000
ZCL_CLUSTER_POWER_CFG = 0x0001
ZCL_CLUSTER_IDENTIFY = 0x0003
ZCL_CLUSTER_ONOFF = 0x0006
ZCL_CLUSTER_TEMP_MEASUREMENT = 0x0402
ZCL_CLUSTER_REL_HUMIDITY = 0x0405
ZCL_VERSION_8 = 8
ZCL_CMD_READ_ATTR = 0x00
ZCL_CMD_READ_ATTR_RSP = 0x01
ZCL_CMD_WRITE_ATTR = 0x02
ZCL_CMD_WRITE_ATTR_RSP = 0x04
ZCL_CMD_CONFIG_REPORT = 0x06
ZCL_CMD_CONFIG_REPORT_RSP = 0x07
ZCL_CMD_READ_REPORT_CFG = 0x08
ZCL_CMD_READ_REPORT_CFG_RSP = 0x09
ZCL_CMD_REPORT_ATTR = 0x0A
ZCL_CMD_DEFAULT_RSP = 0x0B
ZCL_CMD_DISCOVER_ATTR = 0x0C
ZCL_CMD_DISCOVER_ATTR_RSP = 0x0D
ZCL_STATUS_SUCCESS = 0x00
ZCL_STATUS_UNSUPPORTED_ATTR = 0x86
ZCL_TYPE_BOOL = 0x10
ZCL_TYPE_UINT8 = 0x20
ZCL_TYPE_UINT16 = 0x21
ZCL_TYPE_INT8 = 0x28
ZCL_TYPE_INT16 = 0x29
ZCL_TYPE_ENUM8 = 0x30
ZCL_TYPE_CHAR_STR = 0x42
ZCL_POWER_SOURCE_MAINS = 0x01
ZCL_POWER_SOURCE_BATTERY = 0x03



def mic_len(level):
    level &= 7
    if level in (1, 5):
        return 4
    if level in (2, 6):
        return 8
    if level in (3, 7):
        return 16
    return 0


def _cbc_xor_aes(aes, x, block):
    return aes.encrypt_block(bytes(a ^ b for a, b in zip(x, block)))


def _cbc_mac_aad(aes, x, aad):
    block = bytearray(len(aad).to_bytes(2, "big"))
    for b in aad:
        if len(block) == 16:
            x = _cbc_xor_aes(aes, x, bytes(block))
            block = bytearray()
        block.append(b)
    if block:
        block.extend(b"\x00" * (16 - len(block)))
        x = _cbc_xor_aes(aes, x, bytes(block))
    return x


def _cbc_mac_padded(aes, x, data):
    for pos in range(0, len(data), 16):
        block = data[pos:pos + 16]
        if len(block) < 16:
            block = block + b"\x00" * (16 - len(block))
        x = _cbc_xor_aes(aes, x, block)
    return x


def _ctr_block(aes, nonce, counter):
    a = b"\x01" + bytes(nonce) + (counter & 0xFFFF).to_bytes(2, "big")
    return aes.encrypt_block(a)


def _ccm_core(key, nonce, level, aad, data, encrypt):
    level &= 7
    m = mic_len(level)
    enc = level >= 4
    if len(data) > 0xFFFF or len(aad) > 0xFFFF:
        raise ValueError("CCM* length exceeds 16 bits")
    if not enc and len(data) != 0:
        raise ValueError("CCM* auth-only level cannot encrypt data")
    aes = AES128(key)
    flags = (0x40 if len(aad) else 0) | (((m - 2) // 2) << 3 if m else 0) | 1
    b0 = bytes([flags]) + bytes(nonce) + len(data).to_bytes(2, "big")
    x = aes.encrypt_block(b0)
    if aad:
        x = _cbc_mac_aad(aes, x, aad)
    if data:
        x = _cbc_mac_padded(aes, x, data)
    s0 = _ctr_block(aes, nonce, 0)
    mic = bytes(a ^ b for a, b in zip(x[:m], s0[:m]))
    cipher = b""
    if enc and encrypt and len(data):
        out = bytearray()
        block_no = 1
        for pos in range(0, len(data), 16):
            si = _ctr_block(aes, nonce, block_no)
            block_no += 1
            chunk = data[pos:pos + 16]
            out.extend(a ^ b for a, b in zip(chunk, si))
        cipher = bytes(out)
    return cipher, mic


def ccm_encrypt(key, nonce, level, aad, plain=b""):
    """Return (cipher, mic) for Zigbee CCM*.

    For levels 0..3 the payload is authenticated in the clear: it is folded
    into the AAD and returned unchanged as ``cipher``.
    """
    level &= 7
    enc = level >= 4
    if not enc and plain:
        aad = bytes(aad) + bytes(plain)
        data = b""
    else:
        data = bytes(plain)
    cipher, mic = _ccm_core(key, nonce, level, aad, data, True)
    return (cipher if enc else bytes(plain)), mic


def ccm_decrypt(key, nonce, level, aad, cipher, mic):
    """Verify and decrypt a Zigbee CCM* payload; raises ValueError on bad MIC."""
    level &= 7
    m = mic_len(level)
    if len(mic) != m:
        raise ValueError("bad MIC length")
    enc = level >= 4
    if enc:
        aes = AES128(key)
        plain = bytearray()
        block_no = 1
        for pos in range(0, len(cipher), 16):
            si = _ctr_block(aes, nonce, block_no)
            block_no += 1
            chunk = cipher[pos:pos + 16]
            plain.extend(a ^ b for a, b in zip(chunk, si))
        plain = bytes(plain)
        _, expected = _ccm_core(key, nonce, level, aad, plain, False)
    else:
        plain = bytes(cipher)
        _, expected = _ccm_core(key, nonce, level, bytes(aad) + plain, b"", False)
    diff = 0
    for a, b in zip(expected, mic):
        diff |= a ^ b
    if diff != 0:
        raise ValueError("CCM* MIC verification failed")
    return plain


def build_nonce(source_ext, frame_counter, security_control):
    return (source_ext.to_bytes(8, "little") +
            frame_counter.to_bytes(4, "little") + bytes([security_control & 0xFF]))


def build_aux(level, key_id, extended_nonce, frame_counter, source_ext=0, key_seq=0,
              verified_frame_counter=False):
    ctrl = ((level & 7) | ((key_id & 3) << 3) |
            (0x20 if extended_nonce else 0) |
            (SEC_CTRL_VERIFIED_FC if verified_frame_counter else 0))
    out = bytearray([ctrl])
    out.extend((frame_counter & 0xFFFFFFFF).to_bytes(4, "little"))
    if extended_nonce:
        out.extend((source_ext & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
    if key_id == 1:
        out.append(key_seq & 0xFF)
    return bytes(out)


def parse_aux(data):
    data = bytes(data)
    if len(data) < 5:
        raise ValueError("aux header too short")
    ctrl = data[0]
    aux = {
        "security_control": ctrl,
        "security_level": ctrl & 7,
        "key_id": (ctrl >> 3) & 3,
        "extended_nonce": bool(ctrl & 0x20),
        "verified_frame_counter": bool(ctrl & SEC_CTRL_VERIFIED_FC),
        "frame_counter": int.from_bytes(data[1:5], "little"),
        "source_ext": None,
        "key_seq": None,
        "header_len": 5,
    }
    pos = 5
    if aux["extended_nonce"]:
        if pos + 8 > len(data):
            raise ValueError("truncated extended nonce")
        aux["source_ext"] = int.from_bytes(data[pos:pos + 8], "little")
        pos += 8
    if aux["key_id"] == 1:
        if pos + 1 > len(data):
            raise ValueError("truncated key sequence")
        aux["key_seq"] = data[pos]
        pos += 1
    aux["header_len"] = pos
    return aux


def _use_key(key, key_id):
    if key_id == 2:
        return derive_key(key, 0x00)
    if key_id == 3:
        return derive_key(key, 0x02)
    return bytes(key)


def sec_protect(key, header, payload, level, key_id, extended_nonce, key_seq,
                frame_counter, source_ext, verified_frame_counter=False):
    header = bytes(header)
    payload = bytes(payload)
    aux = build_aux(level, key_id, extended_nonce, frame_counter, source_ext, key_seq,
                    verified_frame_counter=verified_frame_counter)
    nonce = build_nonce(source_ext, frame_counter, aux[0])
    use_key = _use_key(key, key_id)
    wire_aux = bytes([aux[0] & ~7]) + aux[1:]
    if level >= 4:
        cipher, mic = ccm_encrypt(use_key, nonce, level, header + aux, payload)
        return header + wire_aux + cipher + mic
    _, mic = ccm_encrypt(use_key, nonce, level, header + aux + payload, b"")
    return header + wire_aux + payload + mic


def sec_unprotect(key, frame, header_len, effective_level, fallback_source_ext=None):
    frame = bytes(frame)
    aux = parse_aux(frame[header_len:])
    if aux["extended_nonce"]:
        source_ext = aux["source_ext"]
    elif fallback_source_ext is not None:
        source_ext = fallback_source_ext
    else:
        raise ValueError("missing source extended address for nonce")
    use_key = _use_key(key, aux["key_id"])
    eff_ctrl = (aux["security_control"] & ~7) | (effective_level & 7)
    nonce = build_nonce(source_ext, aux["frame_counter"], eff_ctrl)
    aux_hdr = bytes([eff_ctrl]) + frame[header_len + 1:header_len + aux["header_len"]]
    secured = frame[header_len + aux["header_len"]:]
    m = mic_len(effective_level)
    if len(secured) < m:
        raise ValueError("secured payload shorter than MIC")
    cipher = secured[:len(secured) - m]
    mic = secured[len(secured) - m:]
    aad = frame[:header_len] + aux_hdr
    if effective_level >= 4:
        plain = ccm_decrypt(use_key, nonce, effective_level, aad, cipher, mic)
    else:
        plain = ccm_decrypt(use_key, nonce, effective_level, aad + cipher, b"", mic)
    return plain, aux


def nwk_encrypt(key, nwk_header, payload, level, key_seq, frame_counter, source_ext):
    return sec_protect(key, nwk_header, payload, level, 1, True, key_seq,
                       frame_counter, source_ext)


def nwk_decrypt(key, frame, nwk_header_len, effective_level, fallback_source_ext=None):
    return sec_unprotect(key, frame, nwk_header_len, effective_level,
                         fallback_source_ext)


def aps_encrypt(key, aps_header, payload, level, key_id, extended_nonce, key_seq,
                frame_counter, source_ext, verified_frame_counter=False):
    return sec_protect(key, aps_header, payload, level, key_id, extended_nonce,
                       key_seq, frame_counter, source_ext,
                       verified_frame_counter=verified_frame_counter)


def aps_decrypt(key, frame, aps_header_len, aps_frame_control, nwk_security_level,
                source_ext=None):
    """Verify/decrypt an APS frame using the configured nwkSecurityLevel.

    The level applies to APS commands as well as data frames (spec 4.4.1.1);
    ``aps_frame_control`` is accepted for API compatibility.
    """
    del aps_frame_control
    effective = nwk_security_level & 7
    return sec_unprotect(key, frame, aps_header_len, effective, source_ext)


_CRC_NIBBLE = (
    0x0000, 0x1081, 0x2102, 0x3183, 0x4204, 0x5285, 0x6306, 0x7387,
    0x8408, 0x9489, 0xA50A, 0xB58B, 0xC60C, 0xD68D, 0xE70E, 0xF78F,
)


def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        crc = (crc >> 4) ^ _CRC_NIBBLE[crc & 15]
        crc = (crc >> 4) ^ _CRC_NIBBLE[crc & 15]
    return crc & 0xFFFF


def append_fcs(data):
    crc = crc16(data)
    return bytes(data) + bytes([crc & 0xFF, crc >> 8])


# --- Zigbee Core R23.2 TLV Codec (Annex I) ---

_GLOBAL_TLV_MIN_LEN = {
    TLV_MFG_SPECIFIC: 2,
    TLV_SUPPORTED_KEY_NEG: 2,
    TLV_PAN_CONFLICT: 4,
    TLV_NEXT_PAN: 2,
    TLV_NEXT_CHANNEL: 4,
    TLV_SYMMETRIC_PASSPHRASE: 16,
    TLV_ROUTER_INFO: 2,
    TLV_FRAG_PARAMS: 2,
    TLV_JOINER_ENCAP: 1,
    TLV_BEACON_APPENDIX_ENCAP: 1,
    TLV_BDB_ENCAP: 1,
    TLV_CONFIG_PARAMS: 2,
    TLV_DEVICE_CAP_EXT: 2,
}


def encode_tlv(tag, value):
    """Encode one R23 TLV: tag(1B) || (len(value) - 1)(1B) || value."""
    value = bytes(value)
    if not (1 <= len(value) <= 256):
        raise ValueError(f"R23 TLV value length must be 1..256, got {len(value)}")
    return bytes([tag & 0xFF, len(value) - 1]) + value


def encode_tlvs(items):
    """Encode a sequence of (tag, value) pairs into R23 TLV wire format."""
    out = bytearray()
    for tag, value in items:
        out.extend(encode_tlv(tag, value))
    return bytes(out)


def decode_tlvs(data, allow_duplicates=False, in_encap=False):
    """Decode R23 TLVs enforcing Annex I validation rules.

    Rejects truncated TLVs, duplicate tags (other than Manufacturer Specific
    Global TLV 64), known global TLVs shorter than their Table I-3 minimum
    length, and nested encapsulation TLVs (72/73 inside 72/73).
    """
    data = bytes(data)
    pos = 0
    seen = set()
    out = []
    while pos < len(data):
        if pos + 2 > len(data):
            raise ValueError("truncated R23 TLV header")
        tag = data[pos]
        vlen = data[pos + 1] + 1
        pos += 2
        if pos + vlen > len(data):
            raise ValueError(f"truncated R23 TLV value for tag {tag}")
        val = data[pos:pos + vlen]
        pos += vlen
        if not allow_duplicates and tag != TLV_MFG_SPECIFIC:
            if tag in seen:
                raise ValueError(f"duplicate R23 TLV tag {tag}")
            seen.add(tag)
        if in_encap and tag in (TLV_JOINER_ENCAP, TLV_BEACON_APPENDIX_ENCAP):
            raise ValueError(f"nested encapsulation TLV {tag} forbidden")
        min_len = _GLOBAL_TLV_MIN_LEN.get(tag)
        if min_len is not None and vlen < min_len:
            raise ValueError(f"R23 TLV tag {tag} too short ({vlen} < {min_len})")
        if tag in (TLV_JOINER_ENCAP, TLV_BEACON_APPENDIX_ENCAP):
            decode_tlvs(val, allow_duplicates=allow_duplicates, in_encap=True)
        out.append((tag, val))
    return out


def tlv_supported_key_neg(proto_mask, secret_mask, source_eui64=None):
    """Build Global TLV 65 (Supported Key Negotiation Methods, Figure I-2)."""
    val = bytearray([proto_mask & 0xFF, secret_mask & 0xFF])
    if source_eui64 is not None:
        val.extend((source_eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
    return encode_tlv(TLV_SUPPORTED_KEY_NEG, val)


def parse_tlv_supported_key_neg(val):
    val = bytes(val)
    if len(val) < 2:
        raise ValueError("Supported Key Negotiation Methods TLV too short")
    eui64 = int.from_bytes(val[2:10], "little") if len(val) >= 10 else None
    return {
        "proto_mask": val[0],
        "secret_mask": val[1],
        "source_eui64": eui64,
    }


def tlv_frag_params(node_id, options=0x01, max_incoming=128):
    """Build Global TLV 71 (Fragmentation Parameters, Figure I-4)."""
    val = ((node_id & 0xFFFF).to_bytes(2, "little") +
           bytes([options & 0xFF]) +
           (max_incoming & 0xFFFF).to_bytes(2, "little"))
    return encode_tlv(TLV_FRAG_PARAMS, val)


def parse_tlv_frag_params(val):
    val = bytes(val)
    if len(val) < 2:
        raise ValueError("Fragmentation Parameters TLV too short")
    node_id = int.from_bytes(val[0:2], "little")
    options = val[2] if len(val) >= 3 else 0
    max_in = int.from_bytes(val[3:5], "little") if len(val) >= 5 else 0
    return {
        "node_id": node_id,
        "options": options,
        "frag_supported": bool(options & 0x01),
        "max_incoming": max_in,
    }


def tlv_selected_key_neg(protocol, secret, sender_eui64):
    """Build Local TLV 0 (Selected Key Negotiation Method, Figure 2-51)."""
    val = (bytes([protocol & 0xFF, secret & 0xFF]) +
           (sender_eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
    return encode_tlv(0, val)


def parse_tlv_selected_key_neg(val):
    val = bytes(val)
    if len(val) < 10:
        raise ValueError("Selected Key Negotiation Method TLV too short")
    return {
        "protocol": val[0],
        "secret": val[1],
        "sender_eui64": int.from_bytes(val[2:10], "little"),
    }


def tlv_curve25519_public(eui64, public_point):
    """Build Local TLV 0 (Curve25519 Public Point, Figure 2-43)."""
    public_point = bytes(public_point)
    if len(public_point) != 32:
        raise ValueError("Curve25519 public point must be 32 bytes")
    val = (eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + public_point
    return encode_tlv(0, val)


def parse_tlv_curve25519_public(val):
    val = bytes(val)
    if len(val) != 40:
        raise ValueError("Curve25519 Public Point TLV must be 40 bytes")
    return {
        "eui64": int.from_bytes(val[0:8], "little"),
        "public_point": val[8:40],
    }


def tlv_auth_token_id(tag_id=TLV_SYMMETRIC_PASSPHRASE):
    """Build Local TLV 0 (Authentication Token ID) for 0x0041."""
    return encode_tlv(0, bytes([tag_id & 0xFF]))


def tlv_symmetric_passphrase(token):
    """Build Global TLV 69 (128-bit Symmetric Passphrase)."""
    token = bytes(token)
    if len(token) != 16:
        raise ValueError("symmetric passphrase must be 16 bytes")
    return encode_tlv(TLV_SYMMETRIC_PASSPHRASE, token)


def tlv_router_info(bitmask):
    """Build Global TLV 70 (Router Information, 2 bytes LE)."""
    return encode_tlv(TLV_ROUTER_INFO, (bitmask & 0xFFFF).to_bytes(2, "little"))


def tlv_config_params(bitmask):
    """Build Global TLV 75 (Configuration Parameters, 2 bytes LE)."""
    return encode_tlv(TLV_CONFIG_PARAMS, (bitmask & 0xFFFF).to_bytes(2, "little"))


def tlv_next_pan(pan_id):
    """Build Global TLV 67 (Next PAN ID, 2 bytes LE)."""
    return encode_tlv(TLV_NEXT_PAN, (pan_id & 0xFFFF).to_bytes(2, "little"))


def tlv_next_channel(channel_mask):
    """Build Global TLV 68 (Next Channel Change, 4 bytes LE)."""
    return encode_tlv(TLV_NEXT_CHANNEL, (channel_mask & 0xFFFFFFFF).to_bytes(4, "little"))


def tlv_joiner_encap(inner_bytes):
    """Build Global TLV 72 (Joiner Encapsulation)."""
    return encode_tlv(TLV_JOINER_ENCAP, inner_bytes)


def tlv_beacon_appendix_encap(inner_bytes):
    """Build Global TLV 73 (Beacon Appendix Encapsulation)."""
    return encode_tlv(TLV_BEACON_APPENDIX_ENCAP, inner_bytes)


def tlv_challenge_req(sender_eui64, challenge):
    """Build Local TLV 0 (APS Frame Counter Challenge, Figure 2-55)."""
    challenge = bytes(challenge)
    if len(challenge) != 8:
        raise ValueError("challenge value must be 8 bytes")
    val = (sender_eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + challenge
    return encode_tlv(0, val)


def parse_tlv_challenge_req(val):
    val = bytes(val)
    if len(val) != 16:
        raise ValueError("APS Frame Counter Challenge TLV must be 16 bytes")
    return {
        "sender_eui64": int.from_bytes(val[0:8], "little"),
        "challenge": val[8:16],
    }


def tlv_challenge_rsp(responder_eui64, challenge, aps_fc, challenge_fc, mic64):
    """Build Local TLV 0 (APS Frame Counter Response, Table 2-127)."""
    challenge = bytes(challenge)
    mic64 = bytes(mic64)
    if len(challenge) != 8 or len(mic64) != 8:
        raise ValueError("challenge and MIC must each be 8 bytes")
    val = ((responder_eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") +
           challenge +
           (aps_fc & 0xFFFFFFFF).to_bytes(4, "little") +
           (challenge_fc & 0xFFFFFFFF).to_bytes(4, "little") +
           mic64)
    return encode_tlv(0, val)


def parse_tlv_challenge_rsp(val):
    val = bytes(val)
    if len(val) != 32:
        raise ValueError("APS Frame Counter Response TLV must be 32 bytes")
    return {
        "responder_eui64": int.from_bytes(val[0:8], "little"),
        "challenge": val[8:16],
        "aps_fc": int.from_bytes(val[16:20], "little"),
        "challenge_fc": int.from_bytes(val[20:24], "little"),
        "mic": val[24:32],
    }


# --- BDB 3.1 Install Code CRC-16/X-25 & Link Key Derivation (§6.11) ---


def install_code_crc16(data):
    """CRC-16/X-25 (reflected poly 0x8408, init 0xFFFF, final XOR 0xFFFF)."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408
            else:
                crc >>= 1
    return (~crc) & 0xFFFF


def append_install_code_crc(raw_code):
    """Append the 2-byte little-endian CRC-16/X-25 to a 6/8/12/16-byte install code."""
    raw_code = bytes(raw_code)
    if len(raw_code) not in (6, 8, 12, 16):
        raise ValueError("raw install code length must be 6, 8, 12 or 16 bytes")
    crc = install_code_crc16(raw_code)
    return raw_code + crc.to_bytes(2, "little")


def validate_install_code(code_with_crc):
    """Validate an install code (8/10/14/18 bytes including 2-byte LE CRC)."""
    code_with_crc = bytes(code_with_crc)
    if len(code_with_crc) not in (8, 10, 14, 18):
        return False
    expected = install_code_crc16(code_with_crc[:-2])
    actual = int.from_bytes(code_with_crc[-2:], "little")
    return actual == expected


def install_code_to_link_key(install_code):
    """Derive a 16-byte preconfigured link key from a Zigbee install code.

    Accepts either an install code with its 2-byte LE CRC (8/10/14/18 bytes,
    verified) or a raw install code without CRC (6/8/12/16 bytes, CRC appended).
    Matches BDB 3.1 §6.11 (AES-MMO-128 over code || CRC16).
    """
    raw = bytes.fromhex(install_code) if isinstance(install_code, str) else bytes(install_code)
    if len(raw) in (8, 10, 14, 18):
        if validate_install_code(raw):
            code = raw
        elif len(raw) == 8:
            # Allow a raw 8-byte install code without CRC if its trailing two
            # bytes are not a valid CRC for the first six bytes.
            code = append_install_code_crc(raw)
        else:
            raise ValueError("install code CRC-16 verification failed")
    elif len(raw) in (6, 12, 16):
        code = append_install_code_crc(raw)
    else:
        raise ValueError(
            "install code must be 6/8/12/16 bytes (raw) or 8/10/14/18 bytes (with CRC)"
        )
    return aes_mmo(code)


# --- Curve25519 X25519 & SPEKE DLK (Core R23.2 Annex J.1 / Annex C.7) ---

_C25519_P = (1 << 255) - 19
_C25519_A24 = 121665


def x25519_clamp(scalar):
    """RFC 7748 Curve25519 scalar clamping."""
    k = bytearray(bytes(scalar))
    if len(k) != 32:
        raise ValueError("Curve25519 scalar must be 32 bytes")
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


def x25519_scalarmult(scalar, u_bytes):
    """Pure-Python RFC 7748 X25519 Montgomery ladder on Curve25519."""
    k = int.from_bytes(x25519_clamp(scalar), "little")
    u_bytes = bytes(u_bytes)
    if len(u_bytes) != 32:
        raise ValueError("Curve25519 u-coordinate must be 32 bytes")
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    p = _C25519_P
    x_1 = u % p
    x_2 = 1
    z_2 = 0
    x_3 = x_1
    z_3 = 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % p
        aa = (a * a) % p
        b = (x_2 - z_2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x_3 + z_3) % p
        d = (x_3 - z_3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x_3 = pow((da + cb) % p, 2, p)
        z_3 = (x_1 * pow((da - cb) % p, 2, p)) % p
        x_2 = (aa * bb) % p
        z_2 = (e * (aa + _C25519_A24 * e)) % p
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, p - 2, p)) % p
    return res.to_bytes(32, "little")


def speke_generator(psk, protocol):
    """Derive the 32-byte Curve25519 base point G from a pre-shared secret.

    Matches Core R23.2 Annex J.1.2 and Annex C.7:
    - Protocol 1 (SPEKE AES-MMO-128): G = AES-MMO(PSK) || AES-MMO(PSK)
    - Protocol 2 (SPEKE SHA-256): G = SHA-256(PSK) with G[0] = 0x09
    """
    psk = bytes(psk)
    if protocol == KEY_NEG_PROTO_SPEKE_MMO:
        h = aes_mmo(psk)
        return h + h
    if protocol == KEY_NEG_PROTO_SPEKE_SHA256:
        g = bytearray(hashlib.sha256(psk).digest())
        g[0] = 0x09
        return bytes(g)
    raise ValueError(f"unsupported SPEKE protocol {protocol}")


def speke_generate_keypair(psk, protocol, private_key=None):
    """Generate (private_key, public_point) for Curve25519 SPEKE DLK."""
    if private_key is None:
        private_key = os.urandom(32)
    else:
        private_key = bytes(private_key)
        if len(private_key) != 32:
            raise ValueError("SPEKE private key must be 32 bytes")
    g = speke_generator(psk, protocol)
    pub = x25519_scalarmult(private_key, g)
    return private_key, pub


def speke_derive_link_key(private_key, peer_public, own_eui64, peer_eui64,
                          psk, protocol, own_public=None):
    """Derive the 16-byte Dynamic Link Key using Curve25519 SPEKE (Annex J.1.3).

    Orders the two (EUI-64, PublicPoint) pairs by unsigned 64-bit EUI-64
    ascending (smaller EUI-64 first), computes xk = X25519(priv, peer_pub),
    hashes (xk || I || G), and derives the 16-byte link key via HMAC(..., 0x01).
    """
    peer_public = bytes(peer_public)
    if len(peer_public) != 32:
        raise ValueError("peer public point must be 32 bytes")
    own_u64 = own_eui64 & 0xFFFFFFFFFFFFFFFF
    peer_u64 = peer_eui64 & 0xFFFFFFFFFFFFFFFF
    if own_u64 == peer_u64:
        raise ValueError("own and peer EUI-64 must differ")
    g = speke_generator(psk, protocol)
    if own_public is None:
        own_public = x25519_scalarmult(private_key, g)
    else:
        own_public = bytes(own_public)
        if len(own_public) != 32:
            raise ValueError("own public point must be 32 bytes")
    xk = x25519_scalarmult(private_key, peer_public)
    if xk == bytes(32):
        raise ValueError("degenerate Curve25519 shared secret (all zero)")
    if peer_u64 <= own_u64:
        identity = (peer_u64.to_bytes(8, "little") + peer_public +
                    own_u64.to_bytes(8, "little") + own_public)
    else:
        identity = (own_u64.to_bytes(8, "little") + own_public +
                    peer_u64.to_bytes(8, "little") + peer_public)
    material = xk + identity + g
    if protocol == KEY_NEG_PROTO_SPEKE_MMO:
        s = aes_mmo(material)
        return keyed_hash(s, b"\x01")
    if protocol == KEY_NEG_PROTO_SPEKE_SHA256:
        s = hashlib.sha256(material).digest()
        return hmac.new(s, b"\x01", hashlib.sha256).digest()[:16]
    raise ValueError(f"unsupported SPEKE protocol {protocol}")


# --- APS Frame Counter Synchronization Challenge (R23.2 Table 2-128 / §4.6.3.8) ---


def aps_challenge_key(link_key, outgoing_aps_fc):
    """Derive the temporary challenge key by XORing outgoing APS FC into key bytes 0,4,8,12."""
    link_key = bytes(link_key)
    if len(link_key) != 16:
        raise ValueError("link key must be 16 bytes")
    k = bytearray(link_key)
    fc = (outgoing_aps_fc & 0xFFFFFFFF).to_bytes(4, "little")
    k[0] ^= fc[0]
    k[4] ^= fc[1]
    k[8] ^= fc[2]
    k[12] ^= fc[3]
    return bytes(k)


def aps_challenge_mic(link_key, responder_eui64, challenge, outgoing_aps_fc,
                      challenge_fc):
    """Compute the 8-byte CCM* MIC-64 for APS Frame Counter Response TLV (Table 2-128).

    AAD = {0x00, 0x1F} || responder_eui64(LE8) || challenge(8) || outgoing_aps_fc(LE4).
    Nonce = responder_eui64(LE8) || challenge_fc(LE4) || 0x02 (MIC-64 auth-only).
    """
    challenge = bytes(challenge)
    if len(challenge) != 8:
        raise ValueError("challenge must be 8 bytes")
    key = aps_challenge_key(link_key, outgoing_aps_fc)
    nonce = build_nonce(responder_eui64 & 0xFFFFFFFFFFFFFFFF,
                        challenge_fc & 0xFFFFFFFF, 0x02)
    aad = (bytes([0x00, 0x1F]) +
           (responder_eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") +
           challenge +
           (outgoing_aps_fc & 0xFFFFFFFF).to_bytes(4, "little"))
    _, mic = ccm_encrypt(key, nonce, 2, aad, b"")
    return mic


def aps_challenge_verify(link_key, responder_eui64, challenge, outgoing_aps_fc,
                         challenge_fc, mic):
    """Verify the 8-byte MIC-64 of an APS Frame Counter Response TLV."""
    mic = bytes(mic)
    if len(mic) != 8:
        return False
    expected = aps_challenge_mic(link_key, responder_eui64, challenge,
                                 outgoing_aps_fc, challenge_fc)
    return hmac.compare_digest(expected, mic)


def parse_tlv_auth_token_id(val):
    val = bytes(val)
    if len(val) < 1:
        raise ValueError("Authentication Token ID TLV too short")
    return val[0]


def parse_tlv_symmetric_passphrase(val):
    val = bytes(val)
    if len(val) != 16:
        raise ValueError("Symmetric Passphrase TLV must be 16 bytes")
    return val


def parse_tlv_router_info(val):
    val = bytes(val)
    if len(val) < 2:
        raise ValueError("Router Information TLV too short")
    return int.from_bytes(val[0:2], "little")


def parse_tlv_config_params(val):
    val = bytes(val)
    if len(val) < 2:
        raise ValueError("Configuration Parameters TLV too short")
    return int.from_bytes(val[0:2], "little")


def tlv_target_ieee(eui64):
    """Build Local TLV 0 (Target IEEE Address, Figure 2-47) for 0x0042."""
    return encode_tlv(0, (eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))


def parse_tlv_target_ieee(val):
    val = bytes(val)
    if len(val) != 8:
        raise ValueError("Target IEEE Address TLV must be 8 bytes")
    return int.from_bytes(val, "little")


def tlv_device_auth_level(eui64, initial_join_method, active_link_key_type):
    """Build Local TLV 0 (Device Authentication Level, Figure 2-84) for 0x8042."""
    val = ((eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") +
           bytes([initial_join_method & 0xFF, active_link_key_type & 0xFF]))
    return encode_tlv(0, val)


def parse_tlv_device_auth_level(val):
    val = bytes(val)
    if len(val) != 10:
        raise ValueError("Device Authentication Level TLV must be 10 bytes")
    return {
        "eui64": int.from_bytes(val[0:8], "little"),
        "initial_join_method": val[8],
        "active_link_key_type": val[9],
    }


def tlv_processing_status(tag_statuses):
    """Build Local TLV 0 (Processing Status, Figure 2-86) for 0x8043."""
    pairs = list(tag_statuses)
    val = bytearray([len(pairs) & 0xFF])
    for tag, status in pairs:
        val.append(tag & 0xFF)
        val.append(status & 0xFF)
    return encode_tlv(0, val)


def parse_tlv_processing_status(val):
    val = bytes(val)
    if len(val) < 1:
        raise ValueError("Processing Status TLV too short")
    count = val[0]
    if len(val) < 1 + 2 * count:
        raise ValueError("Processing Status TLV truncated")
    out = []
    for i in range(count):
        out.append((val[1 + 2 * i], val[2 + 2 * i]))
    return out


def tlv_device_eui64_list(eui64_list):
    """Build Local TLV 0 (Device EUI64 List, Figure 2-53) for 0x0046."""
    items = list(eui64_list)
    val = bytearray([len(items) & 0xFF])
    for ext in items:
        val.extend((ext & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
    return encode_tlv(0, val)


def parse_tlv_device_eui64_list(val):
    val = bytes(val)
    if len(val) < 1:
        raise ValueError("Device EUI64 List TLV too short")
    count = val[0]
    if len(val) < 1 + 8 * count:
        raise ValueError("Device EUI64 List TLV truncated")
    return [int.from_bytes(val[1 + 8 * i:9 + 8 * i], "little") for i in range(count)]


# --- APS Relay Downstream (0x11) / Upstream (0x12) (§4.4.11.9-10) ---


def tlv_relay_message(eui64, inner_aps_frame):
    """Build Local TLV 0 (Relay Message TLV, Figures 4-21 / 4-23)."""
    inner_aps_frame = bytes(inner_aps_frame)
    if not inner_aps_frame:
        raise ValueError("relayed APS frame cannot be empty")
    val = (eui64 & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + inner_aps_frame
    return encode_tlv(0, val)


def parse_tlv_relay_message(val):
    val = bytes(val)
    if len(val) < 9:
        raise ValueError("Relay Message TLV too short")
    return {
        "eui64": int.from_bytes(val[0:8], "little"),
        "inner_aps": val[8:],
    }


def build_aps_relay_downstream(aps_counter, dst_eui64, inner_aps_frame,
                               ack_req=False, extra_tlvs=b""):
    """Build an unencrypted APS Relay Message Downstream (0x11) frame."""
    aps_fc = 0x01 | (0x40 if ack_req else 0x00)
    return (bytes([aps_fc, aps_counter & 0xFF, APS_CMD_RELAY_DOWNSTREAM]) +
            tlv_relay_message(dst_eui64, inner_aps_frame) + bytes(extra_tlvs))


def build_aps_relay_upstream(aps_counter, src_eui64, inner_aps_frame,
                             ack_req=False, extra_tlvs=b""):
    """Build an unencrypted APS Relay Message Upstream (0x12) frame."""
    aps_fc = 0x01 | (0x40 if ack_req else 0x00)
    return (bytes([aps_fc, aps_counter & 0xFF, APS_CMD_RELAY_UPSTREAM]) +
            tlv_relay_message(src_eui64, inner_aps_frame) + bytes(extra_tlvs))


def parse_aps_relay(cmd_id, payload):
    """Parse payload after APS command ID 0x11 or 0x12."""
    if cmd_id not in (APS_CMD_RELAY_DOWNSTREAM, APS_CMD_RELAY_UPSTREAM):
        raise ValueError(f"not an APS Relay command: 0x{cmd_id:02x}")
    tlvs = decode_tlvs(payload)
    relay = None
    for tag, val in tlvs:
        if tag == 0:
            relay = parse_tlv_relay_message(val)
            break
    if relay is None:
        raise ValueError("APS Relay command missing Relay Message TLV (0)")
    return {
        "cmd_id": cmd_id,
        "direction": "downstream" if cmd_id == APS_CMD_RELAY_DOWNSTREAM else "upstream",
        "eui64": relay["eui64"],
        "inner_aps": relay["inner_aps"],
        "tlvs": tlvs,
    }


# --- APS Extended Header Fragmentation (§2.2.5.1.8) ---


def build_aps_ext_header(frag_type=0, block_num=None, ack_bitfield=None):
    """Build APS Extended Header sub-frame (1..3 bytes)."""
    out = bytearray([frag_type & 0x03])
    if (frag_type & 0x03) != 0:
        if block_num is None:
            raise ValueError("block_num required when fragmentation != 0")
        out.append(block_num & 0xFF)
    if ack_bitfield is not None:
        out.append(ack_bitfield & 0xFF)
    return bytes(out)


def parse_aps_ext_header(data, is_ack=False):
    """Parse APS Extended Header starting at data[0]. Returns (dict, consumed_len)."""
    data = bytes(data)
    if len(data) < 1:
        raise ValueError("truncated APS extended header")
    ext_fc = data[0]
    frag = ext_fc & 0x03
    pos = 1
    block_num = None
    ack_bitfield = None
    if frag != 0:
        if pos + 1 > len(data):
            raise ValueError("truncated APS extended header block number")
        block_num = data[pos]
        pos += 1
        if is_ack:
            if pos + 1 > len(data):
                raise ValueError("truncated APS extended header ACK bitfield")
            ack_bitfield = data[pos]
            pos += 1
    return {
        "ext_fc": ext_fc,
        "frag": frag,
        "block_num": block_num,
        "ack_bitfield": ack_bitfield,
    }, pos


# --- ZDO Node Descriptor (Core R23.2 Table 2-31) & Challenge Payload ---


def build_node_descriptor(logical_type=2, mac_cap=0x80, mfg_code=0x1234,
                          max_buf=82, max_in=128, max_out=128,
                          stack_rev=23, frag_supported=True,
                          primary_tc=False, backup_tc=False,
                          network_manager=False, desc_cap=0x00,
                          freq_band=0x08):
    """Build the 13-byte Zigbee Node Descriptor (Core R23.2 Table 2-31)."""
    b0 = (logical_type & 0x07) | ((1 << 5) if frag_supported else 0)
    b1 = (freq_band & 0x1F) << 3  # 2400-2483.5 MHz = bit 3 -> 0x40
    server_mask = ((stack_rev & 0x7F) << 9)
    if primary_tc:
        server_mask |= 0x0001
    if backup_tc:
        server_mask |= 0x0002
    if network_manager:
        server_mask |= 0x0040
    return (
        bytes([b0, b1, mac_cap & 0xFF])
        + (mfg_code & 0xFFFF).to_bytes(2, "little")
        + bytes([max_buf & 0xFF])
        + (max_in & 0xFFFF).to_bytes(2, "little")
        + (server_mask & 0xFFFF).to_bytes(2, "little")
        + (max_out & 0xFFFF).to_bytes(2, "little")
        + bytes([desc_cap & 0xFF])
    )


def parse_node_descriptor(data):
    """Parse a 13-byte Zigbee Node Descriptor (Core R23.2 Table 2-31)."""
    data = bytes(data)
    if len(data) < 13:
        raise ValueError("Node Descriptor must be 13 bytes")
    b0, b1, mac_cap = data[0], data[1], data[2]
    mfg_code = int.from_bytes(data[3:5], "little")
    max_buf = data[5]
    max_in = int.from_bytes(data[6:8], "little")
    server_mask = int.from_bytes(data[8:10], "little")
    max_out = int.from_bytes(data[10:12], "little")
    desc_cap = data[12]
    return {
        "logical_type": b0 & 0x07,
        "frag_supported": bool(b0 & 0x20),
        "aps_flags": b1 & 0x07,
        "freq_band": (b1 >> 3) & 0x1F,
        "mac_cap": mac_cap,
        "mfg_code": mfg_code,
        "max_buf": max_buf,
        "max_in": max_in,
        "server_mask": server_mask,
        "stack_rev": (server_mask >> 9) & 0x7F,
        "primary_tc": bool(server_mask & 0x0001),
        "max_out": max_out,
        "desc_cap": desc_cap,
    }


def build_challenge_rsp_payload(tsn, responder_eui64, challenge, aps_fc,
                                challenge_fc, link_key, status=ZDP_SUCCESS,
                                include_status=True):
    """Build ZDO Security_Challenge_rsp (0x8047) payload.

    Emits [tsn, status, Local TLV 0] by default (Core R23.2 §4.6.3.8.4 /
    Wireshark), or [tsn, Local TLV 0] when include_status=False (Figure 2-90).
    """
    mic = aps_challenge_mic(link_key, responder_eui64, challenge, aps_fc,
                            challenge_fc)
    tlv = tlv_challenge_rsp(responder_eui64, challenge, aps_fc, challenge_fc,
                            mic)
    if include_status:
        return bytes([tsn & 0xFF, status & 0xFF]) + tlv
    return bytes([tsn & 0xFF]) + tlv


def parse_challenge_rsp_payload(payload):
    """Parse ZDO Security_Challenge_rsp (0x8047) payload.

    Accepts both [tsn, status, TLVs] (§4.6.3.8.4 / Wireshark) and Figure 2-90
    [tsn, TLVs].
    """
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Challenge_rsp payload too short")
    tsn = payload[0]
    if len(payload) >= 3:
        try:
            tlvs = decode_tlvs(payload[2:])
            for tag, val in tlvs:
                if tag == 0 and len(val) == 32:
                    info = parse_tlv_challenge_rsp(val)
                    info["tsn"] = tsn
                    info["status"] = payload[1]
                    info["tlvs"] = tlvs
                    return info
        except ValueError:
            pass
    elif len(payload) == 2 and payload[1] != ZDP_SUCCESS:
        return {"tsn": tsn, "status": payload[1], "tlvs": []}
    tlvs = decode_tlvs(payload[1:])
    for tag, val in tlvs:
        if tag == 0 and len(val) == 32:
            info = parse_tlv_challenge_rsp(val)
            info["tsn"] = tsn
            info["status"] = ZDP_SUCCESS
            info["tlvs"] = tlvs
            return info
    raise ValueError("Security_Challenge_rsp missing APS Frame Counter Response TLV")


# --- ZCL 8 Frame Helpers ---


def build_zcl_frame(cmd_id, seq, payload=b"", cluster_specific=False,
                    direction_to_client=False, disable_default_rsp=True,
                    mfg_code=None):
    """Build a ZCL 8 frame (header + payload)."""
    fc = (1 if cluster_specific else 0)
    if mfg_code is not None:
        fc |= 0x04
    if direction_to_client:
        fc |= 0x08
    if disable_default_rsp:
        fc |= 0x10
    hdr = bytearray([fc])
    if mfg_code is not None:
        hdr.extend((mfg_code & 0xFFFF).to_bytes(2, "little"))
    hdr.append(seq & 0xFF)
    hdr.append(cmd_id & 0xFF)
    return bytes(hdr) + bytes(payload)


def parse_zcl_frame(data):
    """Parse a ZCL 8 frame into header fields and command payload."""
    data = bytes(data)
    if len(data) < 3:
        raise ValueError("ZCL frame too short")
    fc = data[0]
    pos = 1
    mfg_code = None
    if fc & 0x04:
        if len(data) < 5:
            raise ValueError("ZCL mfg-specific frame too short")
        mfg_code = int.from_bytes(data[1:3], "little")
        pos = 3
    seq = data[pos]
    cmd_id = data[pos + 1]
    return {
        "frame_control": fc,
        "cluster_specific": bool(fc & 0x03),
        "mfg_code": mfg_code,
        "direction_to_client": bool(fc & 0x08),
        "disable_default_rsp": bool(fc & 0x10),
        "seq": seq,
        "cmd_id": cmd_id,
        "payload": data[pos + 2:],
    }


def encode_zcl_char_string(text):
    raw = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    if len(raw) > 254:
        raw = raw[:254]
    return bytes([len(raw)]) + raw


def build_zcl_read_attr_req(seq, attr_ids):
    payload = b"".join((a & 0xFFFF).to_bytes(2, "little") for a in attr_ids)
    return build_zcl_frame(ZCL_CMD_READ_ATTR, seq, payload,
                           cluster_specific=False, direction_to_client=False,
                           disable_default_rsp=False)


def build_zcl_read_attr_rsp(seq, records):
    """Build ZCL Read Attributes Response (0x01).

    Each record is (attr_id, status) or (attr_id, ZCL_STATUS_SUCCESS, type_id, raw_bytes).
    """
    out = bytearray()
    for rec in records:
        attr_id = rec[0] & 0xFFFF
        status = rec[1] & 0xFF
        out.extend(attr_id.to_bytes(2, "little"))
        out.append(status)
        if status == ZCL_STATUS_SUCCESS:
            out.append(rec[2] & 0xFF)
            out.extend(bytes(rec[3]))
    return build_zcl_frame(ZCL_CMD_READ_ATTR_RSP, seq, bytes(out),
                           cluster_specific=False, direction_to_client=True,
                           disable_default_rsp=True)


def build_zcl_default_rsp(seq, orig_cmd_id, status=ZCL_STATUS_SUCCESS):
    """Build ZCL Default Response (0x0B)."""
    return build_zcl_frame(ZCL_CMD_DEFAULT_RSP, seq,
                           bytes([orig_cmd_id & 0xFF, status & 0xFF]),
                           cluster_specific=False, direction_to_client=True,
                           disable_default_rsp=True)


_ZCL_FIXED_TYPE_SIZES = {
    0x08: 1, 0x09: 2, 0x0A: 3, 0x0B: 4, 0x0F: 8,
    0x10: 1,
    0x18: 1, 0x19: 2, 0x1A: 3, 0x1B: 4, 0x1F: 8,
    0x20: 1, 0x21: 2, 0x22: 3, 0x23: 4, 0x24: 5, 0x25: 6, 0x26: 7, 0x27: 8,
    0x28: 1, 0x29: 2, 0x2A: 3, 0x2B: 4, 0x2C: 5, 0x2D: 6, 0x2E: 7, 0x2F: 8,
    0x30: 1, 0x31: 2,
    0x38: 2, 0x39: 4, 0x3A: 8,
    0xE0: 4, 0xE1: 4, 0xE2: 4,
    0xE8: 2, 0xE9: 2,
    0xF0: 8, 0xF1: 16,
}


def zcl_is_analog_type(type_id):
    """Return True if ZCL data type carries reportable_change in ConfigReport."""
    t = type_id & 0xFF
    return ((0x20 <= t <= 0x2F) or (0x38 <= t <= 0x3A) or
            (0xE0 <= t <= 0xE2))


def zcl_attr_value_len(type_id, data, pos=0):
    """Return total byte length of a ZCL attribute value starting at data[pos:]."""
    t = type_id & 0xFF
    if t in _ZCL_FIXED_TYPE_SIZES:
        n = _ZCL_FIXED_TYPE_SIZES[t]
        if pos + n > len(data):
            raise ValueError(f"truncated ZCL value for type 0x{t:02x}")
        return n
    if t in (0x41, 0x42):
        if pos >= len(data):
            raise ValueError("truncated ZCL string length")
        slen = data[pos]
        if slen == 0xFF:
            return 1
        if pos + 1 + slen > len(data):
            raise ValueError("truncated ZCL string payload")
        return 1 + slen
    if t in (0x43, 0x44):
        if pos + 2 > len(data):
            raise ValueError("truncated ZCL long string length")
        slen = int.from_bytes(data[pos:pos + 2], "little")
        if slen == 0xFFFF:
            return 2
        if pos + 2 + slen > len(data):
            raise ValueError("truncated ZCL long string payload")
        return 2 + slen
    raise ValueError(f"unsupported ZCL data type 0x{t:02x}")


def decode_zcl_attr_value(type_id, raw_bytes):
    """Decode common ZCL scalar/string attribute bytes into a Python value."""
    t = type_id & 0xFF
    b = bytes(raw_bytes)
    if t == ZCL_TYPE_BOOL:
        return bool(b[0])
    if 0x20 <= t <= 0x27 or t in (0x30, 0x31):
        return int.from_bytes(b, "little", signed=False)
    if 0x28 <= t <= 0x2F:
        return int.from_bytes(b, "little", signed=True)
    if t == ZCL_TYPE_CHAR_STR:
        if not b or b[0] == 0xFF:
            return None
        return b[1:1 + b[0]].decode("utf-8", errors="replace")
    if t == 0x41:
        if not b or b[0] == 0xFF:
            return None
        return b[1:1 + b[0]]
    return b


def parse_zcl_read_attr_rsp(payload):
    """Parse ZCL Read Attributes Response (0x01) payload into record dicts."""
    data = bytes(payload)
    pos = 0
    out = []
    while pos < len(data):
        if pos + 3 > len(data):
            raise ValueError("truncated ZCL Read Attributes Response record")
        attr_id = int.from_bytes(data[pos:pos + 2], "little")
        status = data[pos + 2]
        pos += 3
        rec = {"attr_id": attr_id, "status": status, "type_id": None,
               "raw": b"", "value": None}
        if status == ZCL_STATUS_SUCCESS:
            if pos >= len(data):
                raise ValueError("truncated ZCL Read Attributes Response type")
            type_id = data[pos]
            pos += 1
            vlen = zcl_attr_value_len(type_id, data, pos)
            raw = data[pos:pos + vlen]
            pos += vlen
            rec["type_id"] = type_id
            rec["raw"] = raw
            rec["value"] = decode_zcl_attr_value(type_id, raw)
        out.append(rec)
    return out


def parse_zcl_config_report_req(payload):
    """Parse ZCL Configure Reporting (0x06) payload into configuration dicts."""
    data = bytes(payload)
    pos = 0
    records = []
    while pos < len(data):
        if pos + 3 > len(data):
            raise ValueError("truncated ZCL Configure Reporting record")
        direction = data[pos]
        attr_id = int.from_bytes(data[pos + 1:pos + 3], "little")
        pos += 3
        if direction == 0x00:
            if pos + 5 > len(data):
                raise ValueError("truncated ZCL Configure Reporting intervals")
            data_type = data[pos]
            min_interval = int.from_bytes(data[pos + 1:pos + 3], "little")
            max_interval = int.from_bytes(data[pos + 3:pos + 5], "little")
            pos += 5
            rep_change = None
            if zcl_is_analog_type(data_type):
                clen = zcl_attr_value_len(data_type, data, pos)
                raw_chg = data[pos:pos + clen]
                pos += clen
                rep_change = decode_zcl_attr_value(data_type, raw_chg)
            records.append({
                "direction": direction,
                "attr_id": attr_id,
                "data_type": data_type,
                "min_interval": min_interval,
                "max_interval": max_interval,
                "reportable_change": rep_change,
            })
        elif direction == 0x01:
            if pos + 2 > len(data):
                raise ValueError("truncated ZCL Configure Reporting timeout")
            timeout = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
            records.append({
                "direction": direction,
                "attr_id": attr_id,
                "timeout": timeout,
            })
        else:
            raise ValueError(f"invalid ZCL reporting direction 0x{direction:02x}")
    return records


def build_zcl_config_report_rsp(seq, status=ZCL_STATUS_SUCCESS,
                                failed_records=None):
    """Build ZCL Configure Reporting Response (0x07).

    Per ZCL §2.5.8.1.2, when all attributes are configured successfully,
    a single SUCCESS status octet is returned with direction/attr_id omitted.
    """
    if not failed_records and status == ZCL_STATUS_SUCCESS:
        body = bytes([ZCL_STATUS_SUCCESS])
    else:
        out = bytearray()
        for st, direction, attr_id in (failed_records or ()):
            out.append(st & 0xFF)
            out.append(direction & 0xFF)
            out.extend((attr_id & 0xFFFF).to_bytes(2, "little"))
        body = bytes(out) if out else bytes([status & 0xFF])
    return build_zcl_frame(ZCL_CMD_CONFIG_REPORT_RSP, seq, body,
                           cluster_specific=False, direction_to_client=True,
                           disable_default_rsp=True)


def build_zcl_report_attr(seq, reports, disable_default_rsp=True):
    """Build ZCL Report Attributes (0x0A).

    Each item in reports is (attr_id, type_id, raw_bytes).
    """
    out = bytearray()
    for attr_id, type_id, raw_bytes in reports:
        out.extend((attr_id & 0xFFFF).to_bytes(2, "little"))
        out.append(type_id & 0xFF)
        out.extend(bytes(raw_bytes))
    return build_zcl_frame(ZCL_CMD_REPORT_ATTR, seq, bytes(out),
                           cluster_specific=False, direction_to_client=True,
                           disable_default_rsp=disable_default_rsp)


def parse_zcl_report_attr(payload):
    """Parse ZCL Report Attributes (0x0A) payload into report dicts."""
    data = bytes(payload)
    pos = 0
    out = []
    while pos < len(data):
        if pos + 3 > len(data):
            raise ValueError("truncated ZCL Report Attributes record")
        attr_id = int.from_bytes(data[pos:pos + 2], "little")
        type_id = data[pos + 2]
        pos += 3
        vlen = zcl_attr_value_len(type_id, data, pos)
        raw = data[pos:pos + vlen]
        pos += vlen
        out.append({
            "attr_id": attr_id,
            "type_id": type_id,
            "raw": raw,
            "value": decode_zcl_attr_value(type_id, raw),
        })
    return out


def build_aps_ack_frame(aps):
    """Build an unencrypted APS ACK frame answering a parsed APS header.

    Data-frame ACKs (fc=0x02) swap src_ep/dst_ep and echo cluster, profile,
    and counter.  Command-frame ACKs (fc=0x12) echo only the APS counter.
    """
    typ = aps["type"]
    counter = (aps["counter"] or 0) & 0xFF
    if typ == 1:
        return bytes([0x12, counter])
    if typ == 0:
        dst_ep = (aps.get("src_ep") or 0) & 0xFF
        src_ep = (aps.get("dst_ep") or 0) & 0xFF
        cluster_id = (aps.get("cluster_id") or 0) & 0xFFFF
        profile_id = (aps.get("profile_id") or 0) & 0xFFFF
        return (bytes([0x02, dst_ep]) +
                cluster_id.to_bytes(2, "little") +
                profile_id.to_bytes(2, "little") +
                bytes([src_ep, counter]))
    raise ValueError(f"cannot build APS ACK for APS type {typ}")


# --- ZDO Active EP / Simple Descriptor / Bind Helpers ---


def build_power_desc_rsp_payload(tsn, nwk_addr, power_desc=0xC121,
                                 status=ZDP_SUCCESS):
    """Build ZDO Power_Desc_rsp (0x8003) payload.

    Default 0xC121 encodes a sleepy battery device (synchronized/periodic
    power mode, disposable battery available & active, 100% level).
    """
    if status != ZDP_SUCCESS:
        return (bytes([tsn & 0xFF, status & 0xFF]) +
                (nwk_addr & 0xFFFF).to_bytes(2, "little"))
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            (nwk_addr & 0xFFFF).to_bytes(2, "little") +
            (power_desc & 0xFFFF).to_bytes(2, "little"))


def parse_bind_req_payload(payload):
    """Parse ZDO Bind_req (0x0021) or Unbind_req (0x0022) payload."""
    data = bytes(payload)
    if len(data) < 13:
        raise ValueError("Bind_req payload too short")
    tsn = data[0]
    src_ieee = int.from_bytes(data[1:9], "little")
    src_ep = data[9]
    cluster_id = int.from_bytes(data[10:12], "little")
    dst_mode = data[12]
    dst_group = None
    dst_ieee = None
    dst_ep = None
    if dst_mode == 0x01:
        if len(data) < 15:
            raise ValueError("truncated group Bind_req")
        dst_group = int.from_bytes(data[13:15], "little")
    elif dst_mode == 0x03:
        if len(data) < 22:
            raise ValueError("truncated extended Bind_req")
        dst_ieee = int.from_bytes(data[13:21], "little")
        dst_ep = data[21]
    else:
        raise ValueError(f"unsupported Bind_req dst_addr_mode 0x{dst_mode:02x}")
    return {
        "tsn": tsn,
        "src_ieee": src_ieee,
        "src_ep": src_ep,
        "cluster_id": cluster_id,
        "dst_mode": dst_mode,
        "dst_group": dst_group,
        "dst_ieee": dst_ieee,
        "dst_ep": dst_ep,
    }


def build_bind_rsp_payload(tsn, status=ZDP_SUCCESS):
    """Build ZDO Bind_rsp (0x8021) or Unbind_rsp (0x8022) payload."""
    return bytes([tsn & 0xFF, status & 0xFF])


def build_active_ep_req_payload(tsn, nwk_addr):
    return bytes([tsn & 0xFF]) + (nwk_addr & 0xFFFF).to_bytes(2, "little")


def build_active_ep_rsp_payload(tsn, nwk_addr, endpoints, status=ZDP_SUCCESS):
    eps = bytes(ep & 0xFF for ep in endpoints)
    if status != ZDP_SUCCESS:
        return bytes([tsn & 0xFF, status & 0xFF]) + (nwk_addr & 0xFFFF).to_bytes(2, "little") + b"\x00"
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            (nwk_addr & 0xFFFF).to_bytes(2, "little") +
            bytes([len(eps)]) + eps)


def build_simple_desc_req_payload(tsn, nwk_addr, endpoint):
    return (bytes([tsn & 0xFF]) +
            (nwk_addr & 0xFFFF).to_bytes(2, "little") +
            bytes([endpoint & 0xFF]))


def build_simple_desc_rsp_payload(tsn, nwk_addr, endpoint, profile_id,
                                  device_id, in_clusters, out_clusters=(),
                                  device_version=1, status=ZDP_SUCCESS):
    if status != ZDP_SUCCESS:
        return (bytes([tsn & 0xFF, status & 0xFF]) +
                (nwk_addr & 0xFFFF).to_bytes(2, "little") + b"\x00")
    inc = list(in_clusters)
    outc = list(out_clusters)
    desc = bytearray([endpoint & 0xFF])
    desc.extend((profile_id & 0xFFFF).to_bytes(2, "little"))
    desc.extend((device_id & 0xFFFF).to_bytes(2, "little"))
    desc.append(device_version & 0x0F)
    desc.append(len(inc) & 0xFF)
    for cid in inc:
        desc.extend((cid & 0xFFFF).to_bytes(2, "little"))
    desc.append(len(outc) & 0xFF)
    for cid in outc:
        desc.extend((cid & 0xFFFF).to_bytes(2, "little"))
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            (nwk_addr & 0xFFFF).to_bytes(2, "little") +
            bytes([len(desc)]) + bytes(desc))


# --- R23.2 Beacon (with Beacon Appendix TLVs) & NWK Commissioning ---


def build_beacon_frame(seq, pan, src_short, ext_pan_id, pan_coordinator=True,
                       assoc_permit=True, stack_profile=2, protocol_version=2,
                       router_capacity=True, device_depth=0,
                       end_device_capacity=True, tx_offset=0xFFFFFF,
                       update_id=0, appendix_tlvs=b""):
    """Build an IEEE 802.15.4 Zigbee Beacon PSDU (without FCS).

    Appends optional Core R23.2 Beacon Appendix TLVs (§3.6.8) immediately
    after the 15-byte Zigbee Beacon Info Field.
    """
    # MAC FC: type=0 (beacon), src_mode=2 (short), dst_mode=0
    mac_hdr = (bytes([0x00, 0x80, seq & 0xFF]) +
               (pan & 0xFFFF).to_bytes(2, "little") +
               (src_short & 0xFFFF).to_bytes(2, "little"))
    sf = 0x0FFF | (0x4000 if pan_coordinator else 0) | (0x8000 if assoc_permit else 0)
    bcn_hdr = sf.to_bytes(2, "little") + bytes([0x00, 0x00])  # GTS=0, Pending=0
    b1 = (stack_profile & 0x0F) | ((protocol_version & 0x0F) << 4)
    b2 = ((0x04 if router_capacity else 0) |
          ((device_depth & 0x0F) << 3) |
          (0x80 if end_device_capacity else 0))
    zb_info = (bytes([0x00, b1, b2]) +
               (ext_pan_id & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") +
               (tx_offset & 0xFFFFFF).to_bytes(3, "little") +
               bytes([update_id & 0xFF]))
    return mac_hdr + bcn_hdr + zb_info + bytes(appendix_tlvs)


def parse_beacon_payload(payload):
    """Parse IEEE 802.15.4 beacon payload including R23 Beacon Appendix TLVs."""
    payload = bytes(payload)
    if len(payload) < 4:
        raise ValueError("beacon payload too short")
    sf = int.from_bytes(payload[0:2], "little")
    gts = payload[2]
    gts_count = gts & 0x07
    pos = 3 + (1 + gts_count * 3 if gts_count else 0)
    if pos >= len(payload):
        raise ValueError("truncated beacon pending spec")
    pend = payload[pos]
    pos += 1 + (pend & 0x07) * 2 + ((pend >> 4) & 0x07) * 8
    if pos + 15 > len(payload):
        raise ValueError("truncated Zigbee beacon info")
    zb = payload[pos:]
    out = {
        "superframe_spec": sf,
        "pan_coordinator": bool(sf & 0x4000),
        "association_permit": bool(sf & 0x8000),
        "protocol_id": zb[0],
        "stack_profile": zb[1] & 0x0F,
        "protocol_version": (zb[1] >> 4) & 0x0F,
        "router_capacity": bool(zb[2] & 0x04),
        "device_depth": (zb[2] >> 3) & 0x0F,
        "end_device_capacity": bool(zb[2] & 0x80),
        "ext_pan_id": int.from_bytes(zb[3:11], "little"),
        "tx_offset": int.from_bytes(zb[11:14], "little"),
        "update_id": zb[14],
        "appendix_tlvs": [],
        "r23": False,
        "router_info": None,
        "supported_key_neg": None,
    }
    if len(zb) > 15:
        tlvs = decode_tlvs(zb[15:])
        out["appendix_tlvs"] = tlvs
        out["r23"] = True
        for tag, val in tlvs:
            if tag == TLV_ROUTER_INFO:
                out["router_info"] = parse_tlv_router_info(val)
            elif tag == TLV_SUPPORTED_KEY_NEG:
                out["supported_key_neg"] = parse_tlv_supported_key_neg(val)
    return out


def build_nwk_comm_req_frame(pan, parent_short, src_short, src_ext, capability,
                             nwk_seq, mac_seq, comm_type=0x00,
                             joiner_tlvs=b"", outer_tlvs=b"",
                             dst_ext=None, net_key=None, key_seq=0,
                             frame_counter=0):
    """Build a Core R23.2 Network Commissioning Request (0x0e) PSDU (§3.4.14)."""
    # NWK FC: type=1 (cmd), ver=2, src_ieee=1, optional dst_ieee=1, optional sec
    nwk_fc = 0x0009 | 0x1000  # type=1, ver=2 (0x08), src_ieee=1 (0x1000)
    if dst_ext is not None:
        nwk_fc |= 0x0800
    if net_key is not None:
        nwk_fc |= 0x0200
    nwk_hdr = bytearray(nwk_fc.to_bytes(2, "little"))
    nwk_hdr.extend((parent_short & 0xFFFF).to_bytes(2, "little"))
    nwk_hdr.extend((src_short & 0xFFFF).to_bytes(2, "little"))
    nwk_hdr.append(0x01)  # radius = 1 per §3.4.14.2
    nwk_hdr.append(nwk_seq & 0xFF)
    if dst_ext is not None:
        nwk_hdr.extend((dst_ext & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
    nwk_hdr.extend((src_ext & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
    payload = bytearray([NWK_CMD_COMMISSIONING_REQ, comm_type & 0xFF, capability & 0xFF])
    if joiner_tlvs:
        payload.extend(tlv_joiner_encap(joiner_tlvs))
    if outer_tlvs:
        payload.extend(outer_tlvs)
    if net_key is not None:
        nwk_frame = nwk_encrypt(net_key, bytes(nwk_hdr), bytes(payload), 5,
                                key_seq & 0xFF, frame_counter, src_ext)
    else:
        nwk_frame = bytes(nwk_hdr) + bytes(payload)
    mac_hdr = (bytes([0x61, 0x88, mac_seq & 0xFF]) +
               (pan & 0xFFFF).to_bytes(2, "little") +
               (parent_short & 0xFFFF).to_bytes(2, "little") +
               (src_short & 0xFFFF).to_bytes(2, "little"))
    return mac_hdr + nwk_frame


def parse_nwk_comm_req_payload(payload):
    """Parse NWK Commissioning Request payload starting at cmd_id 0x0e."""
    payload = bytes(payload)
    if len(payload) < 3 or payload[0] != NWK_CMD_COMMISSIONING_REQ:
        raise ValueError("not a NWK Commissioning Request")
    tlvs = decode_tlvs(payload[3:]) if len(payload) > 3 else []
    joiner_tlvs = []
    for tag, val in tlvs:
        if tag == TLV_JOINER_ENCAP:
            joiner_tlvs = decode_tlvs(val, in_encap=True)
    return {
        "cmd_id": payload[0],
        "comm_type": payload[1],
        "capability": payload[2],
        "tlvs": tlvs,
        "joiner_tlvs": joiner_tlvs,
    }


def build_nwk_comm_rsp_frame(pan, dst_short, src_short, dst_ext, src_ext,
                             assigned_short, status, nwk_seq, mac_seq,
                             net_key=None, key_seq=0, frame_counter=0):
    """Build a Core R23.2 Network Commissioning Response (0x0f) PSDU (§3.4.15)."""
    nwk_fc = 0x0009 | 0x0800 | 0x1000  # type=1, ver=2, dst_ieee=1, src_ieee=1
    if net_key is not None:
        nwk_fc |= 0x0200
    nwk_hdr = (nwk_fc.to_bytes(2, "little") +
               (dst_short & 0xFFFF).to_bytes(2, "little") +
               (src_short & 0xFFFF).to_bytes(2, "little") +
               bytes([0x01, nwk_seq & 0xFF]) +
               (dst_ext & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") +
               (src_ext & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
    payload = (bytes([NWK_CMD_COMMISSIONING_RSP]) +
               (assigned_short & 0xFFFF).to_bytes(2, "little") +
               bytes([status & 0xFF]))
    if net_key is not None:
        nwk_frame = nwk_encrypt(net_key, nwk_hdr, payload, 5,
                                key_seq & 0xFF, frame_counter, src_ext)
    else:
        nwk_frame = nwk_hdr + payload
    mac_hdr = (bytes([0x61, 0x88, mac_seq & 0xFF]) +
               (pan & 0xFFFF).to_bytes(2, "little") +
               (dst_short & 0xFFFF).to_bytes(2, "little") +
               (src_short & 0xFFFF).to_bytes(2, "little"))
    return mac_hdr + nwk_frame


def parse_nwk_comm_rsp_payload(payload):
    """Parse NWK Commissioning Response payload starting at cmd_id 0x0f."""
    payload = bytes(payload)
    if len(payload) < 4 or payload[0] != NWK_CMD_COMMISSIONING_RSP:
        raise ValueError("not a NWK Commissioning Response")
    return {
        "cmd_id": payload[0],
        "nwk_addr": int.from_bytes(payload[1:3], "little"),
        "status": payload[3],
    }


def select_key_negotiation_method(peer_proto_mask, peer_secret_mask,
                                  local_proto_mask, local_secret_mask,
                                  allow_anonymous=False,
                                  prefer_proto=None):
    """Select (protocol, secret) per Core R23.2 / BDB 3.1 §5.6.4.

    Returns (proto, secret) where proto is KEY_NEG_PROTO_* and secret is
    PSK_*, or (KEY_NEG_PROTO_STATIC, 0xFF) if only static Z3 TCLK is
    mutually available.
    """
    common_protos = peer_proto_mask & local_proto_mask
    common_secrets = peer_secret_mask & local_secret_mask

    proto_order = [KEY_NEG_PROTO_SPEKE_SHA256, KEY_NEG_PROTO_SPEKE_MMO]
    if prefer_proto in (KEY_NEG_PROTO_SPEKE_MMO, KEY_NEG_PROTO_SPEKE_SHA256):
        proto_order = [prefer_proto] + [p for p in proto_order if p != prefer_proto]

    secret_order = [
        (PSK_MASK_INSTALL_CODE, PSK_INSTALL_CODE),
        (PSK_MASK_PASSCODE, PSK_PASSCODE),
        (PSK_MASK_AUTH_TOKEN, PSK_AUTH_TOKEN),
        (PSK_MASK_BASIC_ACCESS, PSK_BASIC_ACCESS),
        (PSK_MASK_ADMIN_ACCESS, PSK_ADMIN_ACCESS),
    ]
    chosen_secret = None
    for bit, enum_val in secret_order:
        if common_secrets & bit:
            chosen_secret = enum_val
            break
    if chosen_secret is None and allow_anonymous:
        chosen_secret = PSK_ANONYMOUS

    if chosen_secret is not None:
        for proto in proto_order:
            bit = (KEY_NEG_MASK_SPEKE_SHA256
                   if proto == KEY_NEG_PROTO_SPEKE_SHA256
                   else KEY_NEG_MASK_SPEKE_MMO)
            if common_protos & bit:
                return proto, chosen_secret

    if common_protos & KEY_NEG_MASK_STATIC:
        return KEY_NEG_PROTO_STATIC, PSK_ANONYMOUS
    return None, None
