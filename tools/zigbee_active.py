#!/usr/bin/env python3
"""Active IEEE 802.15.4 / Zigbee MAC commands on an ESP32-C3 SDR board.

The custom C3 firmware transmits a PSDU with ZBTX FRAME (DATV-exact TX path)
and captures the immediate ACK, then ZBSNIFF captures following responses.
This tool adds Zigbee channel -> frequency mapping and beacon/association
command framing so active tests cannot accidentally use the Wi-Fi channel
centre (e.g. 2462 MHz instead of Zigbee channel 11 = 2405 MHz).

Examples:
    python3 tools/zigbee_active.py --port /dev/ttyACM0 beacons --channel 11
    python3 tools/zigbee_active.py --port /dev/ttyACM0 assoc --channel 11 \
        --pan 0x8db8 --dst 0x7008 --ext 0x1122334455667788
    python3 tools/zigbee_active.py --port /dev/ttyACM0 join --channel 11 \
        --pan 0x8db8 --dst 0x7008 --ext 0x1122334455667788
    python3 tools/zigbee_active.py --port /dev/ttyACM0 tx --channel 11 \
        --hex 6388ecb88d0870456404
"""

import argparse
import hashlib
import os
import queue
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import esp_sdr_capture as cap  # noqa: E402
import zigbee_crypto as zc  # noqa: E402


def channel_to_freq(channel):
    if not 11 <= channel <= 26:
        raise argparse.ArgumentTypeError(f"invalid Zigbee channel {channel}")
    return 2405 + 5 * (channel - 11)


def parse_fields(line):
    """Parse key=value tokens from a ZBFRAME/ZBTX reply line."""
    fields = {}
    for token in line.split()[1:]:
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields


def parse_mac_psdu(psdu):
    """Parse an 802.15.4 PSDU (including FCS) enough for Zigbee joins."""
    end = len(psdu) - 2
    if end < 2:
        raise ValueError("short PSDU")
    fc = int.from_bytes(psdu[0:2], "little")
    typ = fc & 7
    pos = 2
    seq = None
    if not ((fc >> 8) & 1):
        seq = psdu[pos]
        pos += 1
    dst_mode = (fc >> 10) & 3
    src_mode = (fc >> 14) & 3
    pan_compress = bool((fc >> 6) & 1)
    beacon = typ == 0
    dst_pan = None
    src_pan = None
    dst = None
    src = None
    if not beacon and dst_mode:
        dst_pan = int.from_bytes(psdu[pos:pos + 2], "little")
        pos += 2
        n = 2 if dst_mode == 2 else 8
        dst = int.from_bytes(psdu[pos:pos + n], "little")
        pos += n
    if src_mode:
        src_pan_present = beacon or not pan_compress or dst_pan is None
        if src_pan_present:
            src_pan = int.from_bytes(psdu[pos:pos + 2], "little")
            pos += 2
        else:
            src_pan = dst_pan
        n = 2 if src_mode == 2 else 8
        src = int.from_bytes(psdu[pos:pos + n], "little")
        pos += n
    if pos > end:
        raise ValueError("truncated MAC header")
    return {
        "fc": fc,
        "type": typ,
        "seq": seq,
        "src_mode": src_mode,
        "dst_mode": dst_mode,
        "src": src,
        "dst": dst,
        "dst_pan": dst_pan,
        "header_len": pos,
        "payload": psdu[pos:end],
    }


def parse_nwk_header(data):
    if len(data) < 8:
        raise ValueError("short NWK header")
    fc = int.from_bytes(data[0:2], "little")
    typ = fc & 3
    security = bool((fc >> 9) & 1)
    dst_ieee_present = bool((fc >> 11) & 1)
    src_ieee_present = bool((fc >> 12) & 1)
    multicast = bool((fc >> 8) & 1)
    source_route = bool((fc >> 10) & 1)
    pos = 2
    dst = int.from_bytes(data[pos:pos + 2], "little")
    pos += 2
    src = int.from_bytes(data[pos:pos + 2], "little")
    pos += 2
    radius = data[pos]
    pos += 1
    seq = data[pos]
    pos += 1
    dst_ieee = None
    if dst_ieee_present:
        if pos + 8 > len(data):
            raise ValueError("truncated NWK dst IEEE")
        dst_ieee = int.from_bytes(data[pos:pos + 8], "little")
        pos += 8
    src_ieee = None
    if src_ieee_present:
        if pos + 8 > len(data):
            raise ValueError("truncated NWK src IEEE")
        src_ieee = int.from_bytes(data[pos:pos + 8], "little")
        pos += 8
    if multicast:
        pos += 1
    if source_route:
        count = data[pos]
        pos += 2 + 2 * count
    if pos > len(data):
        raise ValueError("truncated NWK header")
    return {
        "fc": fc,
        "type": typ,
        "security": security,
        "dst": dst,
        "src": src,
        "radius": radius,
        "seq": seq,
        "dst_ieee": dst_ieee,
        "src_ieee": src_ieee,
        "header_len": pos,
        "payload": data[pos:],
    }


def parse_aps_header(data):
    if not data:
        raise ValueError("empty APS")
    fc = data[0]
    typ = fc & 3
    delivery = (fc >> 2) & 3
    ack_format = bool((fc >> 4) & 1)
    ext_hdr_present = bool((fc >> 7) & 1)
    pos = 1
    cmd_id = None
    dst_ep = None
    group_addr = None
    cluster_id = None
    profile_id = None
    src_ep = None
    counter = None
    extended_header = None
    if typ == 0:
        if delivery == 3:
            if pos + 2 > len(data):
                raise ValueError("truncated APS group address")
            group_addr = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
        else:
            if pos >= len(data):
                raise ValueError("truncated APS destination endpoint")
            dst_ep = data[pos]
            pos += 1
        if pos + 6 > len(data):
            raise ValueError("truncated APS data header")
        cluster_id = int.from_bytes(data[pos:pos + 2], "little")
        profile_id = int.from_bytes(data[pos + 2:pos + 4], "little")
        src_ep = data[pos + 4]
        counter = data[pos + 5]
        pos += 6
        if ext_hdr_present:
            extended_header = zc.parse_aps_ext_header(data[pos:], is_ack=False)
            pos += extended_header["header_len"]
    elif typ == 1:
        # APS command header is frame control + APS counter only (spec
        # Figure 2-8); the command id is the first payload octet and is
        # only directly visible when APS security is not enabled.
        if pos >= len(data):
            raise ValueError("truncated APS command")
        counter = data[pos]
        pos += 1
        if ext_hdr_present:
            extended_header = zc.parse_aps_ext_header(data[pos:], is_ack=False)
            pos += extended_header["header_len"]
        if not ((fc >> 5) & 1) and pos < len(data):
            cmd_id = data[pos]
    else:
        if not ack_format and pos + 7 <= len(data):
            dst_ep = data[pos]
            cluster_id = int.from_bytes(data[pos + 1:pos + 3], "little")
            profile_id = int.from_bytes(data[pos + 3:pos + 5], "little")
            src_ep = data[pos + 5]
            counter = data[pos + 6]
            pos += 7
        else:
            if pos >= len(data):
                raise ValueError("truncated APS ACK header")
            counter = data[pos]
            pos += 1
        if ext_hdr_present:
            extended_header = zc.parse_aps_ext_header(data[pos:], is_ack=True)
            pos += extended_header["header_len"]
    if pos > len(data):
        raise ValueError("truncated APS header")
    return {
        "fc": fc,
        "type": typ,
        "delivery": delivery,
        "security": bool((fc >> 5) & 1),
        "ack_req": bool((fc >> 6) & 1),
        "cmd_id": cmd_id,
        "dst_ep": dst_ep,
        "group_addr": group_addr,
        "cluster_id": cluster_id,
        "profile_id": profile_id,
        "src_ep": src_ep,
        "counter": counter,
        "extended_header": extended_header,
        "header_len": pos,
        "payload": data[pos:],
    }


def parse_transport_key_payload(payload):
    """Parse a Transport Key payload after the APS command id.

    R23 figures 4-9/4-10/4-11: network keys carry a sequence number and
    destination/source extended addresses; Trust Center link keys have no
    sequence number; application link keys carry partner address + flag.
    """
    if len(payload) < 17:
        return None
    key_type = payload[0]
    key = payload[1:17]
    pos = 17
    seq = None
    dst_ext = None
    src_ext = None
    partner_ext = None
    initiator = None
    if key_type == 1:
        if len(payload) < 34:
            return None
        seq = payload[17]
        pos = 18
    elif key_type == 4:
        if len(payload) < 33:
            return None
    if key_type == 3:
        if len(payload) < 26:
            return None
        if len(payload) >= pos + 8:
            partner_ext = int.from_bytes(payload[pos:pos + 8], "little")
            pos += 8
        if len(payload) >= pos + 1:
            initiator = payload[pos]
            pos += 1
        return {
            "key_type": key_type,
            "key": key,
            "seq": seq,
            "dst_ext": dst_ext,
            "src_ext": src_ext,
            "partner_ext": partner_ext,
            "initiator": initiator,
        }
    if len(payload) >= pos + 8:
        dst_ext = int.from_bytes(payload[pos:pos + 8], "little")
        pos += 8
    if len(payload) >= pos + 8:
        src_ext = int.from_bytes(payload[pos:pos + 8], "little")
        pos += 8
    return {
        "key_type": key_type,
        "key": key,
        "seq": seq,
        "dst_ext": dst_ext,
        "src_ext": src_ext,
        "partner_ext": partner_ext,
        "initiator": initiator,
    }


def parse_aps_command_payload(payload):
    """Parse a Transport/Request/Verify/Confirm APS command payload.

    ``payload`` includes the APS command identifier as its first octet and
    is the plaintext after any APS security processing.
    """
    if not payload:
        return None
    cmd_id = payload[0]
    body = bytes(payload[1:])
    if cmd_id == 0x05:
        tk = parse_transport_key_payload(body)
        if tk is None:
            return None
        out = {"cmd_id": cmd_id, "cmd": "transport-key"}
        out.update(tk)
        return out
    if cmd_id == 0x08:
        if len(body) < 1:
            return None
        out = {
            "cmd_id": cmd_id,
            "cmd": "request-key",
            "key_type": body[0],
            "partner_ext": None,
        }
        if body[0] == 0x02:
            if len(body) < 9:
                return None
            out["partner_ext"] = int.from_bytes(body[1:9], "little")
        return out
    if cmd_id == 0x0F:
        if len(body) < 25:
            return None
        return {
            "cmd_id": cmd_id,
            "cmd": "verify-key",
            "key_type": body[0],
            "source_ext": int.from_bytes(body[1:9], "little"),
            "hash": body[9:25],
        }
    if cmd_id == 0x10:
        if len(body) < 10:
            return None
        return {
            "cmd_id": cmd_id,
            "cmd": "confirm-key",
            "status": body[0],
            "key_type": body[1],
            "dest_ext": int.from_bytes(body[2:10], "little"),
        }
    if cmd_id == 0x0E:
        if len(body) < 9:
            return None
        return {
            "cmd_id": cmd_id,
            "cmd": "tunnel",
            "dst_ext": int.from_bytes(body[0:8], "little"),
            "inner_aps": body[8:],
        }
    if cmd_id in (zc.APS_CMD_RELAY_DOWNSTREAM, zc.APS_CMD_RELAY_UPSTREAM):
        try:
            rel = zc.parse_aps_relay(cmd_id, body)
        except ValueError:
            return None
        rel["cmd"] = ("relay-downstream"
                      if cmd_id == zc.APS_CMD_RELAY_DOWNSTREAM
                      else "relay-upstream")
        return rel
    return {"cmd_id": cmd_id, "cmd": "unknown", "body": body}


def build_request_key_payload(key_type=0x04, partner_ext=None):
    """Build an APS Request Key payload (R23 Fig 4-15)."""
    out = bytearray([0x08, key_type & 0xFF])
    if key_type == 0x02:
        if partner_ext is None:
            raise ValueError("application Request Key needs a partner address")
        out.extend(partner_ext.to_bytes(8, "little"))
    return bytes(out)


def verify_key_hash(new_link_key):
    """Initiator verify-key hash: keyed hash of the 1-octet domain 0x03."""
    return zc.derive_key(new_link_key, 0x03)


def build_verify_key_payload(key_type, source_ext, new_link_key):
    """Build an APS Verify Key payload (R23 Fig 4-18, APS encryption off)."""
    return (bytes([0x0F, key_type & 0xFF]) +
            source_ext.to_bytes(8, "little") +
            verify_key_hash(new_link_key))


def build_confirm_key_payload(status, key_type, dest_ext):
    """Build an APS Confirm Key payload (R23 Fig 4-19)."""
    return (bytes([0x10, status & 0xFF, key_type & 0xFF]) +
            dest_ext.to_bytes(8, "little"))


def build_node_desc_request_payload(tsn, nwk_addr, tlvs=b""):
    return (bytes([tsn & 0xFF]) + (nwk_addr & 0xFFFF).to_bytes(2, "little") +
            bytes(tlvs))


def parse_node_desc_request_payload(payload):
    payload = bytes(payload)
    if len(payload) < 3:
        raise ValueError("Node_Desc_req payload too short")
    tlvs = zc.decode_tlvs(payload[3:]) if len(payload) > 3 else []
    frag_params = None
    supported_key_neg = None
    for tag, val in tlvs:
        if tag == zc.TLV_FRAG_PARAMS:
            frag_params = zc.parse_tlv_frag_params(val)
        elif tag == zc.TLV_SUPPORTED_KEY_NEG:
            supported_key_neg = zc.parse_tlv_supported_key_neg(val)
    return {
        "tsn": payload[0],
        "nwk_addr": int.from_bytes(payload[1:3], "little"),
        "tlvs": tlvs,
        "frag_params": frag_params,
        "supported_key_neg": supported_key_neg,
    }


def build_node_descriptor(logical_type=2, manufacturer_code=0x1234,
                          stack_rev=23, max_buf=0x50, max_in=0x50,
                          max_out=0x50, mac_cap=0xC0, aps_flags=0,
                          freq_band=0x08, frag_supported=False,
                          primary_tc=False):
    """Build a 13-byte Zigbee Node Descriptor (R23 Table 2-31).

    Byte 0 packs logical type (bits 0..2) and R23 Fragmentation Supported
    (bit 5).  Byte 1 packs APS flags (bits 0..2) and the 5-bit frequency
    band value (bits 3..7; 0b01000 = 2400..2483.5 MHz), so a 2.4 GHz node
    usually has byte 1 = 0x40.  Server mask carries primary TC (bit 0) and
    the stack compliance revision in bits 9..15.
    """
    server_mask = (stack_rev & 0x7F) << 9
    if primary_tc:
        server_mask |= 0x0001
    byte0 = (logical_type & 0x07) | (0x20 if frag_supported else 0)
    byte1 = (aps_flags & 0x07) | ((freq_band & 0x1F) << 3)
    return bytes([
        byte0,
        byte1,
        mac_cap & 0xFF,
    ]) + (manufacturer_code & 0xFFFF).to_bytes(2, "little") + bytes([
        max_buf & 0x7F,
    ]) + (max_in & 0x7FFF).to_bytes(2, "little") + \
        server_mask.to_bytes(2, "little") + \
        (max_out & 0x7FFF).to_bytes(2, "little") + bytes([0x00])


def build_node_desc_response_payload(tsn, status, nwk_addr, node_desc,
                                     tlvs=b""):
    if status != 0:
        return (bytes([tsn & 0xFF, status & 0xFF]) +
                (nwk_addr & 0xFFFF).to_bytes(2, "little"))
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            (nwk_addr & 0xFFFF).to_bytes(2, "little") +
            bytes(node_desc) + bytes(tlvs))


def parse_node_desc_response_payload(payload):
    payload = bytes(payload)
    if len(payload) < 4:
        raise ValueError("Node_Desc_rsp payload too short")
    tsn = payload[0]
    status = payload[1]
    nwk_addr = int.from_bytes(payload[2:4], "little")
    out = {
        "tsn": tsn,
        "status": status,
        "nwk_addr": nwk_addr,
        "node_desc": None,
        "tlvs": [],
        "selected_key_neg": None,
        "frag_params": None,
    }
    if status != 0 or len(payload) < 17:
        return out
    out["node_desc"] = zc.parse_node_descriptor(payload[4:17])
    if len(payload) > 17:
        tlvs = zc.decode_tlvs(payload[17:])
        out["tlvs"] = tlvs
        for tag, val in tlvs:
            if tag == 0 and len(val) >= 10:
                out["selected_key_neg"] = zc.parse_tlv_selected_key_neg(val)
            elif tag == zc.TLV_FRAG_PARAMS:
                out["frag_params"] = zc.parse_tlv_frag_params(val)
    return out


def decrypt_transport_key_from_psdu(psdu_hex, link_key, coord_ext=None,
                                    net_key=None, sec_level=5):
    """Try to decrypt an APS Transport Key command from a ZBFRAME PSDU.

    Handles both NWK-unsecured (initial network key) and NWK-secured
    (post-join link key update when net_key is supplied) frames.
    """
    try:
        psdu = bytes.fromhex(psdu_hex)
        mac = parse_mac_psdu(psdu)
        if mac["type"] != 1:
            return None
        nwk = parse_nwk_header(mac["payload"])
        if nwk["type"] != 0:
            return None
        aps_frame = nwk["payload"]
        if nwk["security"]:
            if net_key is None:
                return None
            aps_frame, _ = zc.nwk_decrypt(net_key, mac["payload"],
                                          nwk["header_len"], sec_level)
        candidates = []
        if coord_ext is not None:
            candidates.append(coord_ext)
        if nwk.get("src_ieee") is not None:
            candidates.append(nwk["src_ieee"])
        if mac["src_mode"] == 3 and mac["src"] is not None:
            candidates.append(mac["src"])
        # Extended-nonce APS frames carry their own source address; the
        # fallback list may legitimately be empty in that case.
        if not candidates:
            candidates.append(None)
        for src_ext in candidates:
            try:
                unwrapped = unwrap_aps_frame(
                    aps_frame, link_key=link_key, sec_level=sec_level,
                    fallback_src_ext=src_ext, unwrap_relay=True)
            except (ValueError, IndexError):
                continue
            aps = unwrapped["aps"]
            plain = unwrapped["plain"]
            if aps["type"] != 1 or not plain or plain[0] != 0x05:
                continue
            tk = parse_transport_key_payload(plain[1:])
            if tk:
                return tk
    except (ValueError, IndexError):
        return None
    return None


def _decrypt_aps_with_keys(aps_frame, aps, link_keys, sec_level, aps_src):
    if not link_keys:
        raise ValueError("link key required")
    last_err = None
    for lk in link_keys:
        if lk is None:
            continue
        try:
            return zc.aps_decrypt(lk, aps_frame, aps["header_len"],
                                  aps["fc"], sec_level, aps_src)
        except ValueError as exc:
            last_err = exc
    raise last_err if last_err is not None else ValueError("link key required")


def unwrap_aps_frame(aps_frame, link_key=None, sec_level=5,
                     fallback_src_ext=None, unwrap_relay=True):
    """Parse and decrypt an APS frame, transparently unwrapping R23 APS Relay.

    ``link_key`` may be a single 16-byte key, None, or an iterable of candidate
    keys. Returns a dict containing aps, aps_aux, plain, and relay metadata.
    """
    if link_key is None:
        key_list = []
    elif isinstance(link_key, (bytes, bytearray)):
        key_list = [bytes(link_key)]
    else:
        key_list = [bytes(k) for k in link_key if k is not None]

    aps = parse_aps_header(aps_frame)
    aps_aux = None
    plain = aps["payload"]
    if aps["security"]:
        plain, aps_aux = _decrypt_aps_with_keys(
            aps_frame, aps, key_list, sec_level, fallback_src_ext)
    elif (unwrap_relay and aps["type"] == 1 and
          aps["cmd_id"] in (zc.APS_CMD_RELAY_DOWNSTREAM,
                            zc.APS_CMD_RELAY_UPSTREAM)):
        rel = zc.parse_aps_relay(aps["cmd_id"], aps["payload"][1:])
        inner_src = fallback_src_ext
        if aps["cmd_id"] == zc.APS_CMD_RELAY_UPSTREAM and inner_src is None:
            inner_src = rel["eui64"]
        inner = unwrap_aps_frame(
            rel["inner_aps"], link_key=key_list, sec_level=sec_level,
            fallback_src_ext=inner_src, unwrap_relay=False)
        inner["relayed"] = True
        inner["relay_cmd"] = aps["cmd_id"]
        inner["relay_eui64"] = rel["eui64"]
        inner["outer_aps"] = aps
        return inner
    return {
        "aps": aps,
        "aps_aux": aps_aux,
        "plain": plain,
        "relayed": False,
        "relay_cmd": None,
        "relay_eui64": None,
        "outer_aps": None,
    }


def decrypt_nwk_aps_psdu(psdu_hex, net_key, link_key=None, sec_level=5,
                         src_ext=None, unwrap_relay=True):
    """Decrypt a Zigbee NWK/APS data or command frame from its PSDU.

    Supports both NWK-secured and pre-NWK-key unencrypted NWK frames, and
    transparently unwraps Core R23.2 APS Relay Downstream (0x11) / Upstream
    (0x12) envelopes when ``unwrap_relay`` is True.
    """
    psdu = bytes.fromhex(psdu_hex)
    mac = parse_mac_psdu(psdu)
    if mac["type"] != 1:
        raise ValueError("not a data frame")
    nwk = parse_nwk_header(mac["payload"])
    if nwk["type"] != 0:
        raise ValueError("not a data NWK frame")
    aps_frame = nwk["payload"]
    nwk_aux = None
    if nwk["security"]:
        if net_key is None:
            raise ValueError("network key required")
        aps_frame, nwk_aux = zc.nwk_decrypt(net_key, mac["payload"],
                                            nwk["header_len"], sec_level)
    aps_src = src_ext
    if mac["src_mode"] == 3 and mac["src"] is not None:
        aps_src = mac["src"]
    elif nwk.get("src_ieee") is not None:
        aps_src = nwk["src_ieee"]
    unwrapped = unwrap_aps_frame(
        aps_frame, link_key=link_key, sec_level=sec_level,
        fallback_src_ext=aps_src, unwrap_relay=unwrap_relay)
    out = {
        "mac": mac,
        "nwk": nwk,
        "nwk_aux": nwk_aux,
        "aps": unwrapped["aps"],
        "aps_aux": unwrapped["aps_aux"],
        "plain": unwrapped["plain"],
        "relayed": unwrapped["relayed"],
        "relay_cmd": unwrapped["relay_cmd"],
        "relay_eui64": unwrapped["relay_eui64"],
        "outer_aps": unwrapped["outer_aps"],
    }
    return out


def build_aps_data_frame(cluster, payload, aps_counter, profile=0x0000,
                         dst_ep=0, src_ep=0, aps_security=False,
                         link_key=None, aps_key_id=0, aps_frame_counter=0,
                         src_ext=None, aps_extended_nonce=True,
                         verified_fc=False, aps_fc_flags=0x00):
    """Build an APS data frame (unencrypted or APS-encrypted)."""
    fc = (aps_fc_flags & 0xDC) | (0x20 if aps_security else 0x00)
    aps_hdr = (bytes([fc, dst_ep & 0xFF]) +
               (cluster & 0xFFFF).to_bytes(2, "little") +
               (profile & 0xFFFF).to_bytes(2, "little") +
               bytes([src_ep & 0xFF, aps_counter & 0xFF]))
    if aps_security:
        if link_key is None:
            raise ValueError("link_key required for APS-secured data frame")
        return zc.aps_encrypt(
            link_key, aps_hdr, bytes(payload), 5, aps_key_id,
            aps_extended_nonce, 0, aps_frame_counter, src_ext,
            verified_frame_counter=verified_fc)
    return aps_hdr + bytes(payload)


def build_aps_command_frame(aps_payload, aps_counter, aps_security=False,
                            link_key=None, aps_key_id=0, aps_frame_counter=0,
                            src_ext=None, aps_extended_nonce=True,
                            verified_fc=False):
    """Build an APS command frame (unencrypted or APS-encrypted)."""
    if aps_security:
        if link_key is None:
            raise ValueError("link_key required for APS-secured command")
        aps_hdr = bytes([0x21, aps_counter & 0xFF])
        return zc.aps_encrypt(
            link_key, aps_hdr, bytes(aps_payload), 5, aps_key_id,
            aps_extended_nonce, 0, aps_frame_counter, src_ext,
            verified_frame_counter=verified_fc)
    return bytes([0x01, aps_counter & 0xFF]) + bytes(aps_payload)


def build_nwk_aps_psdu(pan, dst_short, src_short, aps_frame, nwk_seq, mac_seq,
                       net_key=None, key_seq=0, nwk_frame_counter=0,
                       src_ext=None, mac_fc=0x8861, nwk_dst=None,
                       nwk_radius=0x1E):
    """Wrap an APS frame in NWK (secured if net_key provided) + MAC header."""
    nwk_dst_addr = dst_short if nwk_dst is None else nwk_dst
    if net_key is not None:
        nwk_header = ((0x0248).to_bytes(2, "little") +
                      (nwk_dst_addr & 0xFFFF).to_bytes(2, "little") +
                      (src_short & 0xFFFF).to_bytes(2, "little") +
                      bytes([nwk_radius & 0xFF, nwk_seq & 0xFF]))
        nwk = zc.nwk_encrypt(net_key, nwk_header, bytes(aps_frame), 5,
                             key_seq & 0xFF, nwk_frame_counter, src_ext)
    else:
        nwk_header = ((0x0008).to_bytes(2, "little") +
                      (nwk_dst_addr & 0xFFFF).to_bytes(2, "little") +
                      (src_short & 0xFFFF).to_bytes(2, "little") +
                      bytes([nwk_radius & 0xFF, nwk_seq & 0xFF]))
        nwk = nwk_header + bytes(aps_frame)
    mac_header = ((mac_fc & 0xFFFF).to_bytes(2, "little") +
                  bytes([mac_seq & 0xFF]) +
                  (pan & 0xFFFF).to_bytes(2, "little") +
                  (dst_short & 0xFFFF).to_bytes(2, "little") +
                  (src_short & 0xFFFF).to_bytes(2, "little"))
    return mac_header + nwk


def build_relayed_aps_psdu(pan, dst_short, src_short, relay_cmd, target_eui64,
                           inner_aps_frame, outer_aps_counter, nwk_seq,
                           mac_seq, mac_fc=0x8861, nwk_dst=None,
                           extra_tlvs=b""):
    """Build an unencrypted-NWK Core R23.2 APS Relay (0x11/0x12) PSDU."""
    if relay_cmd == zc.APS_CMD_RELAY_DOWNSTREAM:
        outer_aps = zc.build_aps_relay_downstream(
            outer_aps_counter, target_eui64, inner_aps_frame,
            extra_tlvs=extra_tlvs)
    elif relay_cmd == zc.APS_CMD_RELAY_UPSTREAM:
        outer_aps = zc.build_aps_relay_upstream(
            outer_aps_counter, target_eui64, inner_aps_frame,
            extra_tlvs=extra_tlvs)
    else:
        raise ValueError(f"invalid relay_cmd 0x{relay_cmd:02x}")
    return build_nwk_aps_psdu(
        pan, dst_short, src_short, outer_aps, nwk_seq, mac_seq,
        net_key=None, mac_fc=mac_fc, nwk_dst=nwk_dst, nwk_radius=0x01)


def build_nwk_secured_aps_data(pan, dst_short, src_short, net_key, key_seq,
                               frame_counter, src_ext, cluster, payload,
                               aps_counter, nwk_seq, mac_seq, profile=0x0000,
                               dst_ep=0, src_ep=0, mac_fc=0x8861,
                               nwk_dst=None, aps_security=False,
                               link_key=None, aps_key_id=0,
                               aps_frame_counter=0, aps_extended_nonce=True,
                               verified_fc=False):
    """Build an NWK-secured APS data frame (with optional APS security)."""
    aps = build_aps_data_frame(
        cluster, payload, aps_counter, profile=profile, dst_ep=dst_ep,
        src_ep=src_ep, aps_security=aps_security, link_key=link_key,
        aps_key_id=aps_key_id, aps_frame_counter=aps_frame_counter,
        src_ext=src_ext, aps_extended_nonce=aps_extended_nonce,
        verified_fc=verified_fc)
    return build_nwk_aps_psdu(
        pan, dst_short, src_short, aps, nwk_seq, mac_seq,
        net_key=net_key, key_seq=key_seq, nwk_frame_counter=frame_counter,
        src_ext=src_ext, mac_fc=mac_fc, nwk_dst=nwk_dst)


def build_nwk_secured_aps_command(pan, dst_short, src_short, net_key, link_key,
                                  key_seq, nwk_frame_counter, src_ext,
                                  aps_payload, aps_counter, nwk_seq, mac_seq,
                                  aps_security=True, aps_key_id=0,
                                  aps_frame_counter=0, mac_fc=0x8861,
                                  aps_extended_nonce=True, nwk_dst=None,
                                  verified_fc=False):
    """Build an NWK-secured APS command frame.

    ``aps_payload`` includes the APS command identifier.  With
    ``aps_security`` false the command is only NWK-secured (Verify Key rule).
    """
    aps_frame = build_aps_command_frame(
        aps_payload, aps_counter, aps_security=aps_security, link_key=link_key,
        aps_key_id=aps_key_id, aps_frame_counter=aps_frame_counter,
        src_ext=src_ext, aps_extended_nonce=aps_extended_nonce,
        verified_fc=verified_fc)
    return build_nwk_aps_psdu(
        pan, dst_short, src_short, aps_frame, nwk_seq, mac_seq,
        net_key=net_key, key_seq=key_seq, nwk_frame_counter=nwk_frame_counter,
        src_ext=src_ext, mac_fc=mac_fc, nwk_dst=nwk_dst)


# --- Zigbee 4.0 (Core R23.2 / BDB 3.1 / ZCL 8) Helpers ---


def parse_install_code_arg(text):
    """Parse hex install code (raw 6/8/12/16B or with 2B CRC) -> (code_crc, key16)."""
    clean = text.replace(":", "").replace("-", "").replace(" ", "").strip()
    raw = bytes.fromhex(clean)
    if len(raw) in (6, 8, 12, 16):
        code_crc = zc.append_install_code_crc(raw)
    elif len(raw) in (10, 14, 18):
        code_crc = raw
    else:
        raise ValueError(f"unsupported install code length {len(raw)}")
    key = zc.install_code_to_link_key(code_crc)
    return code_crc, key


def parse_passphrase_arg(text):
    """Parse PAKE passphrase string (UTF-8 or 'hex:<bytes>')."""
    if text.startswith("hex:"):
        return bytes.fromhex(text[4:].replace(" ", "").replace(":", ""))
    return text.encode("utf-8")


def dlk_psk_material(install_code=None, passphrase=None, allow_anon=False):
    """Resolve DLK credentials.

    Returns (psk_bytes_or_None, secret_type, install_key_or_None).  Passphrase
    strings are hashed to a 16-byte PSK so SPEKE inputs are uniformly 16 bytes;
    install codes use the BDB 3.1 AES-MMO derived key; anonymous DLK uses the
    BDB 3.1 well-known PSK ``ZigBeeAlliance18``.
    """
    if install_code:
        _code, key = parse_install_code_arg(install_code)
        return key, zc.PSK_INSTALL_CODE, key
    if passphrase:
        raw = parse_passphrase_arg(passphrase)
        return hashlib.sha256(raw).digest()[:16], zc.PSK_PASSCODE, None
    if allow_anon:
        return zc.WELL_KNOWN_PSK, zc.PSK_ANONYMOUS, None
    return None, None, None


def parse_active_ep_req_payload(payload):
    payload = bytes(payload)
    if len(payload) < 3:
        raise ValueError("Active_EP_req payload too short")
    return {
        "tsn": payload[0],
        "nwk_addr": int.from_bytes(payload[1:3], "little"),
    }


def parse_simple_desc_req_payload(payload):
    payload = bytes(payload)
    if len(payload) < 4:
        raise ValueError("Simple_Desc_req payload too short")
    return {
        "tsn": payload[0],
        "nwk_addr": int.from_bytes(payload[1:3], "little"),
        "endpoint": payload[3],
    }


def build_security_get_config_rsp_payload(tsn, tlvs=b"",
                                          status=zc.ZDP_SUCCESS):
    return bytes([tsn & 0xFF, status & 0xFF]) + bytes(tlvs)


def build_security_set_config_rsp_payload(tsn, tag_statuses=None,
                                          status=zc.ZDP_SUCCESS):
    if status != zc.ZDP_SUCCESS:
        return bytes([tsn & 0xFF, status & 0xFF])
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            zc.tlv_processing_status(tag_statuses or []))


def build_security_decommission_rsp_payload(tsn, status=zc.ZDP_SUCCESS):
    return bytes([tsn & 0xFF, status & 0xFF])


def parse_nwk_comm_response_line(line, our_ext=None, expected_short=None):
    """Parse a Core R23.2 NWK Commissioning Response (0x0f) from ZBFRAME."""
    fields = parse_fields(line)
    psdu_hex = fields.get("psdu")
    if not psdu_hex:
        return None
    try:
        psdu = bytes.fromhex(psdu_hex)
        mac = parse_mac_psdu(psdu)
        if mac["type"] != 1:
            return None
        nwk = parse_nwk_header(mac["payload"])
        if nwk["type"] != 1 or nwk["security"]:
            return None
        rsp = zc.parse_nwk_comm_rsp_payload(nwk["payload"])
    except (ValueError, IndexError):
        return None
    if our_ext is not None and nwk.get("dst_ieee") is not None:
        if nwk["dst_ieee"] != our_ext:
            return None
    if expected_short is not None and mac["dst"] not in (None, expected_short):
        return None
    names = {0: "success", 1: "pan-at-capacity", 2: "pan-access-denied"}
    return {
        "status": names.get(rsp["status"], f"code-{rsp['status']}"),
        "status_code": rsp["status"],
        "short_addr": rsp["nwk_addr"],
        "src_ext": nwk.get("src_ieee"),
        "commissioning": "nwk",
    }


def build_start_key_update_req_payload(tsn, proto, secret, tc_eui64,
                                       node_id=0x0000, max_incoming=128):
    return (bytes([tsn & 0xFF]) +
            zc.tlv_selected_key_neg(proto, secret, tc_eui64) +
            zc.tlv_frag_params(node_id, 0x01, max_incoming))


def parse_start_key_update_req_payload(payload):
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Start_Key_Update_req too short")
    tlvs = zc.decode_tlvs(payload[1:])
    selected = None
    frag = None
    for tag, val in tlvs:
        if tag == 0 and len(val) >= 10:
            selected = zc.parse_tlv_selected_key_neg(val)
        elif tag == zc.TLV_FRAG_PARAMS:
            frag = zc.parse_tlv_frag_params(val)
    if selected is None:
        raise ValueError("missing Selected Key Negotiation Method TLV")
    return {
        "tsn": payload[0],
        "selected_key_neg": selected,
        "frag_params": frag,
        "tlvs": tlvs,
    }


def build_start_key_update_rsp_payload(tsn, status=zc.ZDP_SUCCESS):
    return bytes([tsn & 0xFF, status & 0xFF])


def build_key_neg_req_payload(tsn, eui64, public_point):
    return bytes([tsn & 0xFF]) + zc.tlv_curve25519_public(eui64, public_point)


def parse_key_neg_req_payload(payload):
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Start_Key_Negotiation_req too short")
    tlvs = zc.decode_tlvs(payload[1:])
    pub = None
    for tag, val in tlvs:
        if tag == 0 and len(val) == 40:
            pub = zc.parse_tlv_curve25519_public(val)
    if pub is None:
        raise ValueError("missing Curve25519 Public Point TLV")
    return {"tsn": payload[0], "eui64": pub["eui64"],
            "public_point": pub["public_point"], "tlvs": tlvs}


def build_key_neg_rsp_payload(tsn, eui64, public_point,
                              status=zc.ZDP_SUCCESS):
    if status != zc.ZDP_SUCCESS:
        return bytes([tsn & 0xFF, status & 0xFF])
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            zc.tlv_curve25519_public(eui64, public_point))


def parse_key_neg_rsp_payload(payload):
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Start_Key_Negotiation_rsp too short")
    out = {"tsn": payload[0], "status": payload[1], "eui64": None,
           "public_point": None, "tlvs": []}
    if out["status"] != zc.ZDP_SUCCESS or len(payload) == 2:
        return out
    tlvs = zc.decode_tlvs(payload[2:])
    out["tlvs"] = tlvs
    for tag, val in tlvs:
        if tag == 0 and len(val) == 40:
            pub = zc.parse_tlv_curve25519_public(val)
            out["eui64"] = pub["eui64"]
            out["public_point"] = pub["public_point"]
    return out


def build_retrieve_auth_token_req_payload(tsn,
                                          tag_id=zc.TLV_SYMMETRIC_PASSPHRASE):
    return bytes([tsn & 0xFF]) + zc.tlv_auth_token_id(tag_id)


def parse_retrieve_auth_token_req_payload(payload):
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Retrieve_Auth_Token_req too short")
    tlvs = zc.decode_tlvs(payload[1:])
    token_tag = zc.TLV_SYMMETRIC_PASSPHRASE
    for tag, val in tlvs:
        if tag == 0:
            token_tag = zc.parse_tlv_auth_token_id(val)
    return {"tsn": payload[0], "token_tag": token_tag, "tlvs": tlvs}


def build_retrieve_auth_token_rsp_payload(tsn, token, status=zc.ZDP_SUCCESS):
    if status != zc.ZDP_SUCCESS:
        return bytes([tsn & 0xFF, status & 0xFF])
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            zc.tlv_symmetric_passphrase(token))


def parse_retrieve_auth_token_rsp_payload(payload):
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Retrieve_Auth_Token_rsp too short")
    out = {"tsn": payload[0], "status": payload[1], "token": None, "tlvs": []}
    if out["status"] != zc.ZDP_SUCCESS or len(payload) == 2:
        return out
    tlvs = zc.decode_tlvs(payload[2:])
    out["tlvs"] = tlvs
    for tag, val in tlvs:
        if tag == zc.TLV_SYMMETRIC_PASSPHRASE:
            out["token"] = zc.parse_tlv_symmetric_passphrase(val)
    return out


def build_get_auth_level_req_payload(tsn, target_eui64):
    return bytes([tsn & 0xFF]) + zc.tlv_target_ieee(target_eui64)


def build_get_auth_level_rsp_payload(tsn, target_eui64, initial_join_method,
                                     active_link_key_type,
                                     status=zc.ZDP_SUCCESS):
    if status != zc.ZDP_SUCCESS:
        return bytes([tsn & 0xFF, status & 0xFF])
    return (bytes([tsn & 0xFF, status & 0xFF]) +
            zc.tlv_device_auth_level(target_eui64, initial_join_method,
                                     active_link_key_type))


def parse_get_auth_level_rsp_payload(payload):
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Get_Auth_Level_rsp too short")
    out = {"tsn": payload[0], "status": payload[1], "eui64": None,
           "initial_join_method": None, "active_link_key_type": None,
           "tlvs": []}
    if out["status"] != zc.ZDP_SUCCESS or len(payload) == 2:
        return out
    tlvs = zc.decode_tlvs(payload[2:])
    out["tlvs"] = tlvs
    for tag, val in tlvs:
        if tag == 0 and len(val) == 10:
            info = zc.parse_tlv_device_auth_level(val)
            out.update(info)
    return out


def build_challenge_req_payload(tsn, sender_eui64, challenge):
    return bytes([tsn & 0xFF]) + zc.tlv_challenge_req(sender_eui64, challenge)


def parse_challenge_req_payload(payload):
    payload = bytes(payload)
    if len(payload) < 2:
        raise ValueError("Security_Challenge_req too short")
    tlvs = zc.decode_tlvs(payload[1:])
    for tag, val in tlvs:
        if tag == 0 and len(val) == 16:
            info = zc.parse_tlv_challenge_req(val)
            info["tsn"] = payload[0]
            info["tlvs"] = tlvs
            return info
    raise ValueError("missing APS Frame Counter Challenge TLV")


def handle_zcl_request(cluster_id, zcl_bytes, dev_state):
    """Handle ZCL 8 Basic (0x0000), Identify (0x0003), and On/Off (0x0006)."""
    dev_state["zcl_version"] = zc.ZCL_VERSION_8
    zcl = zc.parse_zcl_frame(zcl_bytes)
    seq = zcl["seq"]
    cmd = zcl["cmd_id"]
    payload = zcl["payload"]

    if not zcl["cluster_specific"] and cmd == zc.ZCL_CMD_READ_ATTR:
        if len(payload) % 2 != 0:
            return None
        attr_ids = [
            int.from_bytes(payload[i:i + 2], "little")
            for i in range(0, len(payload), 2)
        ]
        records = []
        for aid in attr_ids:
            if cluster_id == zc.ZCL_CLUSTER_BASIC:
                if aid == 0x0000:  # ZCLVersion = 8
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_UINT8, bytes([zc.ZCL_VERSION_8])))
                elif aid == 0x0001:  # ApplicationVersion
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_UINT8, bytes([1])))
                elif aid == 0x0002:  # StackVersion
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_UINT8,
                                    bytes([dev_state.get("stack_rev", 23) & 0xFF])))
                elif aid == 0x0003:  # HWVersion
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_UINT8, bytes([1])))
                elif aid == 0x0004:  # ManufacturerName
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_CHAR_STR,
                                    zc.encode_zcl_char_string("ESP-SDR")))
                elif aid == 0x0005:  # ModelIdentifier
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_CHAR_STR,
                                    zc.encode_zcl_char_string("ESP32C3-ZB4")))
                elif aid == 0x0007:  # PowerSource
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_ENUM8,
                                    bytes([dev_state.get("power_source", 1) & 0xFF])))
                else:
                    records.append((aid, zc.ZCL_STATUS_UNSUPPORTED_ATTR, None, None))
            elif cluster_id == zc.ZCL_CLUSTER_IDENTIFY:
                if aid == 0x0000:
                    t = int(dev_state.get("identify_time", 0)) & 0xFFFF
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_UINT16, t.to_bytes(2, "little")))
                else:
                    records.append((aid, zc.ZCL_STATUS_UNSUPPORTED_ATTR, None, None))
            elif cluster_id == zc.ZCL_CLUSTER_ONOFF:
                if aid == 0x0000:
                    val = 1 if dev_state.get("on_off", False) else 0
                    records.append((aid, zc.ZCL_STATUS_SUCCESS,
                                    zc.ZCL_TYPE_BOOL, bytes([val])))
                else:
                    records.append((aid, zc.ZCL_STATUS_UNSUPPORTED_ATTR, None, None))
            else:
                records.append((aid, zc.ZCL_STATUS_UNSUPPORTED_ATTR, None, None))
        return zc.build_zcl_read_attr_rsp(seq, records)

    if zcl["cluster_specific"] and cluster_id == zc.ZCL_CLUSTER_IDENTIFY:
        if cmd == 0x00 and len(payload) >= 2:
            dev_state["identify_time"] = int.from_bytes(payload[0:2], "little")
            if not zcl["disable_default_rsp"]:
                return zc.build_zcl_default_rsp(seq, cmd, zc.ZCL_STATUS_SUCCESS)
        return None

    if zcl["cluster_specific"] and cluster_id == zc.ZCL_CLUSTER_ONOFF:
        if cmd == 0x00:
            dev_state["on_off"] = False
        elif cmd == 0x01:
            dev_state["on_off"] = True
        elif cmd == 0x02:
            dev_state["on_off"] = not bool(dev_state.get("on_off", False))
        else:
            return None
        if not zcl["disable_default_rsp"]:
            return zc.build_zcl_default_rsp(seq, cmd, zc.ZCL_STATUS_SUCCESS)
        return None

    return None


def build_unassoc_data_request(seq, pan, parent, ext):
    """Build an unassociated MAC data request (extended source address).

    The parent may hold the association response for indirect transmission;
    polling it with a data request releases the queued response.
    """
    body = bytearray([0x63, 0xC8, seq & 0xFF])
    body.extend(pan.to_bytes(2, "little"))
    body.extend(parent.to_bytes(2, "little"))
    body.extend(ext.to_bytes(8, "little"))
    body.append(0x04)
    return body.hex()


def parse_assoc_response_line(line):
    """Parse an association response from a ZBFRAME line (or its PSDU)."""
    fields = parse_fields(line)
    if fields.get("type") != "cmd" or fields.get("cmd") != "assoc-response":
        return None
    status = fields.get("assoc_status")
    short_addr = None
    if fields.get("assoc_addr"):
        try:
            short_addr = int(fields["assoc_addr"], 0)
        except ValueError:
            short_addr = None
    if status is None and fields.get("psdu"):
        try:
            psdu = bytes.fromhex(fields["psdu"])
            mac = parse_mac_psdu(psdu)
            payload = mac["payload"]
            if mac["type"] == 3 and len(payload) >= 4 and payload[0] == 0x02:
                short_addr = int.from_bytes(payload[1:3], "little")
                code = payload[3]
                names = {
                    0: "success",
                    1: "pan-at-capacity",
                    2: "pan-access-denied",
                }
                status = names.get(code, "unknown")
        except (ValueError, IndexError):
            return None
    if status is None:
        return None
    return {"status": status, "short_addr": short_addr}


def transport_key_from_line(line, link_key, our_ext=None, coord_ext=None,
                            net_key=None, sec_level=5):
    """Extract an APS Transport Key from a ZBFRAME line.

    Uses firmware-decrypted fields when present, otherwise decrypts the PSDU
    host-side with the link key (trying derived key-transport/key-load keys
    according to the APS key id). Filters out keys addressed to another
    device when the destination extended address is known.
    """
    fields = parse_fields(line)
    tk = None
    if "tkey" in fields:
        try:
            key = bytes.fromhex(fields["tkey"])
            if len(key) == 16:
                tk = {
                    "key_type": int(fields.get("tkeytype", "1"), 0),
                    "key": key,
                    "seq": int(fields["tseq"], 0) if "tseq" in fields else None,
                    "dst_ext": int(fields["tdst"], 16) if "tdst" in fields else None,
                    "src_ext": int(fields["tsrc"], 16) if "tsrc" in fields else None,
                    "partner_ext": int(fields["tpartner"], 16) if "tpartner" in fields else None,
                    "initiator": int(fields["tinit"], 0) if "tinit" in fields else None,
                }
        except ValueError:
            tk = None
    if tk is None and "psdu" in fields:
        tk = decrypt_transport_key_from_psdu(
            fields["psdu"], link_key, coord_ext, net_key=net_key,
            sec_level=sec_level)
    if tk and our_ext is not None:
        dst = tk.get("dst_ext")
        if dst is not None and dst != our_ext:
            return None
    return tk


def build_data_request(seq, pan, parent, short_addr):
    """Build a MAC data request (poll) command frame without FCS."""
    body = bytearray([0x63, 0x88, seq & 0xFF])
    body.extend(pan.to_bytes(2, "little"))
    body.extend(parent.to_bytes(2, "little"))
    body.extend(short_addr.to_bytes(2, "little"))
    body.append(0x04)
    return body.hex()


def build_device_announce(short_addr, ext, capability, pan, net_key, key_seq,
                          frame_counter, nwk_seq, mac_seq, aps_counter, tsn=1,
                          mac_dst=0xFFFF, nwk_dst=0xFFFF, aps_fc=0x00,
                          mac_fc=None):
    """Build an NWK-secured ZDO Device Announce data frame (without FCS).

    ZDO commands are identified by their APS cluster ID (0x0013); their APS
    payload starts with a 1-octet ZDO transaction sequence number (TSN).
    """
    if mac_fc is None:
        mac_fc = 0x8861 if mac_dst != 0xFFFF else 0x8841
    zdo = (bytes([tsn & 0xFF]) +
           short_addr.to_bytes(2, "little") + ext.to_bytes(8, "little") +
           bytes([capability & 0xFF]))
    aps = bytes([aps_fc & 0xFF, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, aps_counter & 0xFF]) + zdo
    nwk_header = ((0x0248).to_bytes(2, "little") +
                  (nwk_dst & 0xFFFF).to_bytes(2, "little") +
                  short_addr.to_bytes(2, "little") +
                  bytes([0x1E, nwk_seq & 0xFF]))
    nwk_frame = zc.nwk_encrypt(net_key, nwk_header, aps, 5, key_seq,
                               frame_counter, ext)
    mac_header = ((mac_fc & 0xFFFF).to_bytes(2, "little") +
                  bytes([mac_seq & 0xFF]) +
                  pan.to_bytes(2, "little") +
                  (mac_dst & 0xFFFF).to_bytes(2, "little") +
                  short_addr.to_bytes(2, "little"))
    return mac_header + nwk_frame


def init_device(port, freq):
    last = None
    for attempt in range(8):
        try:
            cap.sync(port, 424243 + attempt, 2.0)
            break
        except TimeoutError as exc:
            last = exc
            time.sleep(0.5)
    else:
        raise last
    info = cap.command_line(port, "INFO").strip()
    cap.command_line(port, "GAIN HARDWARE")
    cap.command_line(port, "ZBTX STOP")
    cap.command_line(port, f"FREQ {freq}")
    return info


def send_frame(port, psdu_hex, freq, amp=350, mode=1028, delay_us=50, timeout=5.0,
               sniff=0):
    """Send one PSDU and return (reply_line, captured ZBFRAME lines).

    When sniff > 0 the firmware captures that many four-bank windows (~3.29 ms
    each, with the first starting immediately after TX) before replying, so
    fast MAC responses such as association responses and polled data frames
    are not lost to the host round trip.
    """
    cmd = f"ZBTX FRAME {psdu_hex} {freq} {amp} {mode} {delay_us}"
    if sniff:
        cmd += f" {sniff}"
    cmd += "\n"
    port.write(cmd.encode())
    frames = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(max(0.05, deadline - time.monotonic()))
        except TimeoutError:
            break
        text = line.decode(errors="replace").strip()
        if not text:
            continue
        if text.startswith("ZBFRAME"):
            frames.append(text)
        elif text.startswith("ZBTX FRAME") or text.startswith("ERR"):
            if text.startswith("ERR"):
                raise RuntimeError(f"{cmd.strip()!r} failed: {text}")
            return text, frames
    raise RuntimeError(f"no reply to {cmd.strip()!r}")


def send_frame_then_trig_capture(port, psdu_hex, freq, amp=350, delay_us=50,
                                  trig_ms=120, trig_thr=40, timeout=None, skip_ack=1):
    """Send one fast frame and immediately run a firmware triggered capture.

    The firmware ZBTRIGTX command transmits the frame and arms the energy
    trigger inside the same command handler, avoiding a host/USB round trip
    between TX and capture.  With skip_ack=1 it discards the parent's immediate
    ACK burst before arming for the queued Transport Key.  Returns
    (tx_info, captured_ZBFRAME_lines, trig_summary).
    """
    if timeout is None:
        timeout = trig_ms / 1000.0 + 4.0
    cmd = (f"ZBTRIGTX {psdu_hex} {freq} {amp} {int(delay_us)} "
           f"{int(trig_ms)} {int(trig_thr)} {int(skip_ack)}\n")
    port.write(cmd.encode())
    frames = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(max(0.05, min(0.5, deadline - time.monotonic())))
        except TimeoutError:
            continue
        text = line.decode(errors="replace").strip()
        if not text:
            continue
        if text.startswith("ZBFRAME"):
            frames.append(text)
        elif text.startswith("ZBTRIGTX"):
            return text, frames, text
        elif text.startswith("ERR"):
            raise RuntimeError(f"frame/trig failed: {text}")
    raise RuntimeError("timed out waiting for frame/trig capture")


def send_pair(port, psdu1_hex, psdu2_hex, freq, amp=350, gap_us=1000,
              delay_us=50, timeout=6.0):
    """Send two frames back-to-back from one firmware command (ZBTX DUAL).

    Emulates a stock parent sending a MAC ACK followed immediately by a
    queued frame (e.g. Transport Key) with an exact inter-frame gap.
    """
    cmd = (f"ZBTX DUAL {psdu1_hex} {psdu2_hex} {freq} {amp} "
           f"{int(gap_us)} {int(delay_us)}\n")
    port.write(cmd.encode())
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(max(0.05, min(0.5, deadline - time.monotonic())))
        except TimeoutError:
            continue
        text = line.decode(errors="replace").strip()
        if not text:
            continue
        if text.startswith("ZBTX DUAL"):
            return text, []
        if text.startswith("ERR"):
            raise RuntimeError(f"ZBTX DUAL failed: {text}")
    raise RuntimeError("timed out waiting for ZBTX DUAL")


MODE_SKIP_CCA = 4096
MODE_TX_FAST = 1024 | 4 | 1  # fast RX restore + DATV-exact tune + skip capture


def send_frame_then_zback(port, psdu_hex, freq, pan, ext, short_addr, amp,
                          thr, flags, nwords, milliseconds, delay_us=50,
                          timeout=None, on_tx=None):
    """Transmit one PSDU and enter ZBACK in the same firmware command.

    The joiner TX ends and the real-time MAC ACK listener arms inside one
    firmware handler, so there is no host/USB dead time after TX.  The firmware
    emits a ``ZBTXZBACK TX`` progress line immediately after TX (before the
    listen loop), which ``on_tx`` can use to resume a paused sniffer board.
    Returns (final_summary_line, parsed_fields).
    """
    ms = max(1, int(round(milliseconds)))
    if timeout is None:
        timeout = ms / 1000.0 + 6.0
    cmd = (f"ZBTXZBACK {psdu_hex} {freq} {amp} {int(delay_us)} {ms} "
           f"{pan & 0xffff:04x} {ext & 0xFFFFFFFFFFFFFFFF:016x} "
           f"{short_addr & 0xffff:04x} {thr} {flags} {nwords}\n")
    port.write(cmd.encode())
    final_line = None
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(max(0.05, min(0.5, deadline - time.monotonic())))
        except TimeoutError:
            continue
        text = line.decode(errors="replace").strip()
        if not text:
            continue
        if text.startswith("ZBTXZBACK TX"):
            if on_tx is not None:
                on_tx()
            continue
        if text.startswith("ZBTXZBACK"):
            final_line = text
            break
        if text.startswith("ERR"):
            raise RuntimeError(f"ZBTXZBACK failed: {text}")
    if final_line is None:
        raise RuntimeError("timed out waiting for ZBTXZBACK")
    return final_line, parse_fields(final_line)


def send_frame_then_rx_capture(port, psdu_hex, freq, amp=350, delay_us=50,
                               trig_ms=120, trig_thr=30, min_len=20,
                               show_bad=0, ed2=160000, timeout=None):
    """Send one fast frame and immediately run ZBTXRX triggered captures.

    ZBTXRX transmits the frame, then runs RSSI-triggered alternating
    decimated captures (~6 ms each) in the same firmware command handler.
    Each capture gets a cheap block-energy precheck and an early-PHR header
    check: noise and short frames (such as the parent's MAC ACK) are skipped,
    while a frame whose PSDU length is at least min_len is fully decoded and
    emitted as ZBFRAME lines.  Returns (summary_line, captured_ZBFRAME_lines,
    summary_line).
    """
    if timeout is None:
        timeout = trig_ms / 1000.0 + 5.0
    cmd = (f"ZBTXRX {psdu_hex} {freq} {amp} {int(delay_us)} "
           f"{int(trig_ms)} {int(trig_thr)} {int(min_len)} "
           f"{int(show_bad)} {int(ed2)}\n")
    port.write(cmd.encode())
    frames = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(max(0.05, min(0.5, deadline - time.monotonic())))
        except TimeoutError:
            continue
        text = line.decode(errors="replace").strip()
        if not text:
            continue
        if text.startswith("ZBFRAME"):
            frames.append(text)
        elif text.startswith("ZBTXRX"):
            return text, frames, text
        elif text.startswith("ERR"):
            raise RuntimeError(f"ZBTXRX failed: {text}")
    raise RuntimeError("timed out waiting for ZBTXRX capture")


def run_ack_slice(port, freq, pan, ext, short_addr, amp, thr, flags, nwords,
                  milliseconds, timeout=None):
    """Run one firmware real-time ACK listen slice (ZBACK) and parse its reply."""
    ms = max(1, int(round(milliseconds)))
    cmd = (f"ZBACK {ms} {freq} {pan & 0xffff:04x} {ext & 0xFFFFFFFFFFFFFFFF:016x} "
           f"{short_addr & 0xffff:04x} {amp} {thr} {flags} {nwords}")
    if timeout is None:
        timeout = ms / 1000.0 + 3.0
    line = cap.command_line(port, cmd, timeout=timeout)
    return line, parse_fields(line)


class SnifferThread(threading.Thread):
    """Continuously run ZBSNIFF batches on a second C3 and queue ZBFRAME lines."""

    def __init__(self, device, freq, link_key=None, tc_ext=None, captures=10,
                 min_rssi=0, mode="alt", trig_thr=45, batch_ms=100, blank_rx=True):
        super().__init__(daemon=True)
        self.device = device
        self.freq = freq
        self.link_key = link_key
        self.tc_ext = tc_ext
        self.captures = max(1, int(captures))
        self.min_rssi = int(min_rssi)
        self.mode = mode
        self.trig_thr = int(trig_thr)
        self.batch_ms = int(batch_ms)
        self.blank_rx = bool(blank_rx)
        self._mode_cond = threading.Condition()
        self._batch_started = 0
        self._capturing = False
        self._pause_wanted = False
        self._paused_event = threading.Event()
        self._scanning_event = threading.Event()
        self._rx_off = False
        self.lines = queue.Queue()
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.error = None
        self.info = ""
        self.last_summary = ""
        self.fd = None
        self.port = None

    def _connect(self):
        for attempt in range(8):
            try:
                self.fd = cap.open_serial(self.device)
                self.port = cap.SerialPort(self.fd)
                cap.sync(self.port, 435000 + attempt, 1.5)
                break
            except Exception:
                if self.fd is not None:
                    try:
                        os.close(self.fd)
                    except OSError:
                        pass
                    self.fd = None
                    self.port = None
                last = sys.exc_info()[1]
                time.sleep(0.2)
        else:
            raise last
        self.info = cap.command_line(self.port, "INFO", timeout=2.0).strip()
        cap.command_line(self.port, "GAIN HARDWARE", timeout=2.0)
        cap.command_line(self.port, "ZBTX STOP", timeout=2.0)
        cap.command_line(self.port, f"FREQ {self.freq}", timeout=2.0)
        if self.link_key is not None:
            cap.command_line(self.port, f"ZBKEY LINK {self.link_key.hex()}", timeout=2.0)
        if self.tc_ext is not None:
            cap.command_line(
                self.port,
                f"ZBKEY TC {self.tc_ext & 0xFFFFFFFFFFFFFFFF:016x}", timeout=2.0)
        if self.mode == "alt":
            cap.command_line(self.port, "ZBED 1", timeout=2.0)

    def run(self):
        try:
            self._connect()
            self.ready.set()
            while not self.stop_event.is_set():
                do_pause = False
                with self._mode_cond:
                    do_pause = self._pause_wanted
                    if do_pause:
                        self._capturing = False
                        self._mode_cond.notify_all()
                    else:
                        mode = self.mode
                        need_rx_on = self._rx_off
                        self._capturing = True
                        self._mode_cond.notify_all()
                if do_pause:
                    if self.blank_rx and not self._rx_off:
                        self.port.write(b"ZBRX OFF\n")
                        try:
                            self.port.read_line(1.0)
                        except TimeoutError:
                            pass
                        self._rx_off = True
                    self._paused_event.set()
                    with self._mode_cond:
                        self._mode_cond.wait_for(
                            lambda: (not self._pause_wanted) or self.stop_event.is_set(),
                            timeout=2.0)
                    continue
                if mode == "trig":
                    cmd = f"ZBTRIG {self.batch_ms} {self.trig_thr}\n"
                    timeout = max(2.0, self.batch_ms / 1000.0 + 2.0)
                elif mode == "alt":
                    cmd = f"ZBALTCAP 0 {self.trig_thr} {self.batch_ms}\n"
                    timeout = max(2.0, self.batch_ms / 1000.0 + 2.0)
                elif mode == "compact":
                    name = "ZBSNIFFC"
                    cmd = (f"{name} {self.captures} 16000000 0 {self.min_rssi}\n"
                           if self.min_rssi else f"{name} {self.captures}\n")
                    timeout = max(2.0, self.captures * 0.06)
                else:
                    name = "ZBSNIFF"
                    cmd = (f"{name} {self.captures} 16000000 0 {self.min_rssi}\n"
                           if self.min_rssi else f"{name} {self.captures}\n")
                    timeout = max(2.0, self.captures * 0.06)
                self._scanning_event.clear()
                if need_rx_on:
                    # Pipeline ZBRX ON and the capture command in one write so
                    # the sniffer restores RX and arms ZBTRIG in ~0.7 ms instead
                    # of paying two USB round trips.
                    self.port.write(b"ZBRX ON\n" + cmd.encode())
                    with self._mode_cond:
                        self._rx_off = False
                else:
                    self.port.write(cmd.encode())
                with self._mode_cond:
                    self._batch_started += 1
                    self._mode_cond.notify_all()
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    try:
                        line = self.port.read_line(0.2)
                    except TimeoutError:
                        if self.stop_event.is_set():
                            break
                        continue
                    text = line.decode(errors="replace").strip()
                    if not text:
                        continue
                    if text.startswith("ZBRX ON"):
                        continue
                    if text.startswith("ZBFRAME"):
                        self.lines.put(text)
                    elif text.startswith("ZBTRIG RDY"):
                        self._scanning_event.set()
                    elif (text.startswith("ZBSTAT") or text.startswith("ZBTRIG") or
                          text.startswith("ZBALTCAP") or text == "ERR no_trigger"):
                        self.last_summary = text
                        break
                    elif text.startswith("ERR"):
                        raise RuntimeError(f"sniffer capture failed: {text}")
                    if self.stop_event.is_set():
                        break
                with self._mode_cond:
                    self._capturing = False
                    self._mode_cond.notify_all()
        except Exception as exc:
            self.error = exc
            self.ready.set()
        finally:
            if self.fd is not None:
                try:
                    os.close(self.fd)
                except OSError:
                    pass

    def pop_lines(self, wait=0.0):
        out = []
        if wait:
            time.sleep(wait)
        while True:
            try:
                out.append(self.lines.get_nowait())
            except queue.Empty:
                return out

    def pause(self, timeout=1.5):
        """Pause listening, interrupting an active ZBTRIG scan quickly."""
        with self._mode_cond:
            self._pause_wanted = True
            if self._capturing and self.mode in ("trig", "alt") and self.fd is not None:
                try:
                    os.write(self.fd, b"\n")
                except OSError:
                    pass
        self._paused_event.wait(timeout)

    def resume(self, timeout=1.0, wait=True):
        """Resume listening. With wait=True, wait until capture polling starts."""
        with self._mode_cond:
            self._pause_wanted = False
            self._paused_event.clear()
            target = self._batch_started + 1
            mode = self.mode
            self._mode_cond.notify_all()
            if not wait:
                return
            self._mode_cond.wait_for(
                lambda: self._batch_started >= target or self.stop_event.is_set(),
                timeout=timeout)
        if mode == "trig":
            self._scanning_event.wait(timeout)

    def set_mode(self, mode):
        """Switch sniffer mode ('alt', 'trig', 'compact' or 'full') between batches."""
        with self._mode_cond:
            self.mode = mode
            target = self._batch_started + 1
            self._mode_cond.wait_for(
                lambda: self._batch_started >= target or self.stop_event.is_set(),
                timeout=2.0)

    def set_compact(self, compact):
        self.set_mode("compact" if compact else "full")

    def stop(self):
        self.stop_event.set()
        with self._mode_cond:
            if self._capturing and self.mode in ("trig", "alt") and self.fd is not None:
                try:
                    os.write(self.fd, b"\n")
                except OSError:
                    pass
            self._mode_cond.notify_all()
        self.join(timeout=2.0)


class LogTailer:
    """Test frame source: tail ZBFRAME lines from a coordinator frame log."""

    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.partial = b""
        self.ready = threading.Event()
        self.ready.set()
        self.info = f"log:{path}"
        self.error = None

    def pop_lines(self, wait=0.0):
        if wait:
            time.sleep(wait)
        try:
            with open(self.path, "rb") as f:
                f.seek(self.offset)
                data = f.read()
                self.offset = f.tell()
        except FileNotFoundError:
            return []
        data = self.partial + data
        parts = data.split(b"\n")
        self.partial = parts.pop()
        out = []
        for raw in parts:
            text = raw.decode(errors="replace").strip()
            if text.startswith("ZBFRAME"):
                out.append(text)
        return out

    def stop(self):
        pass



def send_burst(port, psdu_hex, freq, amp=350, mode=1029 | MODE_SKIP_CCA,
               delay_us=50, count=48, gap_us=0, jitter_us=1500, timeout=20.0):
    """Send one PSDU as a firmware-side burst and return the ZBTX reply.

    The firmware modulates once, then keys/unkeys the radio ``count`` times
    with an LCG-jittered gap, so hundreds of copies cost only a few hundred
    milliseconds of serial time.
    """
    cmd = (f"ZBTX BURST {psdu_hex} {freq} {amp} {mode} {delay_us} "
           f"{count} {gap_us} {jitter_us}\n")
    port.write(cmd.encode())
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(max(0.05, deadline - time.monotonic()))
        except TimeoutError:
            break
        text = line.decode(errors="replace").strip()
        if not text:
            continue
        if text.startswith("ZBTX BURST"):
            return text
        if text.startswith("ERR"):
            raise RuntimeError(f"{cmd.strip()!r} failed: {text}")
    raise RuntimeError(f"no reply to {cmd.strip()!r}")


def sniff_captures(port, captures, timeout=30.0, min_rssi=0):
    """Run ZBSNIFF <captures> and return (ZBFRAME lines, ZBSTAT line)."""
    if min_rssi:
        port.write(f"ZBSNIFF {captures} 16000000 0 {int(min_rssi)}\n".encode())
    else:
        port.write(f"ZBSNIFF {captures}\n".encode())
    frames = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(min(1.0, max(0.05, deadline - time.monotonic())))
        except TimeoutError:
            continue
        text = line.decode(errors="replace").strip()
        if not text:
            continue
        if text.startswith("ZBFRAME"):
            frames.append(text)
        elif text.startswith("ZBSTAT"):
            return frames, text
        elif text.startswith("ERR"):
            raise RuntimeError(f"ZBSNIFF failed: {text}")
    raise RuntimeError("timed out waiting for ZBSTAT")


def sniff_altcap(port, thr=45, ms=80, prep_rx=False, timeout=5.0):
    """Run one energy-triggered 6.0 ms ZBALTCAP capture (fits 127B PSDU)."""
    prefix = b"ZBED 1\n" if prep_rx else b""
    port.write(prefix + f"ZBALTCAP 0 {int(thr)} {int(ms)}\n".encode())
    frames = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = port.read_line(min(0.5, max(0.05, deadline - time.monotonic())))
        except TimeoutError:
            continue
        text = line.decode(errors="replace").strip()
        if not text or text.startswith(("ZBED ", "ZBRX ON")):
            continue
        if text.startswith("ZBFRAME"):
            frames.append(text)
        elif text.startswith("ZBALTCAP") or text == "ERR no_trigger":
            return frames, text
        elif text.startswith("ERR"):
            raise RuntimeError(f"ZBALTCAP failed: {text}")
    raise RuntimeError("timed out waiting for ZBALTCAP")


def build_beacon_request(seq):
    return bytes([0x03, 0x08, seq & 0xff, 0xff, 0xff, 0xff, 0xff, 0x07]).hex()


def build_assoc_request(seq, pan, dst, ext, capability):
    body = bytearray([
        0x63, 0xc8, seq & 0xff,
        pan & 0xff, (pan >> 8) & 0xff,
        dst & 0xff, (dst >> 8) & 0xff,
    ])
    body.extend(ext.to_bytes(8, "little"))
    body.extend([0x01, capability & 0xff])
    return body.hex()


def run_beacons(args, port):
    freq = channel_to_freq(args.channel)
    info = init_device(port, freq)
    print(f"device: {info}; Zigbee channel {args.channel} = {freq} MHz", flush=True)
    seen = {}
    total = 0
    seq = args.seq
    for _ in range(args.rounds):
        reply, pre = send_frame(port, build_beacon_request(seq), freq, args.amp,
                                sniff=getattr(args, "sniff", 0))
        seq += 1
        print(reply, flush=True)
        frames, _ = sniff_captures(port, args.captures)
        for line in pre + frames:
            fields = parse_fields(line)
            if fields.get("type") != "beacon":
                continue
            total += 1
            src = fields.get("src", "?")
            seen[src] = (fields, line)
            print(line, flush=True)
            if fields.get("psdu"):
                try:
                    bmac = parse_mac_psdu(bytes.fromhex(fields["psdu"]))
                    bcn = zc.parse_beacon_payload(bmac["payload"])
                    if bcn.get("appendix_tlvs"):
                        tags = ",".join(f"tlv{t}" for t, _ in bcn["appendix_tlvs"])
                        print(f"  beacon r23: proto_ver={bcn['protocol_version']} "
                              f"appendix_tlvs={tags}", flush=True)
                except (ValueError, IndexError):
                    pass
    print(f"beacons received: {total}, distinct sources: {len(seen)}")
    for src, (f, _) in sorted(seen.items()):
        print(
            f"  {src}: permit={f.get('permit')} pcoord={f.get('pcoord')} "
            f"prof={f.get('prof')} ver={f.get('ver')} rcap={f.get('rcap')} "
            f"edcap={f.get('edcap')} depth={f.get('depth')} "
            f"extpan={f.get('extpan')} upd={f.get('upd')}"
        )
    return 0 if total else 3


def run_assoc(args, port):
    freq = channel_to_freq(args.channel)
    info = init_device(port, freq)
    print(f"device: {info}; Zigbee channel {args.channel} = {freq} MHz", flush=True)
    seq = args.seq
    result = 3
    for rnd in range(args.rounds):
        req = build_assoc_request(seq, args.pan, args.dst, args.ext, args.capability)
        reply, pre = send_frame(port, req, freq, args.amp,
                                sniff=getattr(args, "sniff", 0))
        print(f"round {rnd}: {reply}", flush=True)
        acked = any(parse_fields(l).get("seq") == str(seq & 0xff) for l in pre)
        for line in pre:
            print(line, flush=True)
        print(f"round {rnd}: ack={'yes' if acked else 'no'}", flush=True)
        frames, _ = sniff_captures(port, args.captures)
        for line in pre + frames:
            fields = parse_fields(line)
            if fields.get("type") == "cmd" and fields.get("cmd") == "assoc-response":
                print(line, flush=True)
                status = fields.get("assoc_status", "unknown")
                addr = fields.get("assoc_addr", "none")
                print(f"association response: status={status} short_addr={addr}", flush=True)
                if status == "success":
                    result = 0
                elif status in ("pan-at-capacity", "pan-access-denied"):
                    result = 2
                if result != 3:
                    return result
            elif "assoc_status=" in line:
                print(line, flush=True)
        print(f"round {rnd}: response=none", flush=True)
        seq += 1
    print("association: no response (permit join closed or response missed)")
    return result


def run_join(args, port):
    freq = channel_to_freq(args.channel)
    info = init_device(port, freq)
    print(f"device: {info}; Zigbee channel {args.channel} = {freq} MHz", flush=True)

    try:
        link_key = bytes.fromhex(args.link_key)
    except ValueError:
        print("join: --link-key must be 32 hex characters")
        return 2
    if len(link_key) != 16:
        print("join: --link-key must be 16 bytes (32 hex characters)")
        return 2

    zb_version = getattr(args, "zigbee_version", "auto")
    allow_r23_detect = (zb_version != "3.0")
    install_code = getattr(args, "install_code", None)
    passphrase = getattr(args, "passphrase", None)
    allow_anon_dlk = bool(getattr(args, "allow_anon_dlk", False))
    pre_psk, pre_secret, install_key = dlk_psk_material(
        install_code, passphrase, allow_anon_dlk)
    if install_key is not None:
        link_key = install_key
    r23_state = {
        "active": (zb_version == "4.0"),
        "nwk_commissioning": False,
        "psk": pre_psk,
        "secret": pre_secret,
        "tc_ext": None,
        "dlk": None,
        "dlk_proto": None,
        "saw_peer_r23": False,
        "used_relay": False,
        "auth_token": None,
        "challenge_ok": False,
        "security_clusters": [],
    }

    use_ack = bool(getattr(args, "ack", False))
    sniffer = None
    ack_ctx = {
        "short": 0xFFFF,
        "flags": getattr(args, "ack_flags_ext", 7),
        "nwords": getattr(args, "ack_nwords_ext", 6144),
        "thr": getattr(args, "ack_thr", 45),
        "acks": 0,
        "slices": 0,
    }
    if use_ack:
        if getattr(args, "sniff_port", None):
            sniffer = SnifferThread(
                args.sniff_port, freq, link_key=link_key,
                tc_ext=args.tc_ext,
                captures=getattr(args, "sniff_batch", 10),
                min_rssi=getattr(args, "sniff_min_rssi", 0),
                mode=getattr(args, "sniff_mode", "alt"),
                trig_thr=getattr(args, "sniff_trig_thr", 45),
                batch_ms=getattr(args, "sniff_batch_ms", 100),
                blank_rx=getattr(args, "sniff_blank_rx", True))
            sniffer.start()
            sniffer.ready.wait(timeout=5.0)
            if sniffer.error:
                print(f"join: sniffer failed: {sniffer.error}", flush=True)
                return 2
            print(f"sniffer: {sniffer.device} {sniffer.info}", flush=True)
        elif getattr(args, "sniff_log", None):
            sniffer = LogTailer(args.sniff_log)
            print(f"sniffer: {sniffer.info}", flush=True)
        else:
            print("join: --ack requires --sniff-port or --sniff-log", flush=True)
            return 2

    def sniffer_frames():
        return sniffer.pop_lines() if sniffer is not None else []

    def ack_listen_ms_for_captures(captures):
        duration_ms = max(
            20.0, float(captures) * float(getattr(args, "ack_window_ms", 10.0)))
        return min(10000.0, duration_ms)

    def listen_ack_ms(duration_ms):
        frames = []
        slices = 0
        end = time.monotonic() + duration_ms / 1000.0
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0 and slices > 0:
                break
            ms = min(float(getattr(args, "ack_slice_ms", 10000.0)),
                     max(1.0, remaining * 1000.0))
            line, fields = run_ack_slice(
                port, freq, args.pan, args.ext, ack_ctx["short"], args.amp,
                ack_ctx["thr"], ack_ctx["flags"], ack_ctx["nwords"], ms)
            slices += 1
            ack_ctx["slices"] += 1
            got = int(fields.get("ack", "0") or 0)
            ack_ctx["acks"] += got
            ack_ctx["last_line"] = line
            ack_ctx["last_fields"] = fields
            if got and getattr(args, "debug_frames", False):
                print(f"ack-slice: {line}", flush=True)
            frames.extend(sniffer_frames())
            if slices > 1 and remaining <= 0:
                break
        if duration_ms > 0:
            frames.extend(sniffer.pop_lines(0.005) if sniffer is not None else [])
        return frames

    def sniff_batch(captures):
        if not use_ack:
            return sniff_captures(port, captures)
        duration_ms = max(20.0, captures * float(getattr(args, "ack_window_ms", 10.0)))
        frames = listen_ack_ms(duration_ms)
        return frames, "ZBSTAT ackmode"

    pref = sniffer_frames() if use_ack else []

    cap.command_line(port, "ZBKEY CLEAR")
    cap.command_line(port, f"ZBKEY LINK {link_key.hex()}")
    if args.tc_ext is not None:
        cap.command_line(port, f"ZBKEY TC {args.tc_ext & 0xFFFFFFFFFFFFFFFF:016x}")

    state_flags = {"joined": False}

    def sniffer_pause_active():
        if sniffer is None or not hasattr(sniffer, "pause"):
            return False
        if not getattr(args, "sniff_pause", True):
            return False
        if (getattr(args, "sniff_pause_after_assoc", False) and
                not state_flags["joined"]):
            return False
        return True

    def pause_sniffer():
        if sniffer_pause_active():
            sniffer.pause()

    def resume_sniffer():
        if sniffer_pause_active() and hasattr(sniffer, "resume"):
            # Do not wait for the second board's RX restore: the joiner must
            # start its own ACK listen slice immediately after transmitting.
            sniffer.resume(wait=False)

    def send_j(psdu_hex, mode=1028, sniff=0, listen_ms=None):
        if use_ack:
            if listen_ms is None:
                listen_ms = ack_listen_ms_for_captures(10)
            paused = sniffer_pause_active()
            if paused:
                pause_sniffer()
            resumed = {"done": False}

            def on_tx():
                if paused and not resumed["done"]:
                    resumed["done"] = True
                    resume_sniffer()

            try:
                reply, fields = send_frame_then_zback(
                    port, psdu_hex, freq, args.pan, args.ext, ack_ctx["short"],
                    args.amp, ack_ctx["thr"], ack_ctx["flags"],
                    ack_ctx["nwords"], listen_ms, delay_us=50, on_tx=on_tx)
            finally:
                if paused and not resumed["done"]:
                    resumed["done"] = True
                    resume_sniffer()
            ack_ctx["slices"] += 1
            ack_ctx["acks"] += int(fields.get("ack", "0") or 0)
            ack_ctx["last_line"] = reply
            ack_ctx["last_fields"] = fields
            if getattr(args, "debug_frames", False):
                print(f"txzback: {reply}", flush=True)
            wait_s = 0.005
            if int(fields.get("ack", "0") or 0) > 0:
                wait_s = 0.20 if (ack_ctx["flags"] & 4) else 0.02
            pre = sniffer.pop_lines(wait_s) if sniffer is not None else []
            return reply, pre
        return send_frame(port, psdu_hex, freq, args.amp, mode=mode,
                          delay_us=50, sniff=sniff)

    app_profile = getattr(args, "app_profile", None) or {}
    resumed = app_profile.get("resume_session")
    ext = args.ext
    pan = args.pan
    parent = args.dst
    seq = args.seq
    short_addr = int(resumed["short_addr"]) if resumed else None
    if resumed and use_ack:
        ack_ctx["short"] = short_addr
        ack_ctx["flags"] = getattr(args, "ack_flags_short", 0)
        ack_ctx["nwords"] = getattr(args, "ack_nwords_short", 8192)
    pending_prekey_lines = []
    deadline = None
    if args.wait_seconds > 0:
        deadline = time.monotonic() + args.wait_seconds
    unassoc_poll_seq = args.assoc_poll_seq

    def check_assoc_lines(lines):
        for line in lines:
            rsp = parse_assoc_response_line(line)
            if rsp is None:
                continue
            print(line, flush=True)
            print(
                f"association response: status={rsp['status']} "
                f"short_addr={hex(rsp['short_addr']) if rsp['short_addr'] is not None else 'none'}",
                flush=True,
            )
            if use_ack:
                print(
                    f"ack-listen: acks={ack_ctx['acks']} slices={ack_ctx['slices']} "
                    f"last={ack_ctx.get('last_line', '')}",
                    flush=True,
                )
            if (use_ack and rsp["status"] == "success" and
                    rsp["short_addr"] is not None):
                ack_ctx["short"] = rsp["short_addr"]
                ack_ctx["flags"] = getattr(args, "ack_flags_short", 0)
                ack_ctx["nwords"] = getattr(args, "ack_nwords_short", 8192)
            return rsp
        return None

    def send_unassoc_poll():
        nonlocal unassoc_poll_seq
        req = build_unassoc_data_request(unassoc_poll_seq, pan, parent, ext)
        unassoc_poll_seq = (unassoc_poll_seq + 1) & 0xFF
        pre = []
        if use_ack:
            reply, pre = send_j(
                req, listen_ms=ack_listen_ms_for_captures(args.assoc_captures))
            frames = []
        else:
            if args.frame_tx:
                reply, pre = send_frame(port, req, freq, args.amp, mode=1028,
                                        delay_us=50, sniff=args.sniff)
            else:
                reply = send_burst(
                    port, req, freq, args.amp,
                    count=max(1, args.assoc_poll_repeat),
                    gap_us=args.burst_gap_us, jitter_us=args.burst_jitter_us)
            frames, _ = sniff_batch(args.assoc_captures)
        rsp = check_assoc_lines(pre + frames)
        if rsp is None:
            print(f"assoc poll {unassoc_poll_seq - 1}: {reply}", flush=True)
        return rsp

    def dlk_proto_mask():
        want = getattr(args, "dlk_proto", None)
        if want in (1, zc.KEY_NEG_PROTO_SPEKE_MMO):
            return zc.KEY_NEG_MASK_SPEKE_MMO
        if want in (2, zc.KEY_NEG_PROTO_SPEKE_SHA256):
            return zc.KEY_NEG_MASK_SPEKE_SHA256
        if want in (0, zc.KEY_NEG_PROTO_STATIC):
            return zc.KEY_NEG_MASK_STATIC
        return (zc.KEY_NEG_MASK_SPEKE_SHA256 |
                zc.KEY_NEG_MASK_SPEKE_MMO)

    def dlk_secret_mask():
        if r23_state["secret"] == zc.PSK_INSTALL_CODE:
            return zc.PSK_MASK_INSTALL_CODE
        if r23_state["secret"] == zc.PSK_PASSCODE:
            return zc.PSK_MASK_PASSCODE
        if allow_anon_dlk:
            return 0
        return 0

    if (getattr(args, "beacon_probe", False) and allow_r23_detect and
            short_addr is None):
        print("beacon: probing for R23 Beacon Appendix TLVs", flush=True)
        probe_caps = getattr(args, "probe_captures", None)
        if probe_caps is None:
            probe_caps = args.assoc_captures
        probe_rounds = max(1, int(getattr(args, "probe_rounds", 3) or 3))
        for _prnd in range(probe_rounds):
            bcn_req = build_beacon_request(seq)
            seq = (seq + 1) & 0xFF
            if use_ack and int(getattr(args, "ack_tx_repeat", 1)) > 1:
                paused = sniffer_pause_active()
                if paused:
                    pause_sniffer()
                try:
                    send_burst(
                        port, bcn_req, freq, args.amp,
                        count=int(args.ack_tx_repeat),
                        gap_us=args.burst_gap_us,
                        jitter_us=args.burst_jitter_us)
                finally:
                    if paused:
                        resume_sniffer()
                probe_pre = []
            elif args.frame_tx:
                _, probe_pre = send_frame(
                    port, bcn_req, freq, args.amp,
                    sniff=getattr(args, "sniff", 0))
            else:
                send_burst(
                    port, bcn_req, freq, args.amp,
                    count=max(1, args.assoc_repeat),
                    gap_us=args.burst_gap_us,
                    jitter_us=args.burst_jitter_us)
                probe_pre = []
            probe_frames, _ = sniff_batch(probe_caps)
            saw_beacon = False
            for line in probe_pre + probe_frames:
                fields = parse_fields(line)
                if fields.get("type") != "beacon" or "psdu" not in fields:
                    continue
                try:
                    mac = parse_mac_psdu(bytes.fromhex(fields["psdu"]))
                    bcn = zc.parse_beacon_payload(mac["payload"])
                except (ValueError, IndexError):
                    continue
                saw_beacon = True
                if bcn.get("appendix_tlvs"):
                    r23_state["active"] = True
                    r23_state["saw_peer_r23"] = True
                    names = [f"tlv{t}" for t, _ in bcn["appendix_tlvs"]]
                    print(f"beacon: R23 appendix tlvs={','.join(names)} "
                          f"proto_ver={bcn['protocol_version']}", flush=True)
                    break
            if saw_beacon:
                break

    if r23_state["active"] and short_addr is None:
        comm_nwk_seq = (args.nwk_seq - 1) & 0xFF
        comm_mac_seq = (args.mac_seq - 1) & 0xFF
        comm_rounds = max(1, int(getattr(args, "commissioning_rounds", None) or
                                 args.assoc_rounds))
        print("join: trying R23 NWK Commissioning Request", flush=True)
        for crnd in range(comm_rounds):
            joiner_tlvs = (zc.tlv_frag_params(0xFFFF, 0x01, 128) +
                           zc.tlv_supported_key_neg(
                               dlk_proto_mask(), dlk_secret_mask(), ext))
            req = zc.build_nwk_comm_req_frame(
                pan, parent, 0xFFFE, ext, args.capability,
                comm_nwk_seq, comm_mac_seq, comm_type=0x00,
                joiner_tlvs=joiner_tlvs)
            comm_nwk_seq = (comm_nwk_seq + 1) & 0xFF
            comm_mac_seq = (comm_mac_seq + 1) & 0xFF
            pre = []
            if use_ack:
                reply, pre = send_j(
                    req.hex(),
                    listen_ms=ack_listen_ms_for_captures(args.assoc_captures))
                frames = []
            else:
                if args.frame_tx:
                    reply, pre = send_frame(
                        port, req.hex(), freq, args.amp, mode=1028,
                        delay_us=50, sniff=args.sniff)
                else:
                    reply = send_burst(
                        port, req.hex(), freq, args.amp,
                        count=max(1, args.assoc_repeat),
                        gap_us=args.burst_gap_us,
                        jitter_us=args.burst_jitter_us)
                frames, _ = sniff_batch(args.assoc_captures)
            rsp = None
            for line in pre + frames:
                rsp = parse_nwk_comm_response_line(
                    line, our_ext=ext, expected_short=None)
                if rsp is not None:
                    print(line, flush=True)
                    break
                pending_prekey_lines.append(line)
            if rsp is not None:
                print(f"nwk commissioning response: status={rsp['status']} "
                      f"short_addr=0x{rsp['short_addr']:04x}", flush=True)
                if rsp["status"] == "success":
                    short_addr = rsp["short_addr"]
                    r23_state["nwk_commissioning"] = True
                    r23_state["saw_peer_r23"] = True
                    if rsp.get("src_ext"):
                        r23_state["tc_ext"] = rsp["src_ext"]
                    break
                if rsp["status"] in ("pan-at-capacity", "pan-access-denied"):
                    if sniffer is not None:
                        sniffer.stop()
                    return 2
            print(f"nwk commissioning round {crnd}: no response", flush=True)
        if short_addr is None:
            print("join: NWK commissioning unsuccessful; falling back to "
                  "MAC association", flush=True)
            r23_state["active"] = False

    rnd = 0
    while short_addr is None and (rnd < args.assoc_rounds or (deadline is not None and time.monotonic() < deadline)):
        req = build_assoc_request(seq, pan, parent, ext, args.capability)
        pre = []
        if use_ack:
            reply, pre = send_j(
                req, listen_ms=ack_listen_ms_for_captures(args.assoc_captures))
            frames = []
        else:
            if args.frame_tx:
                reply, pre = send_frame(port, req, freq, args.amp, mode=1028,
                                        delay_us=50, sniff=args.sniff)
            else:
                reply = send_burst(
                    port, req, freq, args.amp, count=max(1, args.assoc_repeat),
                    gap_us=args.burst_gap_us, jitter_us=args.burst_jitter_us)
            frames, _ = sniff_batch(args.assoc_captures)
        if rnd == 0 or rnd % 10 == 0:
            print(f"assoc round {rnd}: {reply}", flush=True)
        rsp = check_assoc_lines(pre + frames)
        if rsp is None:
            pending_prekey_lines.extend(pre + frames)
        if rsp is not None:
            if rsp["status"] == "success" and rsp["short_addr"] is not None:
                short_addr = rsp["short_addr"]
                break
            if rsp["status"] in ("pan-at-capacity", "pan-access-denied"):
                return 2
        if short_addr is None and args.assoc_poll:
            for _ in range(max(1, args.assoc_poll_rounds)):
                rsp = send_unassoc_poll()
                if rsp is not None:
                    if rsp["status"] == "success" and rsp["short_addr"] is not None:
                        short_addr = rsp["short_addr"]
                        break
                    if rsp["status"] in ("pan-at-capacity", "pan-access-denied"):
                        return 2
        if short_addr is not None:
            break
        print(f"assoc round {rnd}: response=none", flush=True)
        seq = (seq + 1) & 0xFF
        rnd += 1
    if short_addr is None:
        if sniffer is not None:
            sniffer.stop()
        print("join: no association response (permit join closed or response missed)")
        return 3

    state_flags["joined"] = True
    if resumed:
        print(f"resumed: short_addr=0x{short_addr:04x} parent=0x{parent:04x}",
              flush=True)
    else:
        print(f"joined: short_addr=0x{short_addr:04x} parent=0x{parent:04x}",
              flush=True)

    tk = None
    if resumed:
        r_nwk = resumed["net_key"]
        if isinstance(r_nwk, str):
            r_nwk = bytes.fromhex(r_nwk)
        r_tc = resumed.get("tc_ext", args.tc_ext)
        if isinstance(r_tc, str):
            r_tc = int(r_tc, 0)
        tk = {
            "key_type": 1,
            "key": bytes(r_nwk),
            "seq": int(resumed.get("key_seq", args.key_seq)) & 0xFF,
            "src_ext": r_tc,
            "dst_ext": ext,
        }
    poll_seq = int(resumed.get("poll_seq", args.poll_seq)) & 0xFF if resumed else args.poll_seq
    use_key_txrx = (use_ack and getattr(args, "key_trig_ms", 150) > 0 and
                    getattr(args, "ack_tx_repeat", 1) <= 1)

    pk_nwk_seq = (args.nwk_seq + 4) & 0xFF
    pk_mac_seq = (args.mac_seq + 4) & 0xFF
    pk_outer_aps = (args.aps_counter + 4) & 0xFF
    pk_inner_aps = (args.aps_counter + 4) & 0xFF
    peer_nwk_short = parent
    prekey_ctx = {
        "verify_sent": False,
        "confirm_seen": False,
        "last_update_tsn": None,
        "last_neg_tsn": None,
        "sent_keys": [],
        "neg_cache": {},
    }

    def inner_aps_data(cluster, payload, security=False, aps_fc=0x2000):
        nonlocal pk_inner_aps
        frame = build_aps_data_frame(
            cluster, payload, pk_inner_aps, profile=0x0000, dst_ep=0,
            src_ep=0, aps_security=security,
            link_key=(r23_state["dlk"] or link_key) if security else None,
            aps_frame_counter=aps_fc, src_ext=ext)
        pk_inner_aps = (pk_inner_aps + 1) & 0xFF
        return frame

    def prekey_command(aps_payload, security=False, aps_fc=0x2000):
        nonlocal pk_inner_aps
        frame = build_aps_command_frame(
            aps_payload, pk_inner_aps, aps_security=security,
            link_key=(r23_state["dlk"] or link_key) if security else None,
            aps_frame_counter=aps_fc, src_ext=ext)
        pk_inner_aps = (pk_inner_aps + 1) & 0xFF
        return frame

    def send_prekey_inner(inner_aps, relayed, label):
        nonlocal pk_nwk_seq, pk_mac_seq, pk_outer_aps
        target_eui = (r23_state.get("tc_ext") or args.tc_ext or
                      (tc_ext if 'tc_ext' in locals() else 0))
        if relayed:
            # Upstream Relay (0x12) carries the sender (joiner) EUI-64.
            psdu = build_relayed_aps_psdu(
                pan, parent, short_addr, zc.APS_CMD_RELAY_UPSTREAM,
                ext, inner_aps, pk_outer_aps, pk_nwk_seq, pk_mac_seq,
                nwk_dst=peer_nwk_short)
        else:
            psdu = build_nwk_aps_psdu(
                pan, parent, short_addr, inner_aps, pk_nwk_seq, pk_mac_seq,
                net_key=None, nwk_dst=peer_nwk_short)
        pk_outer_aps = (pk_outer_aps + 1) & 0xFF
        pk_nwk_seq = (pk_nwk_seq + 1) & 0xFF
        pk_mac_seq = (pk_mac_seq + 1) & 0xFF
        psdu_hex = psdu.hex()
        prekey_ctx["sent_keys"].append(psdu_hex)
        if not psdu_hex:
            return
        if use_ack and int(getattr(args, "ack_tx_repeat", 1)) > 1:
            # Pre-NWK-key DLK replies are not protected by NWK/APS security
            # and the peer may be listening through a duty-cycled capture;
            # burst them like the other broadcast/post frames.
            repeat = int(args.ack_tx_repeat)
            if repeat > 1 and len(psdu_hex) >= 140:
                repeat = max(repeat * 4, 64)
            paused = sniffer_pause_active()
            if paused:
                pause_sniffer()
            try:
                send_burst(
                    port, psdu_hex, freq, args.amp,
                    count=repeat,
                    gap_us=args.burst_gap_us,
                    jitter_us=args.burst_jitter_us)
            finally:
                if paused:
                    resume_sniffer()
        elif use_ack:
            try:
                send_j(psdu_hex, listen_ms=ack_listen_ms_for_captures(10))
            except Exception:
                pass
        elif args.frame_tx:
            send_frame(port, psdu_hex, freq, args.amp, mode=1028,
                       delay_us=50, sniff=0)
        else:
            send_burst(port, psdu_hex, freq, args.amp,
                       count=max(1, args.post_repeat),
                       gap_us=args.burst_gap_us,
                       jitter_us=args.burst_jitter_us)
        print(f"prekey: {label} sent", flush=True)

    def resolve_selected_psk(selected):
        proto = selected["protocol"]
        secret = selected["secret"]
        if proto == zc.KEY_NEG_PROTO_STATIC:
            return link_key, zc.PSK_ANONYMOUS
        if secret == zc.PSK_INSTALL_CODE:
            return ((install_key, zc.PSK_INSTALL_CODE)
                    if install_key is not None else (None, None))
        if secret == zc.PSK_PASSCODE:
            return ((pre_psk, zc.PSK_PASSCODE)
                    if passphrase else (None, None))
        if secret == zc.PSK_ANONYMOUS:
            return ((zc.WELL_KNOWN_PSK, zc.PSK_ANONYMOUS)
                    if allow_anon_dlk else (None, None))
        if secret in (zc.PSK_AUTH_TOKEN, zc.PSK_BASIC_ACCESS,
                      zc.PSK_ADMIN_ACCESS):
            return ((pre_psk or link_key, secret)
                    if (pre_psk is not None or allow_anon_dlk) else (None, None))
        return None, None

    def handle_prekey_line(line):
        nonlocal peer_nwk_short
        if not allow_r23_detect:
            return False
        if getattr(args, "debug_frames", False):
            print(f"PREKEY-CHECK {line}", flush=True)
        fields = parse_fields(line)
        if fields.get("type") != "data" or "psdu" not in fields:
            return False
        cands = []
        for k in (r23_state.get("dlk"), link_key, install_key):
            if k is not None and k not in cands:
                cands.append(k)
        try:
            info = decrypt_nwk_aps_psdu(
                fields["psdu"], None, cands if cands else None,
                args.sec_level, src_ext=(r23_state.get("tc_ext") or
                                         args.tc_ext))
        except (ValueError, IndexError):
            return False
        aps = info["aps"]
        plain = info["plain"]
        if info["nwk"].get("src") is not None:
            src_s = info["nwk"]["src"]
            if src_s not in (0xFFFF, 0xFFFE):
                peer_nwk_short = src_s
        relayed = bool(info.get("relayed"))
        if aps["type"] == 1:
            cmd = parse_aps_command_payload(plain)
            if not cmd:
                return False
            if cmd.get("cmd") == "confirm-key":
                if (cmd.get("status") == 0 and
                        (cmd.get("dest_ext") in (None, ext))):
                    prekey_ctx["confirm_seen"] = True
                    prekey_ctx["confirm_status"] = cmd.get("status")
                    dlk = r23_state.get("dlk")
                    if dlk:
                        print(f"prekey: confirm-key status=0 key={dlk.hex()}",
                              flush=True)
                        cap.command_line(port, f"ZBKEY LINK {dlk.hex()}")
                    return True
            return False
        if aps["type"] != 0:
            return False
        cluster = aps.get("cluster_id")
        if cluster not in (
                zc.ZDO_SECURITY_START_KEY_UPDATE_REQ,
                zc.ZDO_SECURITY_START_KEY_NEG_REQ,
                zc.ZDO_SECURITY_RETRIEVE_AUTH_TOKEN_REQ,
                zc.ZDO_SECURITY_GET_AUTH_LEVEL_REQ,
                zc.ZDO_SECURITY_SET_CONFIG_REQ,
                zc.ZDO_SECURITY_GET_CONFIG_REQ,
                zc.ZDO_SECURITY_DECOMMISSION_REQ,
                zc.ZDO_SECURITY_CHALLENGE_REQ):
            return False
        r23_state["active"] = True
        r23_state["saw_peer_r23"] = True
        r23_state["used_relay"] = relayed
        if (r23_state.get("tc_ext") is None and
                info["nwk"].get("src_ieee") is not None):
            r23_state["tc_ext"] = info["nwk"]["src_ieee"]
        if cluster == zc.ZDO_SECURITY_START_KEY_UPDATE_REQ:
            try:
                req = parse_start_key_update_req_payload(plain)
            except ValueError as exc:
                print(f"prekey: malformed start-key-update: {exc}", flush=True)
                return False
            selected = req["selected_key_neg"]
            tsn = req["tsn"]
            if r23_state.get("tc_ext") is None:
                r23_state["tc_ext"] = selected["sender_eui64"]
            psk, secret = resolve_selected_psk(selected)
            status = zc.ZDP_SUCCESS if psk is not None else zc.ZDP_NOT_AUTHORIZED
            r23_state["dlk_proto"] = selected["protocol"]
            if psk is not None:
                r23_state["psk"] = psk
                r23_state["secret"] = secret
                print(
                    f"prekey: start-key-update tsn={tsn} "
                    f"proto={selected['protocol']} secret=0x{selected['secret']:02x} "
                    f"relayed={int(relayed)} status=0", flush=True)
            else:
                print(
                    f"prekey: start-key-update tsn={tsn} rejected "
                    f"(proto={selected['protocol']} secret=0x{selected['secret']:02x})",
                    flush=True)
            rsp = build_start_key_update_rsp_payload(tsn, status)
            inner = inner_aps_data(0x8045, rsp)
            send_prekey_inner(inner, relayed, "start-key-update-rsp")
            return True
        if cluster == zc.ZDO_SECURITY_START_KEY_NEG_REQ:
            try:
                req = parse_key_neg_req_payload(plain)
            except ValueError as exc:
                print(f"prekey: malformed start-key-neg: {exc}", flush=True)
                return False
            tsn = req["tsn"]
            proto = r23_state.get("dlk_proto")
            if proto is None:
                proto = getattr(args, "dlk_proto", None) or zc.KEY_NEG_PROTO_SPEKE_SHA256
                r23_state["dlk_proto"] = proto
            psk = r23_state.get("psk")
            if psk is None:
                print("prekey: start-key-neg without usable PSK", flush=True)
                rsp = build_key_neg_rsp_payload(
                    tsn, ext, bytes(32), zc.ZDP_NOT_AUTHORIZED)
                send_prekey_inner(inner_aps_data(0x8040, rsp), relayed,
                                  "start-key-neg-rsp")
                return True
            if proto == zc.KEY_NEG_PROTO_STATIC:
                dlk = link_key
                rsp = build_key_neg_rsp_payload(tsn, ext, bytes(32))
                send_prekey_inner(inner_aps_data(0x8040, rsp), relayed,
                                  "start-key-neg-rsp")
            else:
                peer_eui = req["eui64"]
                peer_pub = bytes(req["public_point"])
                cache_key = (proto, bytes(psk), peer_eui, peer_pub)
                cached = prekey_ctx["neg_cache"].get(cache_key)
                if cached is None:
                    priv, own_pub = zc.speke_generate_keypair(psk, proto)
                    dlk = zc.speke_derive_link_key(
                        priv, peer_pub, ext, peer_eui, psk, proto,
                        own_public=own_pub)
                    prekey_ctx["neg_cache"][cache_key] = (priv, own_pub, dlk)
                else:
                    priv, own_pub, dlk = cached
                rsp = build_key_neg_rsp_payload(tsn, ext, own_pub)
                send_prekey_inner(inner_aps_data(0x8040, rsp), relayed,
                                  "start-key-neg-rsp")
            r23_state["dlk"] = dlk
            print(
                f"prekey: start-key-neg tsn={tsn} peer={req['eui64']:016x} "
                f"dlk={dlk.hex()}", flush=True)
            verify_payload = build_verify_key_payload(0x04, ext, dlk)
            verify_inner = prekey_command(verify_payload, security=False)
            send_prekey_inner(verify_inner, relayed, "verify-key")
            prekey_ctx["verify_sent"] = True
            return True
        if cluster == zc.ZDO_SECURITY_RETRIEVE_AUTH_TOKEN_REQ:
            try:
                req = parse_retrieve_auth_token_req_payload(plain)
            except ValueError:
                return False
            token = r23_state.get("auth_token") or pre_psk or zc.WELL_KNOWN_PSK
            token = bytes(token)[:16].ljust(16, b"\x00")
            r23_state["auth_token"] = token
            rsp = build_retrieve_auth_token_rsp_payload(req["tsn"], token)
            send_prekey_inner(inner_aps_data(0x8041, rsp, security=True),
                              relayed, "retrieve-auth-token-rsp")
            return True
        if cluster == zc.ZDO_SECURITY_CHALLENGE_REQ:
            try:
                req = parse_challenge_req_payload(plain)
            except ValueError:
                return False
            resp_eui = ext
            challenge = req["challenge"]
            aps_fc = 0x3000 + len(prekey_ctx["sent_keys"])
            challenge_fc = (info.get("aps_aux") or {}).get("frame_counter", 0)
            link = r23_state.get("dlk") or link_key
            rsp = zc.build_challenge_rsp_payload(
                req["tsn"], resp_eui, challenge, aps_fc, challenge_fc, link)
            send_prekey_inner(
                inner_aps_data(0x8047, rsp, security=True, aps_fc=aps_fc),
                relayed, "challenge-rsp")
            r23_state["challenge_ok"] = True
            return True
        return False

    if allow_r23_detect:
        for line in pending_prekey_lines:
            handle_prekey_line(line)
        pending_prekey_lines.clear()

    def try_transport_key(line):
        keys = []
        for k in (r23_state.get("dlk"), link_key, install_key):
            if k is not None and k not in keys:
                keys.append(k)
        if not keys:
            keys = [link_key]
        for k in keys:
            got = transport_key_from_line(
                line, k, ext, args.tc_ext, net_key=None,
                sec_level=args.sec_level)
            if got:
                got["used_link_key"] = k
                return got
        return None

    for rnd in range(0 if resumed else args.key_rounds):
        pre = []
        if args.poll:
            req = build_data_request(poll_seq, pan, parent, short_addr)
            poll_seq = (poll_seq + 1) & 0xFF
            if use_key_txrx:
                # Capture the poll-triggered pending Transport Key on the
                # joiner board itself: the parent ACK carries frame-pending
                # and the queued key follows immediately.  A host-side
                # ZBACK round trip would be too slow for this capture, and
                # triggering the second board on the poll truncates it.
                last, pre, trig_stat = send_frame_then_rx_capture(
                    port, req, freq, args.amp, 50,
                    getattr(args, "key_trig_ms", 150),
                    getattr(args, "key_trig_thr", 30),
                    getattr(args, "key_min_len", 20),
                    show_bad=0,
                    ed2=getattr(args, "key_ed2", 80000))
                print(f"poll round {rnd}: {trig_stat}", flush=True)
            elif args.frame_tx and not use_ack:
                last, pre = send_frame(port, req, freq, args.amp, mode=1028,
                                       delay_us=50, sniff=args.sniff)
                print(f"poll round {rnd}: {last}", flush=True)
            else:
                if use_ack:
                    pause_sniffer()
                last = send_burst(
                    port, req, freq, args.amp,
                    count=max(1, args.poll_repeat),
                    gap_us=args.burst_gap_us, jitter_us=args.burst_jitter_us)
                if use_ack:
                    resume_sniffer()
                print(f"poll round {rnd}: {last}", flush=True)
        if tk:
            break
        if use_key_txrx:
            # The joiner's own triggered capture must produce the key frame;
            # drain sniffer lines only for debug output so a second board or
            # frame log cannot mask a missed ZBTXRX capture.
            frames = []
            drained = sniffer_frames()
            if args.debug_frames:
                for line in drained:
                    print(f"DEBUG-SNIFFER {line}", flush=True)
        else:
            frames, _ = sniff_batch(args.key_captures)
        for line in pre + frames:
            if args.debug_frames:
                print(f"DEBUG {line}", flush=True)
            if allow_r23_detect and handle_prekey_line(line):
                continue
            tk = try_transport_key(line)
            if tk:
                print(line, flush=True)
                break
            fields = parse_fields(line)
            if "apsdecfail" in fields or "decfail" in fields:
                print(line, flush=True)
        if tk:
            break
        print(f"key round {rnd}: transport key not yet received", flush=True)
    if not tk:
        if sniffer is not None:
            sniffer.stop()
        print("join: no Transport Key received")
        return 4
    if tk.get("key_type") != 1:
        if sniffer is not None:
            sniffer.stop()
        print(f"join: unexpected Transport Key type {tk.get('key_type')} (expected network key 1)")
        return 4

    if use_key_txrx and not resumed:
        # The full-frame key capture on the joiner does not transmit a MAC ACK
        # in time.  Poll once more with the normal real-time ZBACK listener:
        # a stock parent keeps the indirect Transport Key queued, retransmits
        # it, and the joiner ACKs the retry immediately so the parent clears
        # its pending queue.
        retry_req = build_data_request(poll_seq, pan, parent, short_addr)
        poll_seq = (poll_seq + 1) & 0xFF
        retry_last, retry_frames = send_j(
            retry_req,
            listen_ms=ack_listen_ms_for_captures(
                max(20, min(args.key_captures, 40))))
        print(f"key delivery-ack poll: {retry_last} "
              f"(frames={len(retry_frames)})", flush=True)

    if (r23_state.get("dlk") is not None and
            tk.get("used_link_key") == r23_state.get("dlk") and
            not prekey_ctx.get("confirm_seen")):
        prekey_ctx["confirm_seen"] = True
        print(f"prekey: dlk confirmed via transport-key "
              f"key={r23_state['dlk'].hex()}", flush=True)
        cap.command_line(port, f"ZBKEY LINK {r23_state['dlk'].hex()}")

    net_key = tk["key"]
    key_seq = tk.get("seq")
    if key_seq is None:
        key_seq = args.key_seq
    key_seq &= 0xFF
    print(
        f"transport key: type={tk['key_type']} key={net_key.hex()} seq={key_seq} "
        f"src={tk.get('src_ext')} dst={tk.get('dst_ext')}",
        flush=True,
    )
    print(
        cap.command_line(
            port, f"ZBKEY NWK {net_key.hex()} {key_seq} {args.sec_level & 7}"
        ).strip(),
        flush=True,
    )
    tc_ext = tk.get("src_ext")
    if tc_ext is None:
        tc_ext = args.tc_ext
    if tc_ext is None:
        tc_ext = r23_state.get("tc_ext")
    if r23_state.get("tc_ext") is None and tc_ext is not None:
        r23_state["tc_ext"] = tc_ext
    if tc_ext is not None:
        print(
            cap.command_line(port, f"ZBKEY TC {tc_ext & 0xFFFFFFFFFFFFFFFF:016x}").strip(),
            flush=True,
        )

    if resumed and not resumed.get("announce", False):
        announce_pre = list(pref)
        pref = []
    else:
        ann_fc = (int(resumed.get("nwk_fc", args.frame_counter))
                  if resumed else args.frame_counter)
        ann_kwargs = {}
        if use_ack:
            ann_kwargs = {"mac_dst": parent, "nwk_dst": 0xFFFD, "aps_fc": 0x08}
        ann = build_device_announce(
            short_addr,
            ext,
            args.capability,
            pan,
            net_key,
            key_seq,
            ann_fc,
            args.nwk_seq,
            args.mac_seq,
            args.aps_counter,
            **ann_kwargs,
        )
        announce_listened = False
        if use_ack:
            if getattr(args, "ack_tx_repeat", 1) > 1:
                pause_sniffer()
                announce_reply = send_burst(
                    port, ann.hex(), freq, args.amp,
                    count=int(args.ack_tx_repeat), gap_us=args.burst_gap_us,
                    jitter_us=args.burst_jitter_us)
                resume_sniffer()
                announce_pre0 = []
            else:
                announce_listen_captures = (
                    args.announce_listen_captures if args.announce_listen_captures else 10)
                announce_reply, announce_pre0 = send_j(
                    ann.hex(),
                    listen_ms=ack_listen_ms_for_captures(announce_listen_captures))
                announce_reply = f"{announce_reply} (fast single TX)"
                announce_listened = True
        else:
            announce_reply = send_burst(
                port, ann.hex(), freq, args.amp,
                count=max(1, args.announce_repeat),
                gap_us=args.burst_gap_us, jitter_us=args.burst_jitter_us)
            announce_pre0 = []
        print(f"device announce: {announce_reply}", flush=True)
        announce_pre = list(announce_pre0) + pref
        pref = []
        if args.announce_listen_captures and not announce_listened:
            more, _ = sniff_batch(args.announce_listen_captures)
            announce_pre.extend(more)

    # Post-join: answer Trust Center Node Descriptor requests, request an
    # updated Trust Center link key, verify it, and accept the Confirm Key.
    # In Zigbee 4.0 mode also serve the Security ZDO clusters, Active EP /
    # Simple Descriptor, and ZCL 8 Basic/Identify/OnOff servers.
    r23_start_active = (r23_state["active"] or r23_state["saw_peer_r23"] or
                        r23_state["nwk_commissioning"] or
                        r23_state.get("dlk") is not None)
    current_lk = r23_state.get("dlk") or link_key
    ctx = {
        "current_link_key": current_lk,
        "new_link_key": (r23_state.get("dlk")
                         if prekey_ctx.get("confirm_seen") else None),
        "confirmed": bool(r23_state.get("dlk") and
                          prekey_ctx.get("confirm_seen")),
        "node_desc_rsp": False,
        "nwk_seq": (args.nwk_seq + 1) & 0xFF,
        "mac_seq": (args.mac_seq + 1) & 0xFF,
        "aps_counter": (args.aps_counter + 1) & 0xFF,
        "nwk_fc": (args.frame_counter + 1) & 0xFFFFFFFF,
        "aps_fc": 0x2000,
        "security_aps_fc": 0x4000,
        "verify_nwk_seq": (args.nwk_seq + 2) & 0xFF,
        "verify_mac_seq": (args.mac_seq + 2) & 0xFF,
        "verify_aps_counter": (args.aps_counter + 2) & 0xFF,
        "verify_nwk_fc": (args.frame_counter + 2) & 0xFFFFFFFF,
        "node_desc": build_node_descriptor(
            logical_type=2, stack_rev=args.stack_rev, mac_cap=args.capability,
            frag_supported=r23_start_active),
    }
    if resumed:
        r_lk = resumed.get("current_link_key")
        if isinstance(r_lk, str):
            r_lk = bytes.fromhex(r_lk)
        if r_lk:
            ctx["current_link_key"] = bytes(r_lk)
            cap.command_line(port, f"ZBKEY LINK {ctx['current_link_key'].hex()}")
        ctx["confirmed"] = bool(resumed.get("confirmed", True))
        ctx["node_desc_rsp"] = bool(resumed.get("node_desc_rsp", True))
        ctx["nwk_fc"] = int(resumed.get("nwk_fc", 0x100)) & 0xFFFFFFFF
        ctx["aps_fc"] = int(resumed.get("aps_fc", 0x3000)) & 0xFFFFFFFF
        ctx["security_aps_fc"] = int(resumed.get("security_aps_fc", 0x4000)) & 0xFFFFFFFF
        ctx["nwk_seq"] = int(resumed.get("nwk_seq", ctx["nwk_seq"])) & 0xFF
        ctx["mac_seq"] = int(resumed.get("mac_seq", ctx["mac_seq"])) & 0xFF
        ctx["aps_counter"] = int(resumed.get("aps_counter", ctx["aps_counter"])) & 0xFF
    dev_state = {
        "identify_time": 0,
        "on_off": False,
        "power_source": 0x01,
        "stack_rev": args.stack_rev,
        "zcl_version": 0,
        "bindings": [],
    }
    if app_profile.get("dev_state"):
        dev_state.update(app_profile["dev_state"])
    seen_nwk_frames = {}
    captured_post = 0
    decrypted_post = 0

    def next_nwk_counters():
        c = (ctx["nwk_seq"], ctx["mac_seq"], ctx["aps_counter"], ctx["nwk_fc"])
        ctx["nwk_seq"] = (ctx["nwk_seq"] + 1) & 0xFF
        ctx["mac_seq"] = (ctx["mac_seq"] + 1) & 0xFF
        ctx["aps_counter"] = (ctx["aps_counter"] + 1) & 0xFF
        ctx["nwk_fc"] = (ctx["nwk_fc"] + 1) & 0xFFFFFFFF
        return c

    def send_post(psdu_hex, label, listen_ms=None):
        if use_ack:
            repeat = max(1, int(getattr(args, "ack_tx_repeat", 1)))
            if repeat > 1:
                if len(psdu_hex) >= 140:
                    repeat = max(repeat * 4, 64)
                pause_sniffer()
                last = send_burst(
                    port, psdu_hex, freq, args.amp, count=repeat,
                    gap_us=args.burst_gap_us, jitter_us=args.burst_jitter_us)
                resume_sniffer()
                pre = []
            else:
                last, pre = send_j(psdu_hex, listen_ms=listen_ms)
            print(f"post: {label} sent ({last})", flush=True)
            return pre
        repeat = max(1, args.post_repeat)
        if repeat > 1 and len(psdu_hex) >= 140:
            repeat = max(repeat * 4, 128)
        last = send_burst(
            port, psdu_hex, freq, args.amp, count=repeat,
            gap_us=args.burst_gap_us, jitter_us=args.burst_jitter_us)
        print(f"post: {label} sent ({last})", flush=True)
        return []

    def send_verify():
        payload = build_verify_key_payload(0x04, ext, ctx["new_link_key"])
        nwk_seq, mac_seq, aps_counter, nwk_fc = next_nwk_counters()
        frame = build_nwk_secured_aps_command(
            pan, parent, short_addr, net_key, ctx["current_link_key"],
            key_seq, nwk_fc, ext, payload, aps_counter, nwk_seq, mac_seq,
            aps_security=False, nwk_dst=0x0000,
        )
        pre = send_post(frame.hex(), "verify-key")
        for line in pre:
            handle_post_line(line)

    def send_request_key():
        payload = build_request_key_payload(0x04)
        nwk_seq, mac_seq, aps_counter, nwk_fc = next_nwk_counters()
        frame = build_nwk_secured_aps_command(
            pan, parent, short_addr, net_key,
            ctx["current_link_key"], key_seq, nwk_fc, ext, payload,
            aps_counter, nwk_seq, mac_seq, aps_security=True,
            aps_key_id=0, aps_frame_counter=ctx["aps_fc"], nwk_dst=0x0000,
        )
        ctx["aps_fc"] = (ctx["aps_fc"] + 1) & 0xFFFFFFFF
        pre = send_post(frame.hex(), "request-key")
        for line in pre:
            handle_post_line(line)

    current_post_round = 0

    def send_post_aps_data(cluster, payload, dst_ep=0, src_ep=0,
                           aps_security=False, link_key_opt=None,
                           aps_fc_val=None, profile=0x0000, nwk_dst=None,
                           label=None):
        nwk_seq, mac_seq, aps_counter, nwk_fc = next_nwk_counters()
        if aps_fc_val is None:
            aps_fc_val = ctx["security_aps_fc"]
            ctx["security_aps_fc"] = (ctx["security_aps_fc"] + 1) & 0xFFFFFFFF
        lk = link_key_opt if link_key_opt is not None else ctx["current_link_key"]
        frame = build_nwk_secured_aps_data(
            pan, parent, short_addr, net_key, key_seq, nwk_fc, ext,
            cluster, payload, aps_counter, nwk_seq, mac_seq,
            profile=profile, dst_ep=dst_ep, src_ep=src_ep,
            nwk_dst=nwk_dst, aps_security=aps_security, link_key=lk,
            aps_key_id=0, aps_frame_counter=aps_fc_val,
            verified_fc=bool(aps_security),
        )
        pre = send_post(frame.hex(), label or f"cluster-0x{cluster:04x}")
        if pre:
            ctx.setdefault("queued_post", []).extend(pre)
        return pre

    def send_post_aps_cmd(aps_payload, aps_security=True, link_key_opt=None,
                          aps_fc_val=None, nwk_dst=0x0000, label=None):
        nwk_seq, mac_seq, aps_counter, nwk_fc = next_nwk_counters()
        if aps_fc_val is None:
            aps_fc_val = ctx["security_aps_fc"]
            ctx["security_aps_fc"] = (ctx["security_aps_fc"] + 1) & 0xFFFFFFFF
        lk = link_key_opt if link_key_opt is not None else ctx["current_link_key"]
        frame = build_nwk_secured_aps_command(
            pan, parent, short_addr, net_key, lk, key_seq, nwk_fc, ext,
            aps_payload, aps_counter, nwk_seq, mac_seq,
            aps_security=aps_security, aps_key_id=0,
            aps_frame_counter=aps_fc_val, nwk_dst=nwk_dst,
            verified_fc=bool(aps_security),
        )
        pre = send_post(frame.hex(), label or "aps-command")
        if pre:
            ctx.setdefault("queued_post", []).extend(pre)
        return pre

    def send_post_aps_ack(aps, nwk_dst):
        ack_aps = zc.build_aps_ack_frame(aps)
        nwk_seq, mac_seq, _aps_counter, nwk_fc = next_nwk_counters()
        frame = build_nwk_aps_psdu(
            pan, parent, short_addr, ack_aps, nwk_seq, mac_seq,
            net_key=net_key, key_seq=key_seq, nwk_frame_counter=nwk_fc,
            src_ext=ext, nwk_dst=nwk_dst,
        )
        pre = send_post(frame.hex(), f"aps-ack-c{aps.get('counter')}", listen_ms=25)
        if pre:
            ctx.setdefault("queued_post", []).extend(pre)

    def handle_security_cluster(cluster, plain, info):
        aps = info["aps"]
        src_nwk = info["nwk"].get("src") or 0x0000
        nwk_dst = src_nwk if src_nwk not in (0xFFFF, 0xFFFE, 0x0000) else 0x0000
        link = r23_state.get("dlk") or ctx["current_link_key"]
        sec = bool(aps.get("security"))
        r23_state["active"] = True
        r23_state["saw_peer_r23"] = True
        if cluster not in r23_state["security_clusters"]:
            r23_state["security_clusters"].append(cluster)
        tsn = plain[0] if plain else 0
        if cluster == zc.ZDO_SECURITY_START_KEY_UPDATE_REQ:
            req = parse_start_key_update_req_payload(plain)
            selected = req["selected_key_neg"]
            psk, secret = resolve_selected_psk(selected)
            status = (zc.ZDP_SUCCESS if psk is not None
                      else zc.ZDP_NOT_AUTHORIZED)
            if psk is not None:
                r23_state["psk"] = psk
                r23_state["secret"] = secret
            r23_state["dlk_proto"] = selected["protocol"]
            if r23_state.get("tc_ext") is None:
                r23_state["tc_ext"] = selected["sender_eui64"]
            print(f"post: security start-key-update tsn={req['tsn']} "
                  f"proto={selected['protocol']} secret=0x{selected['secret']:02x} "
                  f"status={status}", flush=True)
            rsp = build_start_key_update_rsp_payload(req["tsn"], status)
            send_post_aps_data(0x8045, rsp, aps_security=sec,
                               link_key_opt=link, nwk_dst=nwk_dst,
                               label="start-key-update-rsp")
            return True
        if cluster == zc.ZDO_SECURITY_START_KEY_NEG_REQ:
            req = parse_key_neg_req_payload(plain)
            proto = (r23_state.get("dlk_proto") if
                     r23_state.get("dlk_proto") is not None else
                     (getattr(args, "dlk_proto", None) or
                      zc.KEY_NEG_PROTO_SPEKE_SHA256))
            psk = r23_state.get("psk")
            if psk is None:
                rsp = build_key_neg_rsp_payload(
                    req["tsn"], ext, bytes(32), zc.ZDP_NOT_AUTHORIZED)
                send_post_aps_data(0x8040, rsp, aps_security=sec,
                                   link_key_opt=link, nwk_dst=nwk_dst,
                                   label="start-key-neg-rsp")
                return True
            if proto == zc.KEY_NEG_PROTO_STATIC:
                dlk = link_key
                rsp = build_key_neg_rsp_payload(req["tsn"], ext, bytes(32))
            else:
                peer_pub = bytes(req["public_point"])
                cache_key = (proto, bytes(psk), req["eui64"], peer_pub)
                neg_cache = ctx.setdefault("neg_cache", {})
                cached = neg_cache.get(cache_key)
                if cached is None:
                    priv, own_pub = zc.speke_generate_keypair(psk, proto)
                    dlk = zc.speke_derive_link_key(
                        priv, peer_pub, ext, req["eui64"], psk, proto,
                        own_public=own_pub)
                    neg_cache[cache_key] = (priv, own_pub, dlk)
                else:
                    priv, own_pub, dlk = cached
                rsp = build_key_neg_rsp_payload(req["tsn"], ext, own_pub)
            send_post_aps_data(0x8040, rsp, aps_security=sec,
                               link_key_opt=link, nwk_dst=nwk_dst,
                               label="start-key-neg-rsp")
            r23_state["dlk"] = dlk
            ctx["new_link_key"] = dlk
            print(f"post: security start-key-neg tsn={req['tsn']} "
                  f"proto={proto} dlk={dlk.hex()}", flush=True)
            verify_payload = build_verify_key_payload(0x04, ext, dlk)
            send_post_aps_cmd(verify_payload, aps_security=False,
                              link_key_opt=dlk, nwk_dst=nwk_dst,
                              label="verify-key")
            return True
        if cluster == zc.ZDO_SECURITY_RETRIEVE_AUTH_TOKEN_REQ:
            req = parse_retrieve_auth_token_req_payload(plain)
            token = (r23_state.get("auth_token") or pre_psk or
                     install_key or zc.WELL_KNOWN_PSK)
            token = bytes(token)[:16].ljust(16, b"\x00")
            r23_state["auth_token"] = token
            rsp = build_retrieve_auth_token_rsp_payload(req["tsn"], token)
            send_post_aps_data(0x8041, rsp, aps_security=True,
                               link_key_opt=link, nwk_dst=nwk_dst,
                               label="retrieve-auth-token-rsp")
            return True
        if cluster == zc.ZDO_SECURITY_GET_AUTH_LEVEL_REQ:
            target = ext
            try:
                for tag, val in zc.decode_tlvs(plain[1:]):
                    if tag == 0 and len(val) >= 8:
                        target = int.from_bytes(val[:8], "little")
            except ValueError:
                pass
            rsp = build_get_auth_level_rsp_payload(
                tsn, target,
                initial_join_method=(1 if install_key is not None else 0),
                active_link_key_type=1)
            send_post_aps_data(0x8042, rsp, aps_security=True,
                               link_key_opt=link, nwk_dst=nwk_dst,
                               label="get-auth-level-rsp")
            return True
        if cluster == zc.ZDO_SECURITY_SET_CONFIG_REQ:
            statuses = []
            try:
                for tag, _val in zc.decode_tlvs(plain[1:]):
                    statuses.append((tag, zc.ZDP_SUCCESS))
            except ValueError:
                pass
            rsp = build_security_set_config_rsp_payload(tsn, statuses)
            send_post_aps_data(0x8043, rsp, aps_security=True,
                               link_key_opt=link, nwk_dst=nwk_dst,
                               label="set-config-rsp")
            return True
        if cluster == zc.ZDO_SECURITY_GET_CONFIG_REQ:
            rsp = build_security_get_config_rsp_payload(
                tsn, zc.tlv_config_params(0x0001))
            send_post_aps_data(0x8044, rsp, aps_security=True,
                               link_key_opt=link, nwk_dst=nwk_dst,
                               label="get-config-rsp")
            return True
        if cluster == zc.ZDO_SECURITY_DECOMMISSION_REQ:
            rsp = build_security_decommission_rsp_payload(tsn)
            send_post_aps_data(0x8046, rsp, aps_security=True,
                               link_key_opt=link, nwk_dst=nwk_dst,
                               label="decommission-rsp")
            print(f"post: security decommission tsn={tsn}", flush=True)
            return True
        if cluster == zc.ZDO_SECURITY_CHALLENGE_REQ:
            req = parse_challenge_req_payload(plain)
            out_fc = ctx["security_aps_fc"]
            ctx["security_aps_fc"] = (ctx["security_aps_fc"] + 1) & 0xFFFFFFFF
            challenge_fc = (info.get("aps_aux") or {}).get("frame_counter", 0)
            rsp = zc.build_challenge_rsp_payload(
                req["tsn"], ext, req["challenge"], out_fc, challenge_fc,
                link)
            send_post_aps_data(0x8047, rsp, aps_security=True,
                               link_key_opt=link, aps_fc_val=out_fc,
                               nwk_dst=nwk_dst, label="challenge-rsp")
            r23_state["challenge_ok"] = True
            print(f"post: security challenge-rsp tsn={req['tsn']} "
                  f"aps_fc={out_fc} challenge_fc={challenge_fc}", flush=True)
            return True
        return False

    def handle_post_line(line):
        fields = parse_fields(line)
        if fields.get("type") != "data" or "psdu" not in fields:
            return
        candidates = []
        for cand in (ctx["current_link_key"], ctx["new_link_key"],
                     r23_state.get("dlk"), link_key, install_key):
            if cand is not None and cand not in candidates:
                candidates.append(cand)
        info = None
        for lk in candidates:
            try:
                info = decrypt_nwk_aps_psdu(fields["psdu"], net_key, lk,
                                            args.sec_level, src_ext=tc_ext)
                break
            except (ValueError, IndexError):
                continue
        if info is None:
            if getattr(args, "debug_frames", False):
                dst_s = fields.get("dst", "")
                if dst_s.lower() == f"0x{short_addr:04x}":
                    print(f"DEBUG-POST-FAIL {line}", flush=True)
            return False
        aps = info["aps"]
        plain = info["plain"]
        if info["nwk"]["dst"] not in (short_addr, 0xFFFD, 0xFFFF):
            return True
        if getattr(args, "debug_frames", False):
            print(f"DEBUG-POST {line}", flush=True)
        now_m = time.monotonic()
        if (app_profile.get("aps_ack") and
                info["nwk"]["dst"] == short_addr and
                aps.get("ack_req") and
                aps["type"] in (0, 1) and
                (aps["type"] == 1 or aps.get("delivery", 0) == 0)):
            ack_id = ("ack", info["nwk"]["src"], info["nwk"]["seq"],
                      aps["type"], aps.get("counter"))
            prev_ack_t = seen_nwk_frames.get(ack_id)
            if prev_ack_t is None or (now_m - prev_ack_t) >= 0.08:
                seen_nwk_frames[ack_id] = now_m
                send_post_aps_ack(aps, info["nwk"]["src"])
        if app_profile.get("dedup_nwk_seq"):
            nwk_key_id = ("app", info["nwk"]["src"], info["nwk"]["seq"],
                          aps["type"], aps.get("counter"))
            prev_t = seen_nwk_frames.get(nwk_key_id)
            if prev_t is not None and (now_m - prev_t) < 0.35:
                return True
            seen_nwk_frames[nwk_key_id] = now_m
            if len(seen_nwk_frames) > 128:
                cutoff = now_m - 2.0
                for k_old in [k for k, t in seen_nwk_frames.items() if t < cutoff]:
                    seen_nwk_frames.pop(k_old, None)
        if aps["type"] == 0:
            cluster = aps.get("cluster_id")
            if cluster == 0x0002 and len(plain) >= 3:
                tsn = plain[0]
                addr = int.from_bytes(plain[1:3], "little")
                if addr != short_addr:
                    return True
                if ctx.get("last_node_desc_tsn") == tsn:
                    return True
                ctx["last_node_desc_tsn"] = tsn
                r23_req = False
                try:
                    req = parse_node_desc_request_payload(plain)
                    if req["tlvs"]:
                        r23_req = True
                        r23_state["active"] = True
                        r23_state["saw_peer_r23"] = True
                        if req["supported_key_neg"]:
                            print(f"post: node-desc-req r23 tlvs="
                                  f"{[t for t, _ in req['tlvs']]} "
                                  f"key_neg={req['supported_key_neg']}",
                                  flush=True)
                except ValueError:
                    pass
                print(f"post: node-desc-req tsn={tsn} addr=0x{addr:04x}", flush=True)
                nd_tlvs = b""
                if r23_req or r23_start_active or r23_state["active"]:
                    node_desc = build_node_descriptor(
                        logical_type=2, stack_rev=args.stack_rev,
                        mac_cap=args.capability, frag_supported=True)
                    proto = (r23_state.get("dlk_proto") if
                             r23_state.get("dlk_proto") is not None else
                             zc.KEY_NEG_PROTO_SPEKE_SHA256)
                    secret = (r23_state.get("secret") if
                              r23_state.get("secret") is not None else
                              zc.PSK_ANONYMOUS)
                    sender = r23_state.get("tc_ext") or tc_ext or 0
                    nd_tlvs = (zc.tlv_selected_key_neg(proto, secret, sender) +
                               zc.tlv_frag_params(short_addr, 0x01, 128))
                else:
                    node_desc = ctx["node_desc"]
                rsp = build_node_desc_response_payload(
                    tsn, 0, short_addr, node_desc, nd_tlvs)
                nwk_seq, mac_seq, aps_counter, nwk_fc = next_nwk_counters()
                frame = build_nwk_secured_aps_data(
                    pan, parent, short_addr, net_key, key_seq, nwk_fc, ext,
                    0x8002, rsp, aps_counter, nwk_seq, mac_seq,
                    nwk_dst=info["nwk"]["src"],
                )
                pre = send_post(frame.hex(), "node-desc-rsp")
                ctx["node_desc_rsp"] = True
                for pline in pre:
                    handle_post_line(pline)
            elif cluster == 0x0005 and len(plain) >= 3:
                req = parse_active_ep_req_payload(plain)
                if req["nwk_addr"] != short_addr:
                    return True
                rsp = zc.build_active_ep_rsp_payload(
                    req["tsn"], short_addr, [1])
                print(f"post: active-ep-req tsn={req['tsn']} -> endpoints=[1]",
                      flush=True)
                send_post_aps_data(
                    0x8005, rsp, dst_ep=aps.get("src_ep") or 0,
                    src_ep=aps.get("dst_ep") or 0,
                    aps_security=bool(aps.get("security")),
                    nwk_dst=info["nwk"]["src"], label="active-ep-rsp")
            elif cluster == zc.ZDO_POWER_DESC_REQ and len(plain) >= 3:
                tsn = plain[0]
                addr = int.from_bytes(plain[1:3], "little")
                if addr != short_addr:
                    return True
                pdesc = 0xC121 if (args.capability & 0x08) == 0 else 0xC110
                rsp = zc.build_power_desc_rsp_payload(tsn, short_addr, pdesc)
                print(f"post: power-desc-req tsn={tsn} -> 0x{pdesc:04x}",
                      flush=True)
                send_post_aps_data(
                    zc.ZDO_POWER_DESC_RSP, rsp,
                    dst_ep=aps.get("src_ep") or 0,
                    src_ep=aps.get("dst_ep") or 0,
                    aps_security=bool(aps.get("security")),
                    nwk_dst=info["nwk"]["src"], label="power-desc-rsp")
            elif cluster == 0x0004 and len(plain) >= 4:
                req = parse_simple_desc_req_payload(plain)
                if req["nwk_addr"] != short_addr:
                    return True
                target_ep = app_profile.get("endpoint", 1)
                if req["endpoint"] == target_ep:
                    rsp = zc.build_simple_desc_rsp_payload(
                        req["tsn"], short_addr, target_ep,
                        app_profile.get("profile_id", 0x0104),
                        app_profile.get("device_id", 0x0100),
                        app_profile.get("in_clusters",
                                        [0x0000, 0x0003, 0x0006]),
                        app_profile.get("out_clusters", []),
                        device_version=app_profile.get("device_version", 1))
                    status = 0
                    ctx["simple_desc_rsp"] = True
                else:
                    rsp = zc.build_simple_desc_rsp_payload(
                        req["tsn"], short_addr, req["endpoint"], 0, 0, [],
                        [], status=zc.ZDP_INVALID_EP)
                    status = zc.ZDP_INVALID_EP
                print(f"post: simple-desc-req tsn={req['tsn']} "
                      f"ep={req['endpoint']} status={status}", flush=True)
                send_post_aps_data(
                    0x8004, rsp, dst_ep=aps.get("src_ep") or 0,
                    src_ep=aps.get("dst_ep") or 0,
                    aps_security=bool(aps.get("security")),
                    nwk_dst=info["nwk"]["src"], label="simple-desc-rsp")
            elif cluster in (zc.ZDO_BIND_REQ, zc.ZDO_UNBIND_REQ) and len(plain) >= 1:
                tsn = plain[0]
                bind_info = None
                try:
                    bind_info = zc.parse_bind_req_payload(plain)
                except ValueError:
                    pass
                if cluster == zc.ZDO_BIND_REQ and bind_info is not None:
                    dev_state.setdefault("bindings", []).append(bind_info)
                rsp_cluster = (zc.ZDO_BIND_RSP if cluster == zc.ZDO_BIND_REQ
                               else zc.ZDO_UNBIND_RSP)
                label = ("bind-rsp" if cluster == zc.ZDO_BIND_REQ
                         else "unbind-rsp")
                b_cls = (f"0x{bind_info['cluster_id']:04x}"
                         if bind_info is not None else "?")
                print(f"post: {label[:-4]}-req tsn={tsn} cluster={b_cls} -> status=0",
                      flush=True)
                send_post_aps_data(
                    rsp_cluster, zc.build_bind_rsp_payload(tsn, zc.ZDP_SUCCESS),
                    dst_ep=aps.get("src_ep") or 0,
                    src_ep=aps.get("dst_ep") or 0,
                    aps_security=bool(aps.get("security")),
                    nwk_dst=info["nwk"]["src"], label=label)
            elif cluster in (
                    zc.ZDO_SECURITY_START_KEY_UPDATE_REQ,
                    zc.ZDO_SECURITY_START_KEY_NEG_REQ,
                    zc.ZDO_SECURITY_RETRIEVE_AUTH_TOKEN_REQ,
                    zc.ZDO_SECURITY_GET_AUTH_LEVEL_REQ,
                    zc.ZDO_SECURITY_SET_CONFIG_REQ,
                    zc.ZDO_SECURITY_GET_CONFIG_REQ,
                    zc.ZDO_SECURITY_DECOMMISSION_REQ,
                    zc.ZDO_SECURITY_CHALLENGE_REQ):
                handle_security_cluster(cluster, plain, info)
            elif app_profile.get("zcl_handler") is not None and (
                    app_profile.get("zcl_clusters") is None or
                    cluster in app_profile["zcl_clusters"]):
                zcl_rsp = app_profile["zcl_handler"](
                    cluster, plain, dev_state, aps, info)
                if zcl_rsp is not None:
                    print(f"post: zcl cluster=0x{cluster:04x} -> "
                          f"rsp len={len(zcl_rsp)}", flush=True)
                    send_post_aps_data(
                        cluster, zcl_rsp, dst_ep=aps.get("src_ep") or 1,
                        src_ep=aps.get("dst_ep") or 1,
                        profile=aps.get("profile_id") or 0x0104,
                        aps_security=bool(aps.get("security")),
                        nwk_dst=info["nwk"]["src"], label="zcl-rsp")
            elif cluster in (zc.ZCL_CLUSTER_BASIC,
                             zc.ZCL_CLUSTER_IDENTIFY,
                             zc.ZCL_CLUSTER_ONOFF):
                zcl_rsp = handle_zcl_request(cluster, plain, dev_state)
                if zcl_rsp is not None:
                    print(f"post: zcl cluster=0x{cluster:04x} -> "
                          f"rsp len={len(zcl_rsp)}", flush=True)
                    send_post_aps_data(
                        cluster, zcl_rsp, dst_ep=aps.get("src_ep"),
                        src_ep=aps.get("dst_ep"), profile=0x0104,
                        aps_security=bool(aps.get("security")),
                        nwk_dst=info["nwk"]["src"], label="zcl-rsp")
        elif aps["type"] == 1:
            cmd = parse_aps_command_payload(plain)
            if not cmd:
                return True
            if cmd["cmd"] == "transport-key" and cmd.get("key_type") == 4:
                dst = cmd.get("dst_ext")
                if dst is not None and dst != ext:
                    return True
                if ctx["new_link_key"] != cmd["key"]:
                    ctx["new_link_key"] = cmd["key"]
                    print(
                        f"post: tc-link-key type=4 key={cmd['key'].hex()} "
                        f"src={cmd.get('src_ext')} dst={dst}",
                        flush=True,
                    )
                    send_verify()
            elif cmd["cmd"] == "verify-key":
                print(
                    f"post: unexpected verify-key from peer "
                    f"type={cmd['key_type']}",
                    flush=True,
                )
            elif cmd["cmd"] == "confirm-key":
                if ctx["confirmed"]:
                    return True
                ok = (cmd["status"] == 0x00 and
                      (cmd["key_type"] in (0x01, 0x02, 0x04)) and
                      cmd["dest_ext"] == ext and ctx["new_link_key"] is not None)
                print(
                    f"post: confirm-key status={cmd['status']} "
                    f"type={cmd['key_type']} dst={cmd['dest_ext']:016x} ok={ok}",
                    flush=True,
                )
                if ok:
                    reply_line = cap.command_line(
                        port, f"ZBKEY LINK {ctx['new_link_key'].hex()}").strip()
                    print(reply_line, flush=True)
                    ctx["current_link_key"] = ctx["new_link_key"]
                    ctx["confirmed"] = True
                    ctx["aps_fc"] = 0x3000
            else:
                print(
                    f"post: APS command {cmd.get('cmd')} id=0x{cmd['cmd_id']:02x}",
                    flush=True,
                )
        return True

    def drain_queued_post():
        while ctx.get("queued_post"):
            qline = ctx["queued_post"].pop(0)
            handle_post_line(qline)

    def post_poll_burst(max_polls=3, listen_ms=250, stop_when_confirmed=True):
        nonlocal poll_seq, captured_post, decrypted_post
        if not (use_ack and getattr(args, "post_poll", True) and
                (args.capability & 0x08) == 0):
            return 0
        acks = 0
        for _ in range(max_polls):
            req = build_data_request(poll_seq, pan, parent, short_addr)
            poll_seq = (poll_seq + 1) & 0xFF
            _, pframes = send_j(req, listen_ms=listen_ms)
            got_ack = int(ack_ctx.get("last_fields", {}).get("ack", "0") or 0)
            if got_ack:
                acks += 1
            captured_post += len(pframes)
            for line in pframes:
                ok_dec = handle_post_line(line)
                drain_queued_post()
                if ok_dec or "dec=1" in line or "apsdec=1" in line:
                    decrypted_post += 1
            if not got_ack or (stop_when_confirmed and
                               ctx["confirmed"] and ctx["node_desc_rsp"]):
                break
        return acks

    for line in announce_pre:
        handle_post_line(line)
    drain_queued_post()

    if args.verify_captures and not resumed:
        if args.verify_wait_ms > 0:
            time.sleep(args.verify_wait_ms / 1000.0)
        post_poll_burst(max_polls=2, listen_ms=250)
        for prnd in range(max(1, args.post_rounds)):
            current_post_round = prnd
            if ctx["confirmed"] and ctx["node_desc_rsp"]:
                break
            if not ctx["confirmed"] and args.key_update:
                if ctx["new_link_key"] is None:
                    send_request_key()
                else:
                    send_verify()
            post_poll_burst(max_polls=3, listen_ms=250)
            if ctx["confirmed"] and ctx["node_desc_rsp"]:
                break
            frames, stat = sniff_batch(args.verify_captures)
            captured_post += len(frames)
            for line in frames:
                ok_dec = handle_post_line(line)
                drain_queued_post()
                if ok_dec or "dec=1" in line or "apsdec=1" in line:
                    decrypted_post += 1
            if ctx["confirmed"] and ctx["node_desc_rsp"]:
                break
        print(
            f"post-join: node_desc_rsp={int(ctx['node_desc_rsp'])} "
            f"tc_link_key={ctx['new_link_key'].hex() if ctx['new_link_key'] else 'none'} "
            f"confirmed={int(ctx['confirmed'])}",
            flush=True,
        )
        print(
            f"verify: captured={captured_post} decrypted={decrypted_post}",
            flush=True,
        )
        if args.key_update and not ctx["confirmed"]:
            print("join: warning: TC link key update not confirmed", flush=True)
    if args.post_tail_seconds > 0 and not resumed:
        print(f"post-join: tail listening {args.post_tail_seconds:.1f}s", flush=True)
        tail_start = time.monotonic()
        tail_deadline = tail_start + args.post_tail_seconds
        tail_max = tail_start + max(args.post_tail_seconds,
                                    args.post_tail_seconds * 2.5)
        next_verify = tail_start
        while time.monotonic() < tail_deadline:
            if (args.key_update and not ctx["confirmed"] and
                    time.monotonic() >= next_verify):
                if ctx["new_link_key"] is None:
                    send_request_key()
                else:
                    send_verify()
                next_verify = time.monotonic() + 1.0
            post_poll_burst(max_polls=2, listen_ms=250,
                            stop_when_confirmed=not bool(app_profile))
            frames, _ = sniff_batch(args.tail_captures)
            for line in frames:
                if handle_post_line(line):
                    if (r23_state["active"] and
                            zc.ZDO_SECURITY_GET_CONFIG_REQ not in
                            r23_state["security_clusters"]):
                        tail_deadline = min(
                            tail_max,
                            max(tail_deadline, time.monotonic() + 1.5))
                drain_queued_post()
    if (allow_r23_detect and
            (r23_state["active"] or r23_state["saw_peer_r23"] or
             r23_state["nwk_commissioning"] or
             r23_state.get("dlk") is not None or zb_version == "4.0")):
        print(
            f"r23: mode={zb_version} "
            f"nwk_commissioning={int(r23_state['nwk_commissioning'])} "
            f"relay={int(r23_state['used_relay'])} "
            f"dlk={int(r23_state.get('dlk') is not None)} "
            f"node_desc_rsp={int(ctx['node_desc_rsp'])} "
            f"confirmed={int(ctx['confirmed'])} "
            f"zcl8={int(dev_state.get('zcl_version', 0) == zc.ZCL_VERSION_8)} "
            f"auth_token={int(r23_state.get('auth_token') is not None)} "
            f"challenge={int(r23_state.get('challenge_ok', False))} "
            f"security_clusters={len(r23_state['security_clusters'])}",
            flush=True,
        )
    print("join: complete", flush=True)
    run_loop_cb = app_profile.get("run_loop")
    loop_rc = 0
    try:
        if run_loop_cb is not None:
            session = {
                "args": args,
                "port": port,
                "freq": freq,
                "sniffer": sniffer,
                "use_ack": use_ack,
                "ack_ctx": ack_ctx,
                "pan": pan,
                "parent": parent,
                "short_addr": short_addr,
                "ext": ext,
                "tc_ext": tc_ext,
                "net_key": net_key,
                "key_seq": key_seq,
                "ctx": ctx,
                "dev_state": dev_state,
                "r23_state": r23_state,
                "sniff_batch": sniff_batch,
                "post_poll_burst": post_poll_burst,
                "handle_post_line": handle_post_line,
                "drain_queued_post": drain_queued_post,
                "send_post_aps_data": send_post_aps_data,
                "send_post_aps_cmd": send_post_aps_cmd,
                "send_request_key": send_request_key,
                "send_verify": send_verify,
            }
            loop_rc = int(run_loop_cb(session) or 0)
    finally:
        if sniffer is not None:
            sniffer.stop()
    return loop_rc


def run_tx(args, port):
    freq = channel_to_freq(args.channel)
    info = init_device(port, freq)
    print(f"device: {info}; Zigbee channel {args.channel} = {freq} MHz", flush=True)
    reply, pre = send_frame(port, args.hex, freq, args.amp)
    for line in pre:
        print(line, flush=True)
    print(reply, flush=True)
    if args.captures:
        frames, _ = sniff_captures(port, args.captures)
        for line in frames:
            print(line, flush=True)
    return 0


def add_join_args(p, default_ext=0x1122334455667788, default_capability=0xC0,
                  default_ack=False):
    """Register common RF + Zigbee 3.0/4.0 join arguments on parser p."""
    p.add_argument("--channel", type=int, default=11, help="Zigbee channel 11-26 (default 11)")
    p.add_argument("--amp", type=int, default=350, help="TX amplitude (default 350)")
    p.add_argument("--pan", type=lambda x: int(x, 0), required=True, help="PAN ID, e.g. 0x8db8")
    p.add_argument("--dst", type=lambda x: int(x, 0), required=True, help="parent short address")
    p.add_argument("--ext", type=lambda x: int(x, 0), default=default_ext,
                   help="our extended IEEE address")
    p.add_argument("--capability", type=lambda x: int(x, 0), default=default_capability,
                   help=f"association capability octet (default 0x{default_capability:02x})")
    p.add_argument("--link-key", default=zc.DEFAULT_TC_LINK_KEY.hex(),
                   help="Trust Center link key hex (default ZigBeeAlliance09)")
    p.add_argument("--tc-ext", type=lambda x: int(x, 0), default=None,
                   help="Trust Center extended address if known")
    p.add_argument("--sniff", type=int, default=24,
                   help="post-TX firmware sniff windows for single-frame TX paths")
    p.add_argument("--frame-tx", action="store_true",
                   help="use single-frame TX plus immediate firmware sniff for "
                        "association and data-request polls (stock coordinator paths)")
    p.add_argument("--ack", action=argparse.BooleanOptionalAction, default=default_ack,
                   help="use firmware real-time MAC ACK listening (ZBACK) on the joiner board")
    p.add_argument("--sniff-port", default=None,
                   help="second C3 board used for continuous ZBSNIFF decoding with --ack")
    p.add_argument("--sniff-log", default=None,
                   help="tail ZBFRAME lines from a frame log instead of --sniff-port (testing)")
    p.add_argument("--sniff-batch", type=int, default=10,
                   help="ZBSNIFF captures per sniffer batch when --sniff-port is used")
    p.add_argument("--sniff-min-rssi", type=int, default=0,
                   help="skip ZBSNIFF decode when the capture's peak RSSI is below this")
    p.add_argument("--sniff-mode", choices=("alt", "trig", "compact", "full"), default="alt",
                   help="sniffer capture mode: alt = energy-triggered 6.1 ms ZBALTCAP "
                        "(default), trig = energy-triggered 3.55 ms ring window, "
                        "compact/full = continuous ZBSNIFFC/ZBSNIFF")
    p.add_argument("--sniff-trig-thr", type=int, default=45,
                   help="RSSI threshold for --sniff-mode alt/trig")
    p.add_argument("--sniff-batch-ms", type=int, default=100,
                   help="listening batch duration in milliseconds for --sniff-mode alt/trig")
    p.add_argument("--sniff-pause", action=argparse.BooleanOptionalAction, default=True,
                   help="pause/blank the sniffer across joiner transmissions (default on)")
    p.add_argument("--sniff-blank-rx", action=argparse.BooleanOptionalAction, default=True,
                   help="power down the sniffer receiver while paused (default on; "
                        "disable for faster resume but AGC desensitisation)")
    p.add_argument("--sniff-pause-after-assoc", action="store_true",
                   help="do not pause the sniffer during association attempts; "
                        "enable pause for polls after association")
    p.add_argument("--key-trig-ms", type=int, default=150,
                   help="joiner ZBTXRX capture window after each poll in --ack mode")
    p.add_argument("--key-trig-thr", type=int, default=30,
                   help="joiner ZBTXRX RSSI threshold for the pending Transport Key")
    p.add_argument("--key-min-len", type=int, default=20,
                   help="ZBTXRX minimum PSDU length for full decode (skips ACKs)")
    p.add_argument("--key-ed2", type=int, default=80000,
                   help="ZBTXRX block-mean d2 energy threshold (default 80000)")
    p.add_argument("--ack-slice-ms", type=float, default=10000.0,
                   help="duration of one ZBACK real-time ACK listen slice "
                        "(default 10000 ms; keep longer than the listen window so "
                        "host gaps between slices cannot miss an association response)")
    p.add_argument("--ack-window-ms", type=float, default=10.0,
                   help="listening time equivalent of one ZBSNIFF capture in --ack mode")
    p.add_argument("--ack-thr", type=int, default=45,
                   help="firmware RSSI energy-detect threshold for ZBACK")
    p.add_argument("--ack-nwords-ext", type=int, default=6144,
                   help="ZBACK snapshot length for extended-address association responses")
    p.add_argument("--ack-nwords-short", type=int, default=8192,
                   help="ZBACK snapshot length for short-address frames after joining")
    p.add_argument("--ack-flags-ext", type=lambda x: int(x, 0), default=7,
                   help="ZBACK filter flags for the association phase (1=quick, 2=ultra 3-byte, 4=stop after ACK)")
    p.add_argument("--ack-flags-short", type=lambda x: int(x, 0), default=0,
                   help="ZBACK filter flags after the short address is known")
    p.add_argument("--ack-tx-repeat", type=int, default=1,
                   help="copies of joiner broadcast/post frames in --ack mode "
                        "(1 = single fast frame; >1 = firmware burst)")
    p.add_argument("--debug-frames", action="store_true",
                   help="print every ZBFRAME seen during the Transport Key poll loop")
    p.add_argument("--assoc-rounds", type=int, default=10)
    p.add_argument("--assoc-captures", type=int, default=100)
    p.add_argument("--assoc-repeat", type=int, default=16,
                   help="copies of each association request sent in one firmware burst")
    p.add_argument("--burst-gap-us", type=int, default=0,
                   help="fixed gap between firmware burst copies in microseconds")
    p.add_argument("--burst-jitter-us", type=int, default=1500,
                   help="additional LCG-random jitter per burst copy in microseconds")
    p.add_argument("--assoc-poll", action=argparse.BooleanOptionalAction, default=True,
                   help="send unassociated MAC data requests while waiting for the association response")
    p.add_argument("--assoc-poll-seq", type=lambda x: int(x, 0), default=0xF0,
                   help="first sequence number for unassociated data-request polls")
    p.add_argument("--assoc-poll-rounds", type=int, default=1,
                   help="unassociated data-request polls after each association attempt")
    p.add_argument("--assoc-poll-repeat", type=int, default=8,
                   help="copies of each unassociated data-request poll sent in one burst")
    p.add_argument("--wait-seconds", type=float, default=0,
                   help="keep retrying association until this many seconds pass")
    p.add_argument("--key-rounds", type=int, default=5)
    p.add_argument("--key-captures", type=int, default=200)
    p.add_argument("--poll", action=argparse.BooleanOptionalAction, default=True,
                   help="send MAC data requests to poll the parent for the Transport Key")
    p.add_argument("--post-poll", action=argparse.BooleanOptionalAction, default=True,
                   help="in --ack mode, send post-join MAC data requests when RxOnWhenIdle=0")
    p.add_argument("--poll-seq", type=lambda x: int(x, 0), default=0x70)
    p.add_argument("--poll-repeat", type=int, default=16,
                   help="copies of each MAC data-request poll sent in one burst")
    p.add_argument("--poll-gap-ms", type=float, default=6.0,
                   help="deprecated (firmware burst gap is --burst-gap-us)")
    p.add_argument("--seq", type=lambda x: int(x, 0), default=0x60)
    p.add_argument("--key-seq", type=lambda x: int(x, 0), default=0,
                   help="fallback network key sequence")
    p.add_argument("--sec-level", type=lambda x: int(x, 0), default=5,
                   help="NWK security level (default 5)")
    p.add_argument("--frame-counter", type=lambda x: int(x, 0), default=1)
    p.add_argument("--nwk-seq", type=lambda x: int(x, 0), default=0x80)
    p.add_argument("--mac-seq", type=lambda x: int(x, 0), default=0x80)
    p.add_argument("--aps-counter", type=lambda x: int(x, 0), default=0x80)
    p.add_argument("--announce-repeat", type=int, default=48,
                   help="copies of the Device Announce sent in one firmware burst")
    p.add_argument("--announce-gap-ms", type=float, default=15.0,
                   help="deprecated (firmware burst gap is --burst-gap-us)")
    p.add_argument("--announce-listen-captures", type=int, default=30,
                   help="ZBSNIFF captures right after Device Announce before request-key")
    p.add_argument("--post-rounds", type=int, default=6,
                   help="post-join sniff/response rounds")
    p.add_argument("--post-repeat", type=int, default=64,
                   help="copies of each post-join frame sent in one firmware burst")
    p.add_argument("--post-gap-ms", type=float, default=6.0,
                   help="deprecated (firmware burst gap is --burst-gap-us)")
    p.add_argument("--post-tail-seconds", type=float, default=5.0,
                   help="keep listening/answering Node Descriptor requests after confirmation")
    p.add_argument("--tail-captures", type=int, default=20,
                   help="ZBSNIFF captures per tail listen batch")
    p.add_argument("--key-update", action=argparse.BooleanOptionalAction, default=True,
                   help="request and verify an updated Trust Center link key")
    p.add_argument("--stack-rev", type=int, default=23,
                   help="stack compliance revision in our Node Descriptor server mask")
    p.add_argument("--verify-wait-ms", type=float, default=150.0,
                   help="wait before verify captures so the peer can respond")
    p.add_argument("--verify-captures", type=int, default=300,
                   help="ZBSNIFF captures per post-join round (0 disables)")
    p.add_argument("--zigbee-version", choices=("auto", "4.0", "3.0"), default="auto",
                   help="Zigbee protocol mode (default auto: R23 where detected, "
                        "strict Zigbee 3.0 fallback otherwise)")
    p.add_argument("--beacon-probe", action="store_true",
                   help="send a beacon request before joining to detect Core R23 "
                        "Beacon Appendix TLVs")
    p.add_argument("--probe-captures", type=int, default=None,
                   help="ZBSNIFF captures for --beacon-probe (default --assoc-captures)")
    p.add_argument("--commissioning-rounds", type=int, default=None,
                   help="Core R23 NWK Commissioning Request rounds before falling "
                        "back to MAC association")
    p.add_argument("--install-code", default=None,
                   help="BDB 3.1 install code (hex, raw or including 2-byte CRC)")
    p.add_argument("--passphrase", default=None,
                   help="DLK passphrase string (or hex:<bytes>)")
    p.add_argument("--dlk-proto", type=int, choices=(0, 1, 2), default=None,
                   help="force DLK protocol: 0=static, 1=SPEKE-MMO, 2=SPEKE-SHA256")
    p.add_argument("--allow-anon-dlk", action="store_true",
                   help="allow anonymous well-known PSK DLK (testing / BDB 3.1 fallback)")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--port", required=True, help="serial device, e.g. /dev/ttyACM0")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p):
        p.add_argument("--channel", type=int, default=11, help="Zigbee channel 11-26 (default 11)")
        p.add_argument("--amp", type=int, default=350, help="TX amplitude (default 350)")

    p = sub.add_parser("beacons", help="send MAC beacon requests and report received beacons")
    add_common(p)
    p.add_argument("--sniff", type=int, default=0,
                   help="post-TX firmware sniff windows (0 disables)")
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--captures", type=int, default=120, help="ZBSNIFF captures after each request")
    p.add_argument("--seq", type=int, default=0x40)

    p = sub.add_parser("assoc", help="send a MAC association request and wait for the response")
    add_common(p)
    p.add_argument("--pan", type=lambda x: int(x, 0), required=True, help="PAN ID, e.g. 0x8db8")
    p.add_argument("--dst", type=lambda x: int(x, 0), default=0, help="parent short address")
    p.add_argument("--ext", type=lambda x: int(x, 0), default=0x1122334455667788,
                   help="our extended IEEE address")
    p.add_argument("--capability", type=lambda x: int(x, 0), default=0xc0,
                   help="association capability octet (default 0xc0)")
    p.add_argument("--sniff", type=int, default=24,
                   help="post-TX firmware sniff windows (0 disables)")
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--captures", type=int, default=400, help="ZBSNIFF captures after each request")
    p.add_argument("--seq", type=lambda x: int(x, 0), default=0x60)

    p = sub.add_parser("join", help="associate, obtain the network key, and announce")
    add_join_args(p)

    p = sub.add_parser("tx", help="transmit one raw PSDU and print captured frames")
    add_common(p)
    p.add_argument("--hex", required=True, help="PSDU hex without FCS (firmware appends FCS)")
    p.add_argument("--captures", type=int, default=0, help="optional ZBSNIFF captures after TX")

    args = parser.parse_args()
    if args.channel < 11 or args.channel > 26:
        parser.error("Zigbee channel must be 11..26")

    fd = cap.open_serial(args.port)
    port = cap.SerialPort(fd)
    try:
        if args.command == "beacons":
            return run_beacons(args, port)
        if args.command == "assoc":
            return run_assoc(args, port)
        if args.command == "join":
            return run_join(args, port)
        return run_tx(args, port)
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
