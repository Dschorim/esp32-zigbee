#!/usr/bin/env python3
"""Minimal Zigbee coordinator / Trust Center peer on a second ESP32-C3.

Runs on one SDR board (e.g. /dev/ttyACM1) while tools/zigbee_active.py join
runs on the other (e.g. /dev/ttyACM0).  Supports both the classic Zigbee 3.0
join flow (MAC association, Transport Key, Node Descriptor Request, Request
Key -> Transport Key type 0x04 -> Verify Key -> Confirm Key) and the Zigbee
4.0 / Core R23.2 + BDB 3.1 flow (R23 Beacon Appendix, NWK Commissioning
Request/Response, pre-network-key APS Relay Dynamic Link Key negotiation,
APS-encrypted Device Interview / ZCL 8, Authentication Token and APS Frame
Counter Challenge).

Example:
    python3 tools/zigbee_coord.py --port /dev/ttyACM1 --channel 20 \
        --pan 0x1a2b --ext 0x00124b0000000001 \
        --joiner-ext 0x348d13fffe11496d
"""

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import esp_sdr_capture as cap  # noqa: E402
import zigbee_active as za  # noqa: E402
import zigbee_crypto as zc  # noqa: E402


def build_assoc_response(seq, pan, dst_ext, src_ext, short_addr, status=0):
    """Build an association response PSDU without FCS (IEEE 802.15.4 5.3.2).

    Destination and source addressing modes are both extended, PAN ID
    compression is on, and the payload is command id, short address, status.
    """
    body = bytearray([0x63, 0xCC, seq & 0xFF])
    body.extend(pan.to_bytes(2, "little"))
    body.extend(dst_ext.to_bytes(8, "little"))
    body.extend(src_ext.to_bytes(8, "little"))
    body.append(0x02)
    body.extend(short_addr.to_bytes(2, "little"))
    body.append(status & 0xFF)
    return bytes(body)


def build_transport_key_frame(pan, dst_short, src_short, net_key, key_seq,
                              dst_ext, src_ext, link_key, frame_counter,
                              aps_counter, nwk_seq, mac_seq):
    """Build an NWK-unsecured, APS-secured Transport Key network key frame."""
    payload = (bytes([0x05, 0x01]) + bytes(net_key) +
               bytes([key_seq & 0xFF]) +
               dst_ext.to_bytes(8, "little") +
               src_ext.to_bytes(8, "little"))
    aps_header = bytes([0x21, aps_counter & 0xFF])
    aps = zc.aps_encrypt(link_key, aps_header, payload, 5, 2, True, 0,
                         frame_counter, src_ext)
    nwk_header = (bytes([0x08, 0x00]) +
                  dst_short.to_bytes(2, "little") +
                  src_short.to_bytes(2, "little") +
                  bytes([0x1E, nwk_seq & 0xFF]))
    mac_header = (bytes([0x61, 0x88, mac_seq & 0xFF]) +
                  pan.to_bytes(2, "little") +
                  dst_short.to_bytes(2, "little") +
                  src_short.to_bytes(2, "little"))
    return mac_header + nwk_header + aps


def build_nwk_secured_aps(pan, dst_short, src_short, net_key, key_seq,
                          frame_counter, src_ext, cluster, payload,
                          aps_counter, nwk_seq, mac_seq):
    """Build an NWK-secured APS data frame (no APS security)."""
    aps = (bytes([0x00, 0x00]) +
           cluster.to_bytes(2, "little") +
           bytes([0x00, 0x00, 0x00, aps_counter & 0xFF]) +
           bytes(payload))
    nwk_header = (bytes([0x48, 0x02]) +
                  dst_short.to_bytes(2, "little") +
                  src_short.to_bytes(2, "little") +
                  bytes([0x1E, nwk_seq & 0xFF]))
    nwk = zc.nwk_encrypt(net_key, nwk_header, aps, 5, key_seq,
                         frame_counter, src_ext)
    mac_header = (bytes([0x41, 0x88, mac_seq & 0xFF]) +
                  pan.to_bytes(2, "little") +
                  dst_short.to_bytes(2, "little") +
                  src_short.to_bytes(2, "little"))
    return mac_header + nwk


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--port", required=True, help="serial device for the peer board")
    parser.add_argument("--channel", type=int, default=11)
    parser.add_argument("--amp", type=int, default=350)
    parser.add_argument("--pan", type=lambda x: int(x, 0), default=0x1A2B)
    parser.add_argument("--short", type=lambda x: int(x, 0), default=0x0000)
    parser.add_argument("--ext", type=lambda x: int(x, 0), default=0x00124B0000000001)
    parser.add_argument("--ext-pan", type=lambda x: int(x, 0), default=None,
                        help="extended PAN ID for beacon responses (default --ext)")
    parser.add_argument("--joiner-ext", type=lambda x: int(x, 0),
                        default=0x348D13FFFE11496D)
    parser.add_argument("--join-short", type=lambda x: int(x, 0), default=0x1234)
    parser.add_argument("--net-key", default="00112233445566778899aabbccddeeff")
    parser.add_argument("--key-seq", type=lambda x: int(x, 0), default=0)
    parser.add_argument("--link-key", default=zc.DEFAULT_TC_LINK_KEY.hex(),
                        help="initial Trust Center link key (default ZigBeeAlliance09)")
    parser.add_argument("--new-link-key", default="0f1e2d3c4b5a69788796a5b4c3d2e1f0",
                        help="updated Trust Center link key sent after Request Key")
    parser.add_argument("--zigbee-version", choices=("auto", "4.0", "3.0"),
                        default="auto",
                        help="Zigbee protocol mode (default auto: R23 when the "
                             "joiner requests R23 commissioning or --pre-nwk-dlk, "
                             "classic Zigbee 3.0 otherwise)")
    parser.add_argument("--install-code", default=None,
                        help="BDB 3.1 install code (hex, raw or including 2-byte CRC)")
    parser.add_argument("--passphrase", default=None,
                        help="DLK passphrase (or hex:<bytes>)")
    parser.add_argument("--dlk-proto", type=int, choices=(0, 1, 2), default=None,
                        help="DLK protocol: 0=static, 1=SPEKE-MMO, 2=SPEKE-SHA256")
    parser.add_argument("--allow-anon-dlk", action="store_true",
                        help="allow anonymous well-known PSK DLK (testing/fallback)")
    parser.add_argument("--pre-nwk-dlk", action="store_true",
                        help="force BDB 3.1 pre-network-key DLK even in auto mode")
    parser.add_argument("--beacon-repeat", type=int, default=None,
                        help="beacon response burst count (default --repeat)")
    parser.add_argument("--captures", type=int, default=20,
                        help="ZBSNIFF captures per listen batch")
    parser.add_argument("--repeat", type=int, default=64,
                        help="copies of each response/Transport Key burst")
    parser.add_argument("--tc-repeat", type=int, default=256,
                        help="copies of the 90-byte TC link-key Transport Key burst")
    parser.add_argument("--confirm-repeat", type=int, default=128,
                        help="copies of the Confirm Key burst")
    parser.add_argument("--burst-gap-us", type=int, default=0,
                        help="fixed gap between firmware burst copies in microseconds")
    parser.add_argument("--burst-jitter-us", type=int, default=1500,
                        help="additional LCG-random jitter per burst copy in microseconds")
    parser.add_argument("--seconds", type=float, default=120.0)
    parser.add_argument("--max-joins", type=int, default=1)
    parser.add_argument("--complete-grace-seconds", type=float, default=4.0,
                        help="keep answering retries this long after completion")
    parser.add_argument("--node-desc-resend-batches", type=int, default=4,
                        help="retry Node Descriptor Request every N listen batches until answered")
    parser.add_argument("--request-retry-seconds", type=float, default=0.8,
                        help="retry unanswered R23 interview/security requests "
                             "after this many seconds (0 disables)")
    parser.add_argument("--seq", type=lambda x: int(x, 0), default=0x20)
    parser.add_argument("--frame-log", default=None,
                        help="append every transmitted frame as a ZBFRAME log line (test/join-ack)")
    parser.add_argument("--strict-ack", action="store_true",
                        help="send responses as single frames and require a timely captured MAC ACK")
    parser.add_argument("--ack-retries", type=int, default=3,
                        help="attempts per frame in --strict-ack mode")
    parser.add_argument("--ack-key-gap-us", type=int, default=1000,
                        help="gap between MAC ACK and queued Transport Key in "
                             "--strict-ack mode (ZBTX DUAL)")
    parser.add_argument("--min-rssi", type=int, default=0,
                        help="skip ZBSNIFF decode when capture peak RSSI is below this")
    parser.add_argument("--rx-mode", choices=("sniff", "alt"), default="sniff",
                        help="receive mode: sniff = ZBSNIFF batches, "
                             "alt = energy-triggered 6.0 ms ZBALTCAP")
    parser.add_argument("--alt-thr", type=int, default=45,
                        help="RSSI trigger threshold for --rx-mode alt")
    parser.add_argument("--alt-ms", type=int, default=80,
                        help="listen window in ms per ZBALTCAP batch")
    args = parser.parse_args()

    if args.channel < 11 or args.channel > 26:
        parser.error("Zigbee channel must be 11..26")
    net_key = bytes.fromhex(args.net_key)
    link_key = bytes.fromhex(args.link_key)
    new_link_key = bytes.fromhex(args.new_link_key)
    if len(net_key) != 16 or len(link_key) != 16 or len(new_link_key) != 16:
        parser.error("network/link keys must be 16 bytes (32 hex characters)")
    freq = za.channel_to_freq(args.channel)

    pre_psk, secret_type, install_key = za.dlk_psk_material(
        args.install_code, args.passphrase, args.allow_anon_dlk)
    r23_mode = (args.zigbee_version == "4.0" or
                (args.pre_nwk_dlk and args.zigbee_version != "3.0"))
    allow_r23 = args.zigbee_version != "3.0"

    fd = cap.open_serial(args.port)
    port = cap.SerialPort(fd)
    try:
        info = za.init_device(port, freq)
        print(f"peer: {info}; channel {args.channel} = {freq} MHz "
              f"pan=0x{args.pan:04x} short=0x{args.short:04x} ext={args.ext:016x}",
              flush=True)
        print(cap.command_line(port, "ZBKEY CLEAR").strip(), flush=True)
        print(cap.command_line(port, f"ZBKEY LINK {link_key.hex()}").strip(), flush=True)
        print(cap.command_line(
            port, f"ZBKEY NWK {net_key.hex()} {args.key_seq & 0xff} 5").strip(),
            flush=True)
        print(cap.command_line(
            port, f"ZBKEY TC {args.ext & 0xFFFFFFFFFFFFFFFF:016x}").strip(),
            flush=True)

        state = {
            "mac_seq": args.seq,
            "nwk_seq": 0x80,
            "aps_counter": 0x40,
            "key_frame_counter": 0x1000,
            "new_key_frame_counter": 0x2000,
            "nwk_frame_counter": 0x1000,
            "assoc_done": False,
            "commissioned": False,
            "last_assoc_psdu": None,
            "last_transport_key_psdu": None,
            "joined": 0,
            "announced": False,
            "node_desc_req_sent": False,
            "node_desc_req_batch": 0,
            "node_desc_rsp_ok": False,
            "tc_link_sent": False,
            "last_request_key_psdu": None,
            "last_verify_psdu": None,
            "verify_ok": False,
            "confirm_sent": False,
            "zdo_tsn": 0x31,
            "last_activity": time.monotonic(),
            "complete_since": None,
            # Zigbee 4.0 / Core R23.2 / BDB 3.1 state.
            "r23": r23_mode,
            "active_link_key": link_key,
            "psk": pre_psk,
            "secret": secret_type,
            "install_key": install_key,
            "use_dlk": False,
            "dlk_proto": (args.dlk_proto if args.dlk_proto is not None else
                          zc.KEY_NEG_PROTO_SPEKE_SHA256),
            "peer_key_neg": None,
            "dlk": None,
            "prekey_started": False,
            "prekey_update_time": 0.0,
            "prekey_update_tsn": 0,
            "prekey_start_key_neg_sent": False,
            "prekey_neg_time": 0.0,
            "prekey_neg_tsn": 0,
            "prekey_neg_rsp_ok": False,
            "prekey_done": False,
            "prekey_verify_ok": False,
            "prekey_confirm_sent": False,
            "prekey_priv": None,
            "prekey_pub": None,
            "pending_verify": None,
            "rx_dirty": True,
            "relay_inner_aps_counter": 0x80,
            "security_aps_fc": 0x5000,
            "transport_key_sent": False,
            "transport_key_time": 0.0,
            "interview_sent": False,
            "active_ep_req_time": 0.0,
            "simple_desc_req_time": 0.0,
            "zcl_basic_req_time": 0.0,
            "active_ep_rsp_ok": False,
            "simple_desc_rsp_ok": False,
            "zcl_basic_rsp_ok": False,
            "auth_token_req_sent": False,
            "auth_token_req_time": 0.0,
            "auth_token_ok": False,
            "challenge_req_sent": False,
            "challenge_req_time": 0.0,
            "challenge": None,
            "challenge_req_aps_fc": None,
            "challenge_ok": False,
            "get_auth_req_sent": False,
            "get_auth_req_time": 0.0,
            "get_auth_ok": False,
            "get_config_req_sent": False,
            "get_config_req_time": 0.0,
            "get_config_ok": False,
        }
        deadline = time.monotonic() + args.seconds
        batch = 0

        def log_sent_frame(psdu_hex, label):
            if not args.frame_log:
                return
            raw = bytes.fromhex(psdu_hex)
            psdu = zc.append_fcs(raw)
            mtype = raw[0] & 0x07 if raw else 0xFF
            if label == "assoc-response":
                line = ("ZBFRAME fcs=ok len=%d type=cmd cmd=assoc-response "
                        "psdu=%s\n" % (len(psdu), psdu.hex()))
            elif mtype == 0:
                line = "ZBFRAME fcs=ok len=%d type=beacon psdu=%s\n" % (
                    len(psdu), psdu.hex())
            else:
                line = "ZBFRAME fcs=ok len=%d type=data psdu=%s\n" % (
                    len(psdu), psdu.hex())
            with open(args.frame_log, "a") as f:
                f.write(line)
                f.flush()

        def send_burst(psdu_hex, label, repeat=None):
            """Send a firmware-side burst so the duty-cycled receiver catches it.

            The firmware modulates once and keys/unkeys N copies with
            LCG-jittered gaps, so a 64-copy burst takes ~0.1-0.3 s instead of
            seconds of serial round trips.  The 90-byte TC link-key frame gets
            a longer burst because it barely fits the receiver's capture window.
            """
            state["rx_dirty"] = True
            if args.strict_ack:
                raw = bytes.fromhex(psdu_hex)
                fc = int.from_bytes(raw[0:2], "little")
                need_ack = bool((fc >> 5) & 1)
                seq = raw[2] & 0xFF
                reply = ""
                frames = []
                if not need_ack:
                    reply, frames = za.send_frame(
                        port, psdu_hex, freq, args.amp, mode=1029,
                        delay_us=50, sniff=0, timeout=8.0)
                    log_sent_frame(psdu_hex, label)
                    return reply + " noackreq", []
                for attempt in range(max(1, args.ack_retries)):
                    reply, frames = za.send_frame(
                        port, psdu_hex, freq, args.amp, mode=1028,
                        delay_us=50, sniff=0, timeout=8.0)
                    acked = any(
                        za.parse_fields(line).get("type") == "ack" and
                        za.parse_fields(line).get("seq") == str(seq)
                        for line in frames)
                    print(f"peer: strict-ack {label} attempt={attempt + 1} "
                          f"acked={int(acked)} frames={len(frames)}", flush=True)
                    if acked:
                        break
                log_sent_frame(psdu_hex, label)
                return reply + f" strict={int(bool(frames))}", []
            count = max(1, args.repeat if repeat is None else repeat)
            if repeat is None and len(psdu_hex) >= 140:
                count = max(count, args.tc_repeat)
            reply = za.send_burst(
                port, psdu_hex, freq, args.amp,
                mode=1029 | za.MODE_SKIP_CCA, delay_us=50,
                count=count, gap_us=args.burst_gap_us,
                jitter_us=args.burst_jitter_us)
            log_sent_frame(psdu_hex, label)
            return reply, []

        def next_counters():
            c = (state["nwk_seq"], state["mac_seq"], state["aps_counter"],
                 state["nwk_frame_counter"])
            state["nwk_seq"] = (state["nwk_seq"] + 1) & 0xFF
            state["mac_seq"] = (state["mac_seq"] + 1) & 0xFF
            state["aps_counter"] = (state["aps_counter"] + 1) & 0xFF
            state["nwk_frame_counter"] += 1
            return c

        def send_nwk_aps_data(cluster, payload, label):
            nwk_seq, mac_seq, aps_counter, nwk_fc = next_counters()
            psdu = za.build_nwk_secured_aps_data(
                args.pan, args.join_short, args.short, net_key,
                args.key_seq, nwk_fc, args.ext, cluster, payload,
                aps_counter, nwk_seq, mac_seq,
            )
            reply, pre = send_burst(psdu.hex(), label)
            return reply, pre

        def send_ndata(cluster, payload, label, profile=0x0000, dst_ep=0,
                       src_ep=0, aps_security=False, link_key_opt=None,
                       aps_fc_val=None, nwk_dst=None):
            nwk_seq, mac_seq, aps_counter, nwk_fc = next_counters()
            lk = (link_key_opt if link_key_opt is not None else
                  state["active_link_key"])
            fc = aps_fc_val
            if aps_security and fc is None:
                fc = state["security_aps_fc"]
                state["security_aps_fc"] = (state["security_aps_fc"] + 1) & 0xFFFFFFFF
            psdu = za.build_nwk_secured_aps_data(
                args.pan, args.join_short, args.short, net_key,
                args.key_seq, nwk_fc, args.ext, cluster, payload,
                aps_counter, nwk_seq, mac_seq, profile=profile,
                dst_ep=dst_ep, src_ep=src_ep, nwk_dst=nwk_dst,
                aps_security=aps_security, link_key=lk,
                aps_key_id=0, aps_frame_counter=fc or 0,
                verified_fc=bool(aps_security),
            )
            reply, pre = send_burst(psdu.hex(), label)
            return reply, pre, fc

        def send_relayed_downstream(inner_aps, label, repeat=None):
            nwk_seq, mac_seq, outer_aps, _nwk_fc = next_counters()
            psdu = za.build_relayed_aps_psdu(
                args.pan, args.join_short, args.short,
                zc.APS_CMD_RELAY_DOWNSTREAM, args.joiner_ext,
                inner_aps, outer_aps, nwk_seq, mac_seq)
            reply, pre = send_burst(psdu.hex(), label, repeat=repeat)
            return reply, pre

        def next_prekey_inner():
            c = state["relay_inner_aps_counter"]
            state["relay_inner_aps_counter"] = (c + 1) & 0xFF
            return c

        def send_prekey_zdo(cluster, payload, label, inner_secure=False,
                            inner_link=None):
            inner_fc = 0
            if inner_secure:
                inner_fc = state["security_aps_fc"]
                state["security_aps_fc"] = (
                    state["security_aps_fc"] + 1) & 0xFFFFFFFF
            inner = za.build_aps_data_frame(
                cluster, payload, next_prekey_inner(), profile=0x0000,
                dst_ep=0, src_ep=0, aps_security=inner_secure,
                link_key=(inner_link or state["active_link_key"]),
                aps_frame_counter=inner_fc, src_ext=args.ext)
            return send_relayed_downstream(inner, label)

        def send_prekey_aps_command(aps_payload, label, inner_secure=False,
                                    inner_link=None):
            inner_fc = 0
            if inner_secure:
                inner_fc = state["security_aps_fc"]
                state["security_aps_fc"] = (
                    state["security_aps_fc"] + 1) & 0xFFFFFFFF
            inner = za.build_aps_command_frame(
                aps_payload, next_prekey_inner(), aps_security=inner_secure,
                link_key=(inner_link or state["active_link_key"]),
                aps_frame_counter=inner_fc, src_ext=args.ext)
            return send_relayed_downstream(inner, label)

        def send_node_desc_req():
            tlvs = b""
            if state["r23"]:
                peer_kn = state.get("peer_key_neg")
                if peer_kn:
                    proto_mask = peer_kn.get("proto_mask",
                                             zc.KEY_NEG_MASK_SPEKE_SHA256)
                    secret_mask = peer_kn.get("secret_mask", 0)
                else:
                    proto_mask = (zc.KEY_NEG_MASK_SPEKE_SHA256 |
                                  zc.KEY_NEG_MASK_SPEKE_MMO)
                    secret_mask = (zc.PSK_MASK_INSTALL_CODE if install_key
                                   else (zc.PSK_MASK_PASSCODE if pre_psk else 0))
                tlvs = (zc.tlv_frag_params(args.join_short, 0x01, 128) +
                        zc.tlv_supported_key_neg(proto_mask, secret_mask,
                                                 args.ext))
            req = za.build_node_desc_request_payload(
                state["zdo_tsn"], args.join_short, tlvs=tlvs)
            state["zdo_tsn"] = (state["zdo_tsn"] + 1) & 0xFF
            reply, pre = send_nwk_aps_data(0x0002, req, "node-desc-req")
            state["node_desc_req_sent"] = True
            state["node_desc_req_batch"] = batch
            print(
                f"peer: node-desc-req -> 0x{args.join_short:04x} "
                f"x{args.repeat} ({reply})",
                flush=True,
            )

        def send_transport_key(key_override=None):
            lk = key_override or state["active_link_key"]
            fc = state["key_frame_counter"]
            state["key_frame_counter"] = (fc + 1) & 0xFFFFFFFF
            tk = build_transport_key_frame(
                args.pan, args.join_short, args.short, net_key,
                args.key_seq, args.joiner_ext, args.ext, lk,
                fc, state["aps_counter"],
                state["nwk_seq"], state["mac_seq"])
            state["aps_counter"] = (state["aps_counter"] + 1) & 0xFF
            state["nwk_seq"] = (state["nwk_seq"] + 1) & 0xFF
            state["mac_seq"] = (state["mac_seq"] + 1) & 0xFF
            state["transport_key_sent"] = True
            state["transport_key_time"] = time.monotonic()
            tk_hex = tk.hex()
            if args.strict_ack:
                ack = bytes([0x02, 0x00, 0x00])
                reply, pre = za.send_pair(
                    port, ack.hex(), tk_hex, freq, args.amp,
                    gap_us=args.ack_key_gap_us, delay_us=50,
                    timeout=8.0)
                state["rx_dirty"] = True
                log_sent_frame(tk_hex, "transport-key")
                print(f"peer: transport-key sent key={net_key.hex()} "
                      f"seq={args.key_seq} gap_us={args.ack_key_gap_us} "
                      f"({reply})", flush=True)
            else:
                reply, pre = send_burst(tk_hex, "transport-key")
                print(f"peer: transport-key sent key={net_key.hex()} "
                      f"seq={args.key_seq} x{args.repeat} ({reply})",
                      flush=True)
            return tk_hex, reply, pre

        def send_aps_command(aps_payload, aps_key, key_id, frame_counter,
                             nwk_seq, mac_seq, label, nwk_dst=None):
            mac_seq = (mac_seq + 1) & 0xFF
            psdu = za.build_nwk_secured_aps_command(
                args.pan, args.join_short, args.short, net_key, aps_key,
                args.key_seq, state["nwk_frame_counter"], args.ext,
                aps_payload, state["aps_counter"], state["nwk_seq"], mac_seq,
                aps_security=True, aps_key_id=key_id,
                aps_frame_counter=frame_counter, nwk_dst=nwk_dst,
                verified_fc=True,
            )
            state["nwk_frame_counter"] += 1
            state["aps_counter"] = (state["aps_counter"] + 1) & 0xFF
            state["nwk_seq"] = (state["nwk_seq"] + 1) & 0xFF
            state["mac_seq"] = mac_seq
            repeat = None
            if label == "tc-link-key":
                repeat = args.tc_repeat
            elif label == "confirm-key":
                repeat = args.confirm_repeat
            return send_burst(psdu.hex(), label, repeat=repeat)

        def decide_dlk():
            """Select pre-NWK-key DLK parameters from credentials and peer TLV."""
            if not state["r23"]:
                return False
            use_anon = bool(args.allow_anon_dlk)
            has_cred = pre_psk is not None
            if not has_cred and not use_anon:
                return False
            local_proto = 0
            if args.dlk_proto in (None, 0):
                local_proto |= zc.KEY_NEG_MASK_STATIC
            if args.dlk_proto in (None, 1):
                local_proto |= zc.KEY_NEG_MASK_SPEKE_MMO
            if args.dlk_proto in (None, 2):
                local_proto |= zc.KEY_NEG_MASK_SPEKE_SHA256
            local_secret = 0
            if install_key is not None and secret_type == zc.PSK_INSTALL_CODE:
                local_secret |= zc.PSK_MASK_INSTALL_CODE
            if secret_type == zc.PSK_PASSCODE:
                local_secret |= zc.PSK_MASK_PASSCODE
            peer_kn = state.get("peer_key_neg")
            if peer_kn:
                proto, secret = zc.select_key_negotiation_method(
                    peer_kn.get("proto_mask", 0),
                    peer_kn.get("secret_mask", 0),
                    local_proto, local_secret,
                    allow_anonymous=use_anon,
                    prefer_proto=args.dlk_proto)
            else:
                proto = state["dlk_proto"]
                if args.dlk_proto is None and proto == 0:
                    proto = zc.KEY_NEG_PROTO_SPEKE_SHA256
                if install_key is not None and secret_type == zc.PSK_INSTALL_CODE:
                    secret = zc.PSK_INSTALL_CODE
                elif secret_type == zc.PSK_PASSCODE:
                    secret = zc.PSK_PASSCODE
                elif use_anon:
                    secret = zc.PSK_ANONYMOUS
                else:
                    return False
            if proto is None or secret is None:
                return False
            if proto == zc.KEY_NEG_PROTO_STATIC:
                state["dlk_proto"] = zc.KEY_NEG_PROTO_STATIC
                state["psk"] = link_key
                state["secret"] = zc.PSK_ANONYMOUS
                state["use_dlk"] = True
                return True
            if secret in (zc.PSK_INSTALL_CODE, zc.PSK_PASSCODE):
                if pre_psk is None:
                    return False
                psk = pre_psk
            elif secret == zc.PSK_ANONYMOUS:
                if not use_anon:
                    return False
                psk = zc.WELL_KNOWN_PSK
            else:
                psk = pre_psk if pre_psk is not None else zc.WELL_KNOWN_PSK
            state["dlk_proto"] = proto
            state["secret"] = secret
            state["psk"] = psk
            state["use_dlk"] = True
            return True

        def send_start_key_update(force=False):
            if not state["use_dlk"]:
                if not decide_dlk():
                    return False
            if state["prekey_started"] and not force:
                return True
            if not state["prekey_started"]:
                tsn = state["zdo_tsn"]
                state["zdo_tsn"] = (tsn + 1) & 0xFF
                state["prekey_update_tsn"] = tsn
            else:
                tsn = state["prekey_update_tsn"]
            state["prekey_started"] = True
            state["prekey_update_time"] = time.monotonic()
            payload = za.build_start_key_update_req_payload(
                tsn, state["dlk_proto"], state["secret"], args.ext)
            reply, pre = send_prekey_zdo(
                0x0045, payload, "start-key-update-req")
            print(f"peer: start-key-update sent tsn={tsn} "
                  f"proto={state['dlk_proto']} secret=0x{state['secret']:02x} "
                  f"({reply})", flush=True)
            return True

        def send_start_key_neg(tsn=None, force=False):
            if state["prekey_start_key_neg_sent"] and not force:
                return
            proto = state["dlk_proto"]
            if not state["prekey_start_key_neg_sent"]:
                if proto == zc.KEY_NEG_PROTO_STATIC:
                    priv, pub = None, bytes(32)
                else:
                    priv, pub = zc.speke_generate_keypair(
                        state["psk"], proto)
                state["prekey_priv"] = priv
                state["prekey_pub"] = pub
                if tsn is None:
                    tsn = state["zdo_tsn"]
                    state["zdo_tsn"] = (tsn + 1) & 0xFF
                state["prekey_neg_tsn"] = tsn
            else:
                pub = state["prekey_pub"]
                tsn = state["prekey_neg_tsn"]
            state["prekey_start_key_neg_sent"] = True
            state["prekey_neg_time"] = time.monotonic()
            payload = za.build_key_neg_req_payload(tsn, args.ext, pub)
            reply, pre = send_prekey_zdo(
                0x0040, payload, "start-key-neg-req")
            print(f"peer: start-key-neg-req sent tsn={tsn} "
                  f"proto={proto} ({reply})", flush=True)

        def send_active_ep_req():
            tsn = state["zdo_tsn"]
            state["zdo_tsn"] = (tsn + 1) & 0xFF
            send_nwk_aps_data(0x0005, zc.build_active_ep_req_payload(
                tsn, args.join_short), "active-ep-req")
            state["active_ep_req_time"] = time.monotonic()

        def send_simple_desc_req():
            tsn = state["zdo_tsn"]
            state["zdo_tsn"] = (tsn + 1) & 0xFF
            send_nwk_aps_data(0x0004, zc.build_simple_desc_req_payload(
                tsn, args.join_short, 1), "simple-desc-req")
            state["simple_desc_req_time"] = time.monotonic()

        def send_zcl_basic_req():
            tsn = state["zdo_tsn"]
            state["zdo_tsn"] = (tsn + 1) & 0xFF
            send_ndata(0x0000, zc.build_zcl_read_attr_req(tsn, [0x0000]),
                       "zcl-basic-read-attr-req", profile=0x0104,
                       dst_ep=1, src_ep=1,
                       aps_security=False,
                       link_key_opt=state["active_link_key"])
            state["zcl_basic_req_time"] = time.monotonic()

        def start_interview():
            if state["interview_sent"]:
                return
            state["interview_sent"] = True
            send_active_ep_req()
            send_simple_desc_req()
            send_zcl_basic_req()
            print("peer: device interview requested "
                  "(Active_EP, Simple_Desc, ZCL Basic ZCLVersion)",
                  flush=True)

        def send_auth_token_req():
            state["auth_token_req_sent"] = True
            tsn = state["zdo_tsn"]
            state["zdo_tsn"] = (tsn + 1) & 0xFF
            payload = za.build_retrieve_auth_token_req_payload(tsn)
            reply, pre, fc = send_ndata(
                0x0041, payload, "retrieve-auth-token-req",
                aps_security=True, link_key_opt=state["active_link_key"])
            state["auth_token_req_time"] = time.monotonic()
            print(f"peer: retrieve-auth-token-req sent tsn={tsn} "
                  f"aps_fc={fc} ({reply})", flush=True)

        def send_challenge_req():
            state["challenge_req_sent"] = True
            challenge = os.urandom(8)
            state["challenge"] = challenge
            tsn = state["zdo_tsn"]
            state["zdo_tsn"] = (tsn + 1) & 0xFF
            payload = za.build_challenge_req_payload(tsn, args.ext, challenge)
            fc = state["security_aps_fc"]
            reply, pre, used_fc = send_ndata(
                0x0047, payload, "challenge-req",
                aps_security=True, link_key_opt=state["active_link_key"],
                aps_fc_val=fc)
            state["security_aps_fc"] = (fc + 1) & 0xFFFFFFFF
            state["challenge_req_aps_fc"] = used_fc
            state["challenge_req_time"] = time.monotonic()
            print(f"peer: challenge-req sent tsn={tsn} "
                  f"challenge={challenge.hex()} aps_fc={used_fc} ({reply})",
                  flush=True)

        def send_get_auth_req():
            state["get_auth_req_sent"] = True
            tsn = state["zdo_tsn"]
            state["zdo_tsn"] = (tsn + 1) & 0xFF
            payload = za.build_get_auth_level_req_payload(tsn, args.joiner_ext)
            reply, pre, fc = send_ndata(
                0x0042, payload, "get-auth-level-req",
                aps_security=True, link_key_opt=state["active_link_key"])
            state["get_auth_req_time"] = time.monotonic()
            print(f"peer: get-auth-level-req sent tsn={tsn} ({reply})",
                  flush=True)

        def send_get_config_req():
            state["get_config_req_sent"] = True
            tsn = state["zdo_tsn"]
            state["zdo_tsn"] = (tsn + 1) & 0xFF
            reply, pre, fc = send_ndata(
                0x0044, bytes([tsn]), "get-config-req",
                aps_security=True, link_key_opt=state["active_link_key"])
            state["get_config_req_time"] = time.monotonic()
            print(f"peer: get-config-req sent tsn={tsn} ({reply})",
                  flush=True)

        def maybe_retry_requests():
            interval = args.request_retry_seconds
            if not (state["r23"] and interval > 0):
                return
            now = time.monotonic()
            if (state["use_dlk"] and state["prekey_started"] and
                    not state["prekey_done"]):
                if (not state["prekey_start_key_neg_sent"] and
                        now - state["prekey_update_time"] >= interval):
                    print("peer: retry start-key-update-req", flush=True)
                    send_start_key_update(force=True)
                elif (state["prekey_start_key_neg_sent"] and
                      not state["prekey_confirm_sent"] and
                      now - state["prekey_neg_time"] >= interval):
                    print("peer: retry start-key-neg-req", flush=True)
                    send_start_key_neg(force=True)
            if (state["transport_key_sent"] and not state["announced"] and
                    not state["node_desc_req_sent"] and
                    state["transport_key_time"] > 0.0 and
                    now - state["transport_key_time"] >= interval):
                print("peer: retry node-desc-req (missed Device Announce)",
                      flush=True)
                send_node_desc_req()
            if state["interview_sent"]:
                if (not state["active_ep_rsp_ok"] and
                        now - state["active_ep_req_time"] >= interval):
                    print("peer: retry active-ep-req", flush=True)
                    send_active_ep_req()
                if (not state["simple_desc_rsp_ok"] and
                        now - state["simple_desc_req_time"] >= interval):
                    print("peer: retry simple-desc-req", flush=True)
                    send_simple_desc_req()
                if (not state["zcl_basic_rsp_ok"] and
                        now - state["zcl_basic_req_time"] >= interval):
                    print("peer: retry zcl-basic-read-attr-req",
                          flush=True)
                    send_zcl_basic_req()
            if (state["active_ep_rsp_ok"] and
                    state["simple_desc_rsp_ok"] and
                    state["zcl_basic_rsp_ok"] and
                    not state["auth_token_ok"] and
                    (not state["auth_token_req_sent"] or
                     now - state["auth_token_req_time"] >= interval)):
                print("peer: retry retrieve-auth-token-req", flush=True)
                send_auth_token_req()
            if (state["auth_token_ok"] and not state["challenge_ok"] and
                    (not state["challenge_req_sent"] or
                     now - state["challenge_req_time"] >= interval)):
                print("peer: retry challenge-req", flush=True)
                send_challenge_req()
            if (state["challenge_ok"] and not state["get_auth_ok"] and
                    (not state["get_auth_req_sent"] or
                     now - state["get_auth_req_time"] >= interval)):
                print("peer: retry get-auth-level-req", flush=True)
                send_get_auth_req()
            if (state["get_auth_ok"] and not state["get_config_ok"] and
                    (not state["get_config_req_sent"] or
                     now - state["get_config_req_time"] >= interval)):
                print("peer: retry get-config-req", flush=True)
                send_get_config_req()

        def handle_prekey_command(cmd, info):
            if cmd["cmd"] == "request-key":
                if cmd["key_type"] != 0x04 or cmd.get("partner_ext") is not None:
                    print(f"peer: unsupported request-key {cmd}", flush=True)
                    return
                if state["use_dlk"] and state["prekey_done"]:
                    print("peer: request-key ignored (DLK already established)",
                          flush=True)
                    return
                print(
                    f"peer: request-key type=0x04 from "
                    f"0x{info['mac']['src']:04x}",
                    flush=True,
                )
                if (not state["verify_ok"] and
                        state["last_request_key_psdu"] != info["raw_psdu"]):
                    state["last_request_key_psdu"] = info["raw_psdu"]
                    payload = (bytes([0x05, 0x04]) + new_link_key +
                               args.joiner_ext.to_bytes(8, "little") +
                               args.ext.to_bytes(8, "little"))
                    fc = state["key_frame_counter"]
                    state["key_frame_counter"] = (fc + 1) & 0xFFFFFFFF
                    reply, pre = send_aps_command(
                        payload, state["active_link_key"], 3, fc,
                        state["nwk_seq"], state["mac_seq"], "tc-link-key",
                    )
                    state["tc_link_sent"] = True
                    print(
                        f"peer: tc-link-key sent key={new_link_key.hex()} "
                        f"x{args.tc_repeat} ({reply})",
                        flush=True,
                    )
            elif cmd["cmd"] == "verify-key":
                if state["use_dlk"]:
                    if state["dlk"] is None:
                        state["pending_verify"] = (cmd, info)
                        print(f"peer: prekey verify-key buffered "
                              f"src={cmd['source_ext']:016x}", flush=True)
                        return
                    expected_hash = za.verify_key_hash(state["dlk"])
                    ok = (cmd["source_ext"] == args.joiner_ext and
                          cmd["hash"] == expected_hash)
                    print(f"peer: prekey verify-key src={cmd['source_ext']:016x} "
                          f"hash={cmd['hash'].hex()} ok={ok}", flush=True)
                    if (ok and (not state["prekey_confirm_sent"] or
                                not state["announced"]) and
                            state["last_verify_psdu"] != info["raw_psdu"]):
                        state["last_verify_psdu"] = info["raw_psdu"]
                        payload = za.build_confirm_key_payload(
                            0x00, 0x04, args.joiner_ext)
                        reply, pre = send_prekey_aps_command(
                            payload, "confirm-key", inner_secure=True,
                            inner_link=state["dlk"])
                        state["prekey_confirm_sent"] = True
                        state["prekey_done"] = True
                        state["verify_ok"] = True
                        state["confirm_sent"] = True
                        state["active_link_key"] = state["dlk"]
                        state["last_activity"] = time.monotonic()
                        print(f"peer: confirm-key sent status=0 "
                              f"(pre-NWK-key DLK) ({reply})", flush=True)
                        send_transport_key(key_override=state["dlk"])
                    return
                expected_hash = za.verify_key_hash(new_link_key)
                ok = (cmd["key_type"] == 0x04 and
                      cmd["source_ext"] == args.joiner_ext and
                      cmd["hash"] == expected_hash)
                print(
                    f"peer: verify-key type=0x{cmd['key_type']:02x} "
                    f"src={cmd['source_ext']:016x} hash={cmd['hash'].hex()} "
                    f"ok={ok}",
                    flush=True,
                )
                if (ok and state["tc_link_sent"] and
                        state["last_verify_psdu"] != info["raw_psdu"]):
                    state["last_verify_psdu"] = info["raw_psdu"]
                    payload = za.build_confirm_key_payload(
                        0x00, 0x04, args.joiner_ext)
                    fc = state["new_key_frame_counter"]
                    state["new_key_frame_counter"] = (fc + 1) & 0xFFFFFFFF
                    reply, pre = send_aps_command(
                        payload, new_link_key, 0, fc,
                        state["nwk_seq"], state["mac_seq"], "confirm-key",
                    )
                    state["verify_ok"] = True
                    state["confirm_sent"] = True
                    state["active_link_key"] = new_link_key
                    state["last_activity"] = time.monotonic()
                    print(
                        f"peer: confirm-key sent status=0 "
                        f"x{args.confirm_repeat} ({reply})",
                        flush=True,
                    )
            elif cmd["cmd"] == "confirm-key":
                print(f"peer: confirm-key received status={cmd['status']}",
                      flush=True)
            else:
                print(f"peer: APS command {cmd.get('cmd')}", flush=True)

        def handle_data_line(line, fields):
            psdu_hex = fields.get("psdu")
            if not psdu_hex:
                return
            candidates = []
            for cand in (state["active_link_key"], link_key, new_link_key,
                         state["dlk"], pre_psk):
                if cand is not None and cand not in candidates:
                    candidates.append(cand)
            decoded = None
            for candidate in candidates:
                try:
                    decoded = za.decrypt_nwk_aps_psdu(
                        psdu_hex, net_key, candidate, 5)
                    break
                except (ValueError, IndexError):
                    continue
            if decoded is None:
                return
            decoded["raw_psdu"] = psdu_hex
            if decoded.get("relayed"):
                print(f"peer: relayed APS "
                      f"cmd=0x{decoded.get('relay_cmd', 0):02x} "
                      f"eui64={decoded.get('relay_eui64'):016x}", flush=True)
                if state["r23"]:
                    state["last_activity"] = time.monotonic()
            aps = decoded["aps"]
            plain = decoded["plain"]
            if aps["type"] == 0:
                cluster = aps.get("cluster_id")
                if cluster == 0x0013:
                    if len(plain) < 12:
                        return
                    tsn = plain[0]
                    nwk_addr = int.from_bytes(plain[1:3], "little")
                    ext = int.from_bytes(plain[3:11], "little")
                    cap = plain[11]
                    if args.joiner_ext is not None and ext != args.joiner_ext:
                        return
                    print(
                        f"peer: Device Announce decrypted: tsn={tsn} "
                        f"addr=0x{nwk_addr:04x} ext={ext:016x} cap=0x{cap:02x} "
                        f"len={len(psdu_hex) // 2}",
                        flush=True,
                    )
                    if not state["announced"]:
                        state["announced"] = True
                        state["joined"] += 1
                    if not state["node_desc_req_sent"]:
                        send_node_desc_req()
                elif cluster == 0x8002:
                    if len(plain) < 4:
                        return
                    try:
                        parsed = za.parse_node_desc_response_payload(plain)
                    except ValueError:
                        return
                    tsn = parsed["tsn"]
                    status = parsed["status"]
                    nwk_addr = parsed["nwk_addr"]
                    desc = plain[4:]
                    nd = parsed["node_desc"]
                    ok = (status == 0 and nwk_addr == args.join_short and
                          len(desc) >= 13 and nd is not None)
                    stack_rev = nd["stack_rev"] if nd else None
                    if ok and state["r23"]:
                        ok = (nd["frag_supported"] and
                              len(parsed["tlvs"]) > 0)
                        if ok:
                            tags = [t for t, _ in parsed["tlvs"]]
                            print(f"peer: node-desc-rsp r23 tlvs={tags} "
                                  f"frag_supported=1", flush=True)
                    if ok:
                        if not state["announced"]:
                            state["announced"] = True
                            state["joined"] += 1
                        state["node_desc_rsp_ok"] = True
                        state["last_activity"] = time.monotonic()
                    print(
                        f"peer: node-desc-rsp tsn={tsn} status={status} "
                        f"addr=0x{nwk_addr:04x} dlen={len(desc)} "
                        f"stack_rev={stack_rev} ok={ok}",
                        flush=True,
                    )
                    if ok and state["r23"]:
                        start_interview()
                        send_auth_token_req()
                elif cluster == 0x8005:
                    if len(plain) < 5:
                        return
                    tsn, status = plain[0], plain[1]
                    addr = int.from_bytes(plain[2:4], "little")
                    count = plain[4]
                    eps = list(plain[5:5 + count])
                    ok = (status == 0 and addr == args.join_short and
                          1 in eps)
                    state["active_ep_rsp_ok"] = state["active_ep_rsp_ok"] or ok
                    print(f"peer: active-ep-rsp tsn={tsn} status={status} "
                          f"addr=0x{addr:04x} endpoints={eps} ok={ok}",
                          flush=True)
                    if state["r23"]:
                        check_r23_complete_sequence()
                elif cluster == 0x8004:
                    if len(plain) < 5:
                        return
                    tsn, status = plain[0], plain[1]
                    addr = int.from_bytes(plain[2:4], "little")
                    dlen = plain[4]
                    d = plain[5:5 + dlen]
                    ok = status == 0 and addr == args.join_short and len(d) >= 8
                    ep = profile = dev_id = None
                    clusters = []
                    if ok:
                        ep = d[0]
                        profile = int.from_bytes(d[1:3], "little")
                        dev_id = int.from_bytes(d[3:5], "little")
                        n_in = d[6]
                        pos = 7
                        if len(d) >= pos + 2 * n_in + 1:
                            for i in range(n_in):
                                clusters.append(int.from_bytes(
                                    d[pos + 2 * i:pos + 2 * i + 2], "little"))
                            ok = (ep == 1 and profile == 0x0104 and
                                  all(c in clusters for c in
                                      (0x0000, 0x0003, 0x0006)))
                        else:
                            ok = False
                    state["simple_desc_rsp_ok"] = state["simple_desc_rsp_ok"] or bool(ok)
                    print(f"peer: simple-desc-rsp tsn={tsn} status={status} "
                          f"addr=0x{addr:04x} ep={ep} "
                          f"profile=0x{profile or 0:04x} "
                          f"device=0x{dev_id or 0:04x} "
                          f"clusters={[hex(c) for c in clusters]} ok={bool(ok)}",
                          flush=True)
                    if state["r23"]:
                        check_r23_complete_sequence()
                elif cluster == 0x8041:
                    try:
                        parsed = za.parse_retrieve_auth_token_rsp_payload(plain)
                    except ValueError:
                        return
                    tok = parsed["token"]
                    ok = parsed["status"] == 0 and tok is not None and len(tok) == 16
                    state["auth_token_ok"] = state["auth_token_ok"] or ok
                    print(f"peer: auth-token-rsp tsn={parsed['tsn']} "
                          f"status={parsed['status']} "
                          f"token={(tok or b'').hex()} ok={ok}", flush=True)
                    if ok and state["r23"] and not state["challenge_req_sent"]:
                        send_challenge_req()
                elif cluster == 0x8042:
                    try:
                        parsed = za.parse_get_auth_level_rsp_payload(plain)
                    except ValueError:
                        return
                    ok = (parsed["status"] == 0 and
                          parsed["eui64"] == args.joiner_ext)
                    state["get_auth_ok"] = state["get_auth_ok"] or ok
                    print(f"peer: get-auth-level-rsp tsn={parsed['tsn']} "
                          f"status={parsed['status']} eui64={parsed['eui64']} "
                          f"initial_join={parsed['initial_join_method']} "
                          f"active_link_key_type={parsed['active_link_key_type']} "
                          f"ok={ok}", flush=True)
                    if ok and state["r23"] and not state["get_config_req_sent"]:
                        send_get_config_req()
                elif cluster == 0x8044:
                    tsn = plain[0] if plain else 0
                    status = plain[1] if len(plain) >= 2 else 1
                    tlvs = []
                    if len(plain) > 2:
                        try:
                            tlvs = zc.decode_tlvs(plain[2:])
                        except ValueError:
                            tlvs = []
                    ok = status == 0 and any(
                        t == zc.TLV_CONFIG_PARAMS for t, _ in tlvs)
                    state["get_config_ok"] = state["get_config_ok"] or ok
                    print(f"peer: get-config-rsp tsn={tsn} status={status} "
                          f"tlv_tags={[t for t, _ in tlvs]} ok={ok}",
                          flush=True)
                    if state["r23"]:
                        check_r23_complete_sequence()
                elif cluster == 0x8043:
                    print(f"peer: set-config-rsp status="
                          f"{plain[1] if len(plain) > 1 else '?'}", flush=True)
                elif cluster == 0x8046:
                    print(f"peer: decommission-rsp status="
                          f"{plain[1] if len(plain) > 1 else '?'}", flush=True)
                elif cluster == 0x8047:
                    try:
                        parsed = zc.parse_challenge_rsp_payload(plain)
                    except ValueError as exc:
                        print(f"peer: challenge-rsp parse failed: {exc}",
                              flush=True)
                        return
                    aps_fc_aux = (decoded.get("aps_aux") or {}).get(
                        "frame_counter")
                    lk = state["active_link_key"]
                    ok = (parsed["responder_eui64"] == args.joiner_ext and
                          parsed["challenge"] == state["challenge"] and
                          parsed["challenge_fc"] ==
                          state["challenge_req_aps_fc"] and
                          parsed["aps_fc"] == aps_fc_aux and
                          zc.aps_challenge_verify(
                              lk, args.joiner_ext,
                              state["challenge"],
                              parsed["aps_fc"],
                              parsed["challenge_fc"],
                              parsed["mic"]))
                    state["challenge_ok"] = state["challenge_ok"] or ok
                    print(f"peer: challenge-rsp tsn={parsed['tsn']} "
                          f"responder={parsed['responder_eui64']:016x} "
                          f"aps_fc={parsed['aps_fc']} "
                          f"challenge_fc={parsed['challenge_fc']} ok={ok}",
                          flush=True)
                    if ok and state["r23"] and not state["get_auth_req_sent"]:
                        send_get_auth_req()
                elif cluster == 0x0042:
                    tsn = plain[0] if plain else 0
                    target = args.joiner_ext
                    try:
                        for tag, val in zc.decode_tlvs(plain[1:]):
                            if tag == 0 and len(val) >= 8:
                                target = int.from_bytes(val[:8], "little")
                    except ValueError:
                        pass
                    rsp = za.build_get_auth_level_rsp_payload(
                        tsn, target, 0, 1)
                    send_ndata(0x8042, rsp, "get-auth-level-rsp",
                               aps_security=bool(aps.get("security")),
                               link_key_opt=state["active_link_key"])
                elif cluster == 0x0043:
                    tsn = plain[0] if plain else 0
                    statuses = []
                    try:
                        for tag, _val in zc.decode_tlvs(plain[1:]):
                            statuses.append((tag, zc.ZDP_SUCCESS))
                    except ValueError:
                        pass
                    rsp = za.build_security_set_config_rsp_payload(
                        tsn, statuses)
                    send_ndata(0x8043, rsp, "set-config-rsp",
                               aps_security=bool(aps.get("security")),
                               link_key_opt=state["active_link_key"])
                elif cluster == 0x0044:
                    tsn = plain[0] if plain else 0
                    rsp = za.build_security_get_config_rsp_payload(
                        tsn, zc.tlv_config_params(0x0001))
                    send_ndata(0x8044, rsp, "get-config-rsp",
                               aps_security=bool(aps.get("security")),
                               link_key_opt=state["active_link_key"])
                elif cluster == 0x0046:
                    tsn = plain[0] if plain else 0
                    rsp = za.build_security_decommission_rsp_payload(tsn)
                    send_ndata(0x8046, rsp, "decommission-rsp",
                               aps_security=bool(aps.get("security")),
                               link_key_opt=state["active_link_key"])
                elif cluster == 0x0045:
                    try:
                        req = za.parse_start_key_update_req_payload(plain)
                        rsp = za.build_start_key_update_rsp_payload(
                            req["tsn"], zc.ZDP_SUCCESS)
                    except ValueError:
                        req = None
                        rsp = bytes([plain[0] if plain else 0, 1])
                    send_prekey_zdo(0x8045, rsp, "start-key-update-rsp")
                    if req is not None:
                        state["r23"] = True
                        state["r23"] = True
                        state["peer_key_neg"] = {
                            "proto_mask": 1 << req["selected_key_neg"]["protocol"],
                            "secret_mask": (0x1F if req["selected_key_neg"]
                                            ["secret"] != 0xFF else 0),
                        }
                        send_start_key_update()
                elif cluster == 0x0040:
                    try:
                        req = za.parse_key_neg_req_payload(plain)
                    except ValueError:
                        return
                    send_prekey_zdo(
                        0x8040,
                        za.build_key_neg_rsp_payload(
                            req["tsn"], args.ext, bytes(32), 1),
                        "start-key-neg-rsp")
                elif cluster == 0x8045:
                    tsn = plain[0] if plain else 0
                    status = plain[1] if len(plain) > 1 else 1
                    print(f"peer: start-key-update-rsp tsn={tsn} "
                          f"status={status}", flush=True)
                    if (status == zc.ZDP_SUCCESS and state["use_dlk"] and
                            not state["prekey_start_key_neg_sent"]):
                        send_start_key_neg(tsn=tsn)
                elif cluster == 0x8040:
                    try:
                        parsed = za.parse_key_neg_rsp_payload(plain)
                    except ValueError as exc:
                        print(f"peer: start-key-neg-rsp parse failed: {exc}",
                              flush=True)
                        return
                    ok = (parsed["status"] == zc.ZDP_SUCCESS and
                          parsed["eui64"] == args.joiner_ext and
                          parsed["public_point"] is not None)
                    if ok:
                        proto = state["dlk_proto"]
                        if proto == zc.KEY_NEG_PROTO_STATIC:
                            dlk = link_key
                        else:
                            try:
                                dlk = zc.speke_derive_link_key(
                                    state["prekey_priv"],
                                    parsed["public_point"], args.ext,
                                    args.joiner_ext, state["psk"], proto,
                                    own_public=state["prekey_pub"])
                            except ValueError as exc:
                                print(f"peer: DLK derive failed: {exc}",
                                      flush=True)
                                dlk = None
                        if dlk is not None:
                            state["dlk"] = dlk
                            print(f"peer: start-key-neg-rsp tsn={parsed['tsn']} "
                                  f"dlk={dlk.hex()}", flush=True)
                            if state["pending_verify"] is not None:
                                p_cmd, p_info = state["pending_verify"]
                                state["pending_verify"] = None
                                handle_prekey_command(p_cmd, p_info)
                    else:
                        print(f"peer: start-key-neg-rsp rejected "
                              f"status={parsed['status']} ok=False",
                              flush=True)
                elif cluster == 0x0047:
                    try:
                        req = za.parse_challenge_req_payload(plain)
                    except ValueError:
                        return
                    out_fc = state["security_aps_fc"]
                    state["security_aps_fc"] = (
                        state["security_aps_fc"] + 1) & 0xFFFFFFFF
                    ch_fc = (decoded.get("aps_aux") or {}).get(
                        "frame_counter", 0)
                    rsp = zc.build_challenge_rsp_payload(
                        req["tsn"], args.ext, req["challenge"],
                        out_fc, ch_fc, state["active_link_key"])
                    send_ndata(0x8047, rsp, "challenge-rsp",
                               aps_security=True,
                               link_key_opt=state["active_link_key"],
                               aps_fc_val=out_fc)
                elif cluster in (0x0000, 0x0003, 0x0006):
                    if cluster == 0x0000 and aps.get("profile_id") == 0x0104:
                        zcl = zc.parse_zcl_frame(plain)
                        payload_z = zcl["payload"]
                        zcl_version = None
                        if (zcl["cmd_id"] == zc.ZCL_CMD_READ_ATTR_RSP and
                                len(payload_z) >= 4):
                            attr_id = int.from_bytes(payload_z[0:2], "little")
                            status = payload_z[2]
                            dtype = payload_z[3]
                            if (attr_id == 0x0000 and status == 0 and
                                    dtype == zc.ZCL_TYPE_UINT8 and
                                    len(payload_z) >= 5):
                                zcl_version = payload_z[4]
                        ok = zcl_version == zc.ZCL_VERSION_8
                        state["zcl_basic_rsp_ok"] = state["zcl_basic_rsp_ok"] or ok
                        print(f"peer: zcl read-attr-rsp cluster=0x0000 "
                              f"zcl_version={zcl_version} ok={ok}", flush=True)
                        if state["r23"]:
                            check_r23_complete_sequence()
                else:
                    print(
                        f"peer: NWK-secured ZDO cluster=0x{cluster:04x} "
                        f"len={len(plain)}",
                        flush=True,
                    )
            elif aps["type"] == 1:
                cmd = za.parse_aps_command_payload(plain)
                if not cmd:
                    return
                handle_prekey_command(cmd, decoded)

        def check_r23_complete_sequence():
            if not state["r23"]:
                return
            # Once the frame-encrypted interview and security checks pass,
            # advance to the next post-join step if it was not sent yet.
            if (state["node_desc_rsp_ok"] and
                    state["active_ep_rsp_ok"] and
                    state["simple_desc_rsp_ok"] and
                    state["zcl_basic_rsp_ok"] and
                    not state["auth_token_req_sent"]):
                send_auth_token_req()
            if (state["challenge_ok"] and state["auth_token_ok"] and
                    not state["get_auth_req_sent"]):
                send_get_auth_req()

        def handle_commissioning_request(fields):
            psdu_hex = fields.get("psdu")
            if not psdu_hex:
                return False
            try:
                mac = za.parse_mac_psdu(bytes.fromhex(psdu_hex))
                if mac["type"] != 1:
                    return False
                nwk = za.parse_nwk_header(mac["payload"])
                if nwk["type"] != 1 or nwk["security"]:
                    return False
                if not nwk["payload"] or nwk["payload"][0] != zc.NWK_CMD_COMMISSIONING_REQ:
                    return False
                req = zc.parse_nwk_comm_req_payload(nwk["payload"])
            except (ValueError, IndexError):
                return False
            if nwk.get("src_ieee") is None:
                return False
            if (args.joiner_ext is not None and
                    nwk["src_ieee"] != args.joiner_ext):
                return False
            if not allow_r23:
                return True
            if args.joiner_ext is not None:
                args.joiner_ext = nwk["src_ieee"]
            state["r23"] = True
            state["commissioned"] = True
            state["assoc_done"] = True
            state["last_activity"] = time.monotonic()
            for tag, val in req["joiner_tlvs"]:
                if tag == zc.TLV_SUPPORTED_KEY_NEG:
                    try:
                        state["peer_key_neg"] = zc.parse_tlv_supported_key_neg(val)
                    except ValueError:
                        pass
            print(f"peer: nwk-commissioning-request from "
                  f"{nwk['src_ieee']:016x} comm_type={req['comm_type']} "
                  f"cap=0x{req['capability']:02x} "
                  f"tlvs={[t for t, _ in req['joiner_tlvs']]}", flush=True)
            # ACK the commissioning request, then send the R23 response.
            ack = bytes([0x02, 0x00, mac["seq"] & 0xFF])
            za.send_frame(port, ack.hex(), freq, args.amp, mode=1029,
                          delay_us=50)
            nwk_seq, mac_seq, _aps, _fc = next_counters()
            rsp = zc.build_nwk_comm_rsp_frame(
                args.pan, mac["src"], args.short, nwk["src_ieee"],
                args.ext, args.join_short, 0, nwk_seq, mac_seq)
            reply, pre = send_burst(rsp.hex(), "nwk-comm-response")
            print(f"peer: nwk-commissioning-response -> "
                  f"{nwk['src_ieee']:016x} short=0x{args.join_short:04x} "
                  f"x{args.repeat} ({reply})", flush=True)
            return True

        while time.monotonic() < deadline:
            if state["r23"]:
                complete = (
                    state["joined"] >= args.max_joins and
                    state["node_desc_rsp_ok"] and
                    state["confirm_sent"] and
                    state["transport_key_sent"] and
                    state["active_ep_rsp_ok"] and
                    state["simple_desc_rsp_ok"] and
                    state["zcl_basic_rsp_ok"] and
                    state["auth_token_ok"] and
                    state["challenge_ok"] and
                    state["get_auth_ok"] and
                    state["get_config_ok"])
            else:
                complete = (state["joined"] >= args.max_joins and
                            state["node_desc_rsp_ok"] and
                            state["confirm_sent"])
            if complete:
                if state["complete_since"] is None:
                    state["complete_since"] = time.monotonic()
                if (time.monotonic() - state["complete_since"] >=
                        max(0.0, args.complete_grace_seconds)):
                    break
            if args.rx_mode == "alt":
                frames, stat = za.sniff_altcap(
                    port, thr=args.alt_thr, ms=args.alt_ms,
                    prep_rx=state["rx_dirty"])
                state["rx_dirty"] = False
            else:
                frames, stat = za.sniff_captures(port, args.captures,
                                                 min_rssi=args.min_rssi)
            if frames:
                state["last_activity"] = time.monotonic()
            batch += 1
            for line in frames:
                fields = za.parse_fields(line)
                typ = fields.get("type")
                cmd = fields.get("cmd")
                if typ == "cmd" and cmd == "beacon-request" and allow_r23:
                    if args.zigbee_version == "3.0":
                        appendix = b""
                    elif args.zigbee_version == "4.0" or r23_mode:
                        proto_mask = (
                            (zc.KEY_NEG_MASK_STATIC if args.dlk_proto in (None, 0) else 0) |
                            (zc.KEY_NEG_MASK_SPEKE_MMO if args.dlk_proto in (None, 1) else 0) |
                            (zc.KEY_NEG_MASK_SPEKE_SHA256 if args.dlk_proto in (None, 2) else 0))
                        secret_mask = 0
                        if args.install_code:
                            secret_mask |= zc.PSK_MASK_INSTALL_CODE
                        if args.passphrase:
                            secret_mask |= zc.PSK_MASK_PASSCODE
                        appendix = (zc.tlv_router_info(0x0001) +
                                    zc.tlv_supported_key_neg(
                                        proto_mask, secret_mask, args.ext))
                    else:
                        # Auto mode: advertise R23 capability via appendix TLVs
                        # (backward compatible with stock Z3 joiners).
                        proto_mask = (zc.KEY_NEG_MASK_SPEKE_SHA256 |
                                      zc.KEY_NEG_MASK_SPEKE_MMO)
                        secret_mask = 0
                        if args.install_code:
                            secret_mask |= zc.PSK_MASK_INSTALL_CODE
                        if args.passphrase:
                            secret_mask |= zc.PSK_MASK_PASSCODE
                        appendix = (zc.tlv_router_info(0x0001) +
                                    zc.tlv_supported_key_neg(
                                        proto_mask, secret_mask, args.ext))
                    bcn = zc.build_beacon_frame(
                        state["mac_seq"], args.pan, args.short,
                        args.ext_pan if args.ext_pan is not None else args.ext,
                        protocol_version=2, appendix_tlvs=appendix)
                    state["mac_seq"] = (state["mac_seq"] + 1) & 0xFF
                    reply, pre = send_burst(
                        bcn.hex(), "beacon",
                        repeat=(args.beacon_repeat if args.beacon_repeat
                                else args.repeat))
                    print(f"peer: beacon sent r23={int(bool(appendix))} "
                          f"x{args.beacon_repeat or args.repeat} ({reply})",
                          flush=True)
                    continue
                if typ == "cmd" and cmd == "assoc-request":
                    psdu = bytes.fromhex(fields.get("psdu", ""))
                    try:
                        mac = za.parse_mac_psdu(psdu)
                    except ValueError:
                        continue
                    if mac["dst_pan"] not in (None, args.pan):
                        continue
                    if mac["dst"] != args.short:
                        continue
                    src_ext = mac["src"]
                    if args.joiner_ext is not None and src_ext != args.joiner_ext:
                        continue
                    print(f"peer: assoc-request from {src_ext:016x} "
                          f"seq={mac['seq']} cap=0x{mac['payload'][1]:02x}", flush=True)
                    # ACK the request, then burst the association response
                    # so the duty-cycled receiver catches at least one copy.
                    ack = bytes([0x02, 0x00, mac["seq"] & 0xFF])
                    za.send_frame(port, ack.hex(), freq, args.amp, mode=1029,
                                  delay_us=50)
                    state["rx_dirty"] = True
                    psdu_hex = fields.get("psdu", "")
                    if state["last_assoc_psdu"] != psdu_hex:
                        state["last_assoc_psdu"] = psdu_hex
                        rsp = build_assoc_response(
                            state["mac_seq"], args.pan, src_ext,
                            args.ext, args.join_short, 0)
                        state["mac_seq"] = (state["mac_seq"] + 1) & 0xFF
                        reply, pre = send_burst(rsp.hex(), "assoc-response")
                        print(f"peer: assoc-response -> {src_ext:016x} "
                              f"short=0x{args.join_short:04x} x{args.repeat} ({reply})",
                              flush=True)
                    state["assoc_done"] = True

                elif typ == "cmd" and cmd == "data-request" and state["assoc_done"]:
                    psdu = bytes.fromhex(fields.get("psdu", ""))
                    try:
                        mac = za.parse_mac_psdu(psdu)
                    except ValueError:
                        continue
                    if mac["dst"] != args.short or mac["src"] != args.join_short:
                        continue
                    print(f"peer: data-request from 0x{mac['src']:04x} "
                          f"seq={mac['seq']}", flush=True)
                    ack = bytes([0x02, 0x00, mac["seq"] & 0xFF])
                    poll_psdu = fields.get("psdu", "")
                    if (state["r23"] and state["use_dlk"] is False and
                            not state["prekey_started"] and
                            not state["prekey_done"] and
                            not state["transport_key_sent"]):
                        decide_dlk()
                    if (state["r23"] and state["use_dlk"] and
                            not state["prekey_started"] and
                            not state["prekey_done"]):
                        send_start_key_update()
                        za.send_frame(port, ack.hex(), freq, args.amp,
                                      mode=1029, delay_us=50)
                        state["rx_dirty"] = True
                        continue
                    new_key = (not state["announced"] and
                               state["last_transport_key_psdu"] != poll_psdu and
                               not (state["r23"] and state["use_dlk"] and
                                    not state["prekey_done"]))
                    tk_hex = None
                    if new_key:
                        state["last_transport_key_psdu"] = poll_psdu
                        if args.strict_ack:
                            lk = state["active_link_key"]
                            fc = state["key_frame_counter"]
                            state["key_frame_counter"] = (fc + 1) & 0xFFFFFFFF
                            tk = build_transport_key_frame(
                                args.pan, args.join_short, args.short, net_key,
                                args.key_seq, args.joiner_ext, args.ext, lk,
                                fc, state["aps_counter"],
                                state["nwk_seq"], state["mac_seq"])
                            state["aps_counter"] = (state["aps_counter"] + 1) & 0xFF
                            state["nwk_seq"] = (state["nwk_seq"] + 1) & 0xFF
                            state["mac_seq"] = (state["mac_seq"] + 1) & 0xFF
                            tk_hex = tk.hex()
                            reply, pre = za.send_pair(
                                port, ack.hex(), tk_hex, freq, args.amp,
                                gap_us=args.ack_key_gap_us, delay_us=50,
                                timeout=8.0)
                            state["rx_dirty"] = True
                            log_sent_frame(tk_hex, "transport-key")
                            state["transport_key_sent"] = True
                            state["transport_key_time"] = time.monotonic()
                            print(f"peer: transport-key sent key={net_key.hex()} "
                                  f"seq={args.key_seq} gap_us={args.ack_key_gap_us} "
                                  f"({reply})", flush=True)
                        else:
                            za.send_frame(port, ack.hex(), freq, args.amp,
                                          mode=1029, delay_us=50)
                            state["rx_dirty"] = True
                            tk_hex, reply, pre = send_transport_key()
                    elif args.strict_ack:
                        za.send_frame(port, ack.hex(), freq, args.amp,
                                      mode=1029, delay_us=50)
                        state["rx_dirty"] = True
                    else:
                        za.send_frame(port, ack.hex(), freq, args.amp,
                                      mode=1029, delay_us=50)
                        state["rx_dirty"] = True

                elif typ == "data":
                    if handle_commissioning_request(fields):
                        continue
                    handle_data_line(line, fields)
            if (state["announced"] and not state["node_desc_rsp_ok"] and
                    state["node_desc_req_sent"] and
                    batch - state["node_desc_req_batch"] >=
                    max(1, args.node_desc_resend_batches)):
                send_node_desc_req()
            maybe_retry_requests()
            if batch % 10 == 0:
                print(f"peer: waiting ({batch} batches) {stat}", flush=True)

        if state["r23"]:
            complete = (
                state["joined"] >= args.max_joins and
                state["node_desc_rsp_ok"] and
                state["confirm_sent"] and
                state["transport_key_sent"] and
                state["active_ep_rsp_ok"] and
                state["simple_desc_rsp_ok"] and
                state["zcl_basic_rsp_ok"] and
                state["auth_token_ok"] and
                state["challenge_ok"] and
                state["get_auth_ok"] and
                state["get_config_ok"])
        else:
            complete = (state["joined"] >= args.max_joins and
                        state["node_desc_rsp_ok"] and
                        state["confirm_sent"])
        print(
            f"peer: done joins={state['joined']} "
            f"node_desc_rsp={int(state['node_desc_rsp_ok'])} "
            f"tc_link={int(state['tc_link_sent'])} "
            f"confirm_sent={int(state['confirm_sent'])} "
            f"complete={int(complete)}",
            flush=True,
        )
        if state["r23"]:
            print(
                f"peer: r23 done commissioned={int(state['commissioned'])} "
                f"dlk={int(state['dlk'] is not None)} "
                f"transport_key={int(state['transport_key_sent'])} "
                f"interview={int(state['active_ep_rsp_ok'] and state['simple_desc_rsp_ok'] and state['zcl_basic_rsp_ok'])} "
                f"auth_token={int(state['auth_token_ok'])} "
                f"challenge={int(state['challenge_ok'])} "
                f"get_auth={int(state['get_auth_ok'])} "
                f"get_config={int(state['get_config_ok'])}",
                flush=True,
            )
        return 0 if complete else 3
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
