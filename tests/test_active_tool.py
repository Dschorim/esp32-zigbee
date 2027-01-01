#!/usr/bin/env python3
"""Smoke tests for tools/zigbee_active.py using a pseudo-terminal mock."""

import os
import pty
import select
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import zigbee_active as za  # noqa: E402
import zigbee_crypto as zc  # noqa: E402


class ActiveToolTest(unittest.TestCase):
    def run_tool(self, args, device_handler):
        master, slave = pty.openpty()
        slave_name = os.ttyname(slave)
        stop = threading.Event()

        def device():
            buf = b""
            state = {"last": None}
            while not stop.is_set():
                try:
                    data = os.read(master, 4096)
                except OSError:
                    return
                if not data:
                    return
                buf += data
                while b"\n" in buf:
                    line, _, buf = buf.partition(b"\n")
                    cmd = line.decode(errors="replace").strip()
                    reply = device_handler(cmd, state)
                    if reply:
                        os.write(master, reply.encode())

        thread = threading.Thread(target=device, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "zigbee_active.py"),
                 "--port", slave_name] + args,
                capture_output=True, text=True, timeout=10,
            )
        finally:
            stop.set()
            os.close(master)
            os.close(slave)
        return result

    def test_dlk_material_policy(self):
        # BDB 3.1 §5.6.4: no anonymous DLK unless explicitly allowed.
        self.assertEqual(za.dlk_psk_material(), (None, None, None))
        psk, secret, key = za.dlk_psk_material(allow_anon=True)
        self.assertEqual(psk, zc.WELL_KNOWN_PSK)
        self.assertEqual(secret, zc.PSK_ANONYMOUS)
        self.assertIsNone(key)
        psk, secret, key = za.dlk_psk_material(
            install_code="83FED3407A939723A5C639B26916D505")
        self.assertEqual(secret, zc.PSK_INSTALL_CODE)
        self.assertEqual(key.hex(), "66b6900981e1ee3ca4206b6b861c02bb")
        self.assertEqual(psk, key)
        # With both set, install code takes precedence.
        psk, secret, key = za.dlk_psk_material(
            install_code="83FED3407A939723A5C639B26916D505",
            passphrase="hunter2")
        self.assertEqual(secret, zc.PSK_INSTALL_CODE)
        psk, secret, key = za.dlk_psk_material(passphrase="hunter2")
        self.assertEqual(secret, zc.PSK_PASSCODE)
        self.assertEqual(len(psk), 16)
        self.assertIsNone(key)
        # A 10-byte install code with invalid CRC is rejected.
        with self.assertRaises(ValueError):
            za.dlk_psk_material(install_code="00112233445566778899")

    def test_beacons(self):
        sent = []
        beacon = (
            "ZBFRAME fcs=ok len=28 lqi=180 start=100 end=4400 type=beacon seq=7 "
            "pan=0x8db8 src=0x7008 plen=19 permit=0 pcoord=0 bcn=zigbee prof=2 ver=2 "
            "rcap=1 edcap=1 depth=1 extpan=140f5c3661f3353f txoff=0xffffff upd=0 "
            "psdu=00805cb88d0870ff0f00000022943f35f361365c0f14ffffff00275b\n"
        )

        def handler(cmd, state):
            if cmd.startswith("SYNC "):
                return cmd + "\n"
            if cmd == "INFO":
                return "C3SDR 6 burst 16380\n"
            if cmd.startswith("FREQ ") or cmd.startswith("GAIN ") or cmd == "ZBTX STOP":
                return "OK\n" if cmd != "ZBTX STOP" else "ZBTX STOP OK\n"
            if cmd.startswith("ZBTX FRAME "):
                state["last"] = "beacon"
                sent.append(cmd.split()[2])
                return "ZBTX FRAME len=10 samples=2052 amp=350 mode=1028 pre=0\n"
            if cmd.startswith("ZBSNIFF "):
                return beacon + "ZBSTAT snaps=5 good=1 bad=0\n"
            return ""

        result = self.run_tool(
            ["beacons", "--channel", "11", "--rounds", "1", "--captures", "5"], handler
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Zigbee channel 11 = 2405 MHz", result.stdout)
        self.assertIn("permit=0 pcoord=0", result.stdout)
        self.assertIn("extpan=140f5c3661f3353f", result.stdout)
        self.assertIn("distinct sources: 1", result.stdout)
        # Beacon request: FCF 0x0803, seq, PAN 0xffff, dst 0xffff, cmd 0x07.
        self.assertEqual(sent, ["030840ffffffff07"])

    def test_assoc_response(self):
        assoc = (
            "ZBFRAME fcs=ok len=15 lqi=200 start=200 end=1700 type=cmd "
            "cmd=assoc-response seq=96 ackreq=1 pan=0x8db8 dst=0x1234 src=0x7008 "
            "plen=4 assoc_status=success status=0 assoc_addr=0x1234 "
            "psdu=638860b88d3412000002341200aabb\n"
        )

        def handler(cmd, state):
            if cmd.startswith("SYNC "):
                return cmd + "\n"
            if cmd == "INFO":
                return "C3SDR 6 burst 16380\n"
            if cmd.startswith("FREQ ") or cmd.startswith("GAIN ") or cmd == "ZBTX STOP":
                return "OK\n" if cmd != "ZBTX STOP" else "ZBTX STOP OK\n"
            if cmd.startswith("ZBTX FRAME "):
                hex_psdu = cmd.split()[2]
                state["last"] = "assoc" if hex_psdu.startswith("63c8") else "tx"
                ack = (
                    "ZBFRAME fcs=ok len=5 lqi=200 start=10 end=1418 type=ack "
                    "seq=96 plen=0 psdu=0200600000\n"
                )
                return ack + "ZBTX FRAME len=19 samples=3204 amp=350 mode=1028 pre=1\n"
            if cmd.startswith("ZBSNIFF "):
                return assoc + "ZBSTAT snaps=5 good=1 bad=0\n"
            return ""

        result = self.run_tool(
            ["assoc", "--channel", "11", "--pan", "0x8db8", "--dst", "0x7008",
             "--ext", "0x1122334455667788", "--rounds", "1", "--captures", "5"],
            handler,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ack=yes", result.stdout)
        self.assertIn("association response: status=success short_addr=0x1234", result.stdout)

    def test_join(self):
        sent = []
        commands = []
        net_key = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
        old_link = zc.DEFAULT_TC_LINK_KEY
        new_link = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        ext = 0x348D13FFFE11496D
        tc_ext = 0xA0F262FFFE867F68
        assoc = (
            "ZBFRAME fcs=ok len=15 lqi=200 start=200 end=1700 type=cmd "
            "cmd=assoc-response seq=96 ackreq=1 pan=0x8db8 dst=0x1234 src=0x7008 "
            "plen=4 assoc_status=success status=0 assoc_addr=0x1234 "
            "psdu=638860b88d3412000002341200aabb\n"
        )
        tk_frame = bytes.fromhex(
            "61885a01c602000000"
            "0800020000001e21"
            "2151"
            "3000100000687f86feff62f2a0"
            "949afa9e00c9959d837c81fbda96097f"
            "4529d7f055fb7b4bf3559f03942e7a86"
            "c5e844d747b0c4"
        )
        tk_psdu = zc.append_fcs(tk_frame).hex()
        tk_line = (
            "ZBFRAME fcs=ok len=73 lqi=200 start=200 end=5700 type=data "
            f"pan=0xc601 dst=0x0002 src=0x0000 nwk=data nsrc=0x0000 "
            f"aps=cmd aseq=81 apssec=1 psdu={tk_psdu}\n"
        )
        node_req = za.build_nwk_secured_aps_data(
            0x8DB8, 0x1234, 0x7008, net_key, 0, 0x2000, tc_ext, 0x0002,
            za.build_node_desc_request_payload(0x55, 0x1234), 0x10, 0x90, 0x90,
        )
        tc_link_payload = (bytes([0x05, 0x04]) + new_link +
                           ext.to_bytes(8, "little") +
                           tc_ext.to_bytes(8, "little"))
        tc_link = za.build_nwk_secured_aps_command(
            0x8DB8, 0x1234, 0x7008, net_key, old_link, 0, 0x2001, tc_ext,
            tc_link_payload, 0x11, 0x91, 0x91, aps_security=True,
            aps_key_id=3, aps_frame_counter=0x2000,
        )
        confirm_payload = za.build_confirm_key_payload(0x00, 0x04, ext)
        confirm = za.build_nwk_secured_aps_command(
            0x8DB8, 0x1234, 0x7008, net_key, new_link, 0, 0x2002, tc_ext,
            confirm_payload, 0x12, 0x92, 0x92, aps_security=True,
            aps_key_id=0, aps_frame_counter=0x2002,
        )
        post_lines = "".join(
            f"ZBFRAME type=data psdu={zc.append_fcs(p).hex()}\n"
            for p in (node_req, tc_link, confirm)
        )

        def handler(cmd, state):
            if cmd.startswith("SYNC "):
                return cmd + "\n"
            if cmd == "INFO":
                return "C3SDR 6 burst 16380\n"
            if cmd.startswith("FREQ ") or cmd.startswith("GAIN "):
                return "OK\n"
            if cmd == "ZBTX STOP":
                return "ZBTX STOP OK\n"
            if cmd.startswith("ZBKEY"):
                commands.append(cmd)
                if cmd == "ZBKEY CLEAR":
                    return "ZBKEY CLEAR OK\n"
                if cmd.startswith("ZBKEY LINK "):
                    return "ZBKEY LINK OK\n"
                if cmd.startswith("ZBKEY NWK "):
                    return "ZBKEY NWK OK\n"
                if cmd.startswith("ZBKEY TC "):
                    return "ZBKEY TC OK\n"
                return "ZBKEY nwk=none\n"
            if cmd.startswith("ZBTX FRAME ") or cmd.startswith("ZBTX BURST "):
                hex_psdu = cmd.split()[2]
                sent.append(hex_psdu)
                return "ZBTX BURST len=54 samples=9084 amp=350 mode=5125 pre=0\n"
            if cmd.startswith("ZBSNIFF "):
                state["sniffs"] = state.get("sniffs", 0) + 1
                if state["sniffs"] == 1:
                    return assoc + "ZBSTAT snaps=5 good=1 bad=0\n"
                if state["sniffs"] == 2:
                    return tk_line + "ZBSTAT snaps=5 good=1 bad=0\n"
                if state["sniffs"] == 3:
                    return post_lines + "ZBSTAT snaps=5 good=1 bad=0\n"
                return "ZBSTAT snaps=5 good=0 bad=0\n"
            return ""

        result = self.run_tool(
            ["join", "--channel", "11", "--pan", "0x8db8", "--dst", "0x7008",
             "--ext", "0x348d13fffe11496d", "--assoc-rounds", "1",
             "--assoc-captures", "5", "--key-rounds", "1", "--key-captures", "5",
             "--poll-repeat", "1",
             "--announce-repeat", "2", "--announce-listen-captures", "0",
             "--verify-captures", "5",
             "--verify-wait-ms", "0", "--post-rounds", "1",
             "--post-repeat", "1", "--post-gap-ms", "0",
             "--post-tail-seconds", "0"],
            handler,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("association response: status=success short_addr=0x1234", result.stdout)
        self.assertIn("transport key: type=1 key=101112131415161718191a1b1c1d1e1f", result.stdout)
        self.assertIn("ZBKEY NWK OK", result.stdout)
        self.assertIn("device announce:", result.stdout)
        self.assertIn("post: node-desc-req tsn=85 addr=0x1234", result.stdout)
        self.assertIn("post: tc-link-key type=4 key=0f1e2d3c4b5a69788796a5b4c3d2e1f0", result.stdout)
        self.assertIn("post: confirm-key status=0 type=4", result.stdout)
        self.assertIn("post-join: node_desc_rsp=1", result.stdout)
        self.assertIn("confirmed=1", result.stdout)
        self.assertIn("join: complete", result.stdout)
        self.assertIn("ZBKEY NWK 101112131415161718191a1b1c1d1e1f 0 5", commands)
        self.assertIn("ZBKEY TC a0f262fffe867f68", commands)
        self.assertIn(f"ZBKEY LINK {new_link.hex()}", commands)

        # assoc request, MAC data request, Device Announce, then Request Key,
        # Node Descriptor Response and Verify Key.
        self.assertEqual(len(sent), 6)
        self.assertTrue(sent[0].startswith("63c8"))
        self.assertEqual(len(bytes.fromhex(sent[0])), 17)
        self.assertTrue(sent[1].startswith("6388"))
        self.assertTrue(sent[2].startswith("4188"))

        # Device Announce is NWK-secured with the installed network key,
        # carries ZDO TSN + short addr + ext + capability, cluster 0x0013.
        ann = bytes.fromhex(sent[2])
        mac = za.parse_mac_psdu(zc.append_fcs(ann))
        nwk = za.parse_nwk_header(mac["payload"])
        self.assertTrue(nwk["security"])
        plain, aux = zc.nwk_decrypt(
            net_key, mac["payload"], nwk["header_len"], 5,
        )
        self.assertEqual(aux["frame_counter"], 1)
        aps = za.parse_aps_header(plain)
        self.assertEqual(aps["type"], 0)
        self.assertEqual(aps["cluster_id"], 0x0013)
        self.assertEqual(aps["profile_id"], 0x0000)
        self.assertEqual(aps["payload"][:3], b"\x01\x34\x12")
        self.assertEqual(aps["payload"][3:11], ext.to_bytes(8, "little"))
        self.assertEqual(aps["payload"][11], 0xC0)

        request_key, node_rsp, verify_key = sent[3], sent[4], sent[5]

        # Request Key: NWK+APS secured with old link key, type 0x04, no
        # partner address field for Trust Center link keys.
        req_psdu = zc.append_fcs(bytes.fromhex(request_key)).hex()
        info = za.decrypt_nwk_aps_psdu(req_psdu, net_key, old_link)
        self.assertEqual(info["aps"]["type"], 1)
        self.assertEqual(info["plain"], b"\x08\x04")

        # Node Descriptor Response: ZDO TSN + status + short addr + 13-byte
        # descriptor with a Revision 21+ stack revision.
        rsp_psdu = zc.append_fcs(bytes.fromhex(node_rsp)).hex()
        info = za.decrypt_nwk_aps_psdu(rsp_psdu, net_key, old_link)
        self.assertEqual(info["aps"]["type"], 0)
        self.assertEqual(info["aps"]["cluster_id"], 0x8002)
        zdo = info["plain"]
        self.assertEqual(zdo[0], 0x55)
        self.assertEqual(zdo[1], 0x00)
        self.assertEqual(int.from_bytes(zdo[2:4], "little"), 0x1234)
        self.assertEqual(len(zdo[4:]), 13)
        server_mask = int.from_bytes(zdo[4:][8:10], "little")
        self.assertGreaterEqual((server_mask >> 9) & 0x7F, 0x15)
        self.assertEqual(zdo[4], 0x02)
        self.assertEqual(zdo[5], 0x40)

        # Verify Key: NWK-secured only (no APS encryption), partner address
        # is our extended address and hash is keyed_hash(new_key, 0x03).
        ver_psdu = zc.append_fcs(bytes.fromhex(verify_key)).hex()
        info = za.decrypt_nwk_aps_psdu(ver_psdu, net_key, old_link)
        self.assertEqual(info["aps"]["type"], 1)
        self.assertEqual(info["aps"]["fc"], 0x01)
        self.assertEqual(info["plain"][:2], b"\x0f\x04")
        self.assertEqual(int.from_bytes(info["plain"][2:10], "little"), ext)
        self.assertEqual(info["plain"][10:26], za.verify_key_hash(new_link))

    def test_unassoc_data_request(self):
        req = za.build_unassoc_data_request(
            0x77, 0x1A2B, 0x0000, 0x348D13FFFE11496D)
        psdu = bytes.fromhex(req)
        self.assertEqual(len(psdu), 16)
        # FCF 0xc863: command frame, ack request, PAN compression,
        # short destination, extended source.
        self.assertEqual(psdu[:2], b"\x63\xc8")
        self.assertEqual(psdu[2], 0x77)
        self.assertEqual(int.from_bytes(psdu[3:5], "little"), 0x1A2B)
        self.assertEqual(int.from_bytes(psdu[5:7], "little"), 0x0000)
        self.assertEqual(int.from_bytes(psdu[7:15], "little"),
                         0x348D13FFFE11496D)
        self.assertEqual(psdu[15], 0x04)

    def test_join_ack_router_hop_alt_sniffer(self):
        pan = 0x8DB8
        parent = 0x75B0
        short_addr = 0x2A6C
        ext = 0x348D13FFFE226107
        router_ext = 0xF0FD45FFFE0B7200
        tc_ext = 0x7CC6B6FFFEC9DF69
        net_key = bytes.fromhex("41241583ac8f908d47fbb925f28445de")
        old_link = zc.DEFAULT_TC_LINK_KEY
        new_link = bytes.fromhex("a53efcb9a249c0018ea67fd353fd13e2")

        # Association response from router 0x75b0 assigning short_addr 0x2a6c.
        assoc_body = (
            bytes([0x63, 0xCC, 0x46]) + pan.to_bytes(2, "little") +
            ext.to_bytes(8, "little") + router_ext.to_bytes(8, "little") +
            bytes([0x02]) + short_addr.to_bytes(2, "little") + bytes([0x00])
        )
        assoc_line = (
            "ZBFRAME fcs=ok len=27 lqi=230 start=0 end=4161 type=cmd "
            f"cmd=assoc-response seq=70 ackreq=1 pan=0x{pan:04x} "
            f"dst={ext:016x} src={router_ext:016x} plen=4 "
            f"assoc_status=success status=0 assoc_addr=0x{short_addr:04x} "
            f"psdu={zc.append_fcs(assoc_body).hex()}\n"
        )

        # Unencrypted NWK + APS-secured Transport Key (type=1) from router.
        tk_payload = (
            bytes([0x05, 0x01]) + net_key + bytes([0x00]) +
            ext.to_bytes(8, "little") + tc_ext.to_bytes(8, "little")
        )
        aps_tk = zc.aps_encrypt(
            old_link, bytes([0x21, 0x03]), tk_payload, 5, 2, True, 0,
            0x0005D00C, tc_ext,
        )
        nwk_tk = (
            bytes([0x08, 0x00]) + short_addr.to_bytes(2, "little") +
            parent.to_bytes(2, "little") + bytes([0x01, 0x45]) + aps_tk
        )
        mac_tk = (
            bytes([0x71, 0x88, 0x49]) + pan.to_bytes(2, "little") +
            short_addr.to_bytes(2, "little") + parent.to_bytes(2, "little") +
            nwk_tk
        )
        tk_line = (
            "ZBFRAME fcs=ok len=73 lqi=230 start=0 end=10069 type=data "
            f"seq=73 ackreq=1 pending=1 pan=0x{pan:04x} dst=0x{short_addr:04x} "
            f"src=0x{parent:04x} nwk=data nsrc=0x{parent:04x} aps=cmd "
            f"apssec=1 apsdec=1 acmdname=transport-key tkeytype=1 "
            f"tkey={net_key.hex()} tseq=0 tdst={ext:016x} tsrc={tc_ext:016x} "
            f"psdu={zc.append_fcs(mac_tk).hex()}\n"
        )

        # Router-forwarded post-join frames: NWK aux uses router_ext while
        # nwk_src=0x0000; APS aux omits extended_nonce so tc_ext fallback runs.
        def build_routed(mac_seq, nwk_seq, nwk_fc, aps_frame):
            nwk_hdr = (
                (0x0248).to_bytes(2, "little") +
                short_addr.to_bytes(2, "little") +
                (0x0000).to_bytes(2, "little") +
                bytes([0x1C, nwk_seq & 0xFF])
            )
            nwk = zc.nwk_encrypt(net_key, nwk_hdr, aps_frame, 5, 0,
                                 nwk_fc, router_ext)
            mac = (
                bytes([0x71, 0x88, mac_seq & 0xFF]) +
                pan.to_bytes(2, "little") +
                short_addr.to_bytes(2, "little") +
                parent.to_bytes(2, "little")
            )
            return mac + nwk

        node_req_aps = (
            bytes([0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x10]) +
            za.build_node_desc_request_payload(0x0A, short_addr)
        )
        node_req = build_routed(0x57, 0xF7, 0x57DDAF, node_req_aps)

        tc_link_payload = (
            bytes([0x05, 0x04]) + new_link +
            ext.to_bytes(8, "little") + tc_ext.to_bytes(8, "little")
        )
        tc_link_aps = zc.aps_encrypt(
            old_link, bytes([0x21, 0x11]), tc_link_payload, 5, 2, False, 0,
            0x00001001, tc_ext,
        )
        tc_link = build_routed(0x61, 0x07, 0x57DDB5, tc_link_aps)

        confirm_aps = zc.aps_encrypt(
            new_link, bytes([0x21, 0x12]),
            za.build_confirm_key_payload(0x00, 0x04, ext), 5, 0, False, 0,
            0x00001002, tc_ext,
        )
        confirm = build_routed(0x69, 0x1A, 0x57DDF0, confirm_aps)
        node_req_line = (
            f"ZBFRAME fcs=ok len={len(node_req) + 2} type=data "
            f"dst=0x{short_addr:04x} decfail=1 "
            f"psdu={zc.append_fcs(node_req).hex()}\n"
        )
        tc_link_line = (
            f"ZBFRAME fcs=ok len={len(tc_link) + 2} type=data "
            f"dst=0x{short_addr:04x} decfail=1 "
            f"psdu={zc.append_fcs(tc_link).hex()}\n"
        )
        confirm_line = (
            f"ZBFRAME fcs=ok len={len(confirm) + 2} type=data "
            f"dst=0x{short_addr:04x} decfail=1 "
            f"psdu={zc.append_fcs(confirm).hex()}\n"
        )

        joiner_zback = []
        joiner_tx_frames = []
        sniffer_cmds = []
        sniffer_chunks = []
        stage = {"pending": []}
        stage_lock = threading.Lock()

        smaster, sslave = pty.openpty()
        sslave_name = os.ttyname(sslave)
        sstop = threading.Event()

        def sniffer_device():
            buf = b""
            while not sstop.is_set():
                try:
                    data = os.read(smaster, 4096)
                except OSError:
                    return
                if not data:
                    return
                sniffer_chunks.append(data.decode(errors="replace"))
                buf += data
                while b"\n" in buf:
                    line, _, buf = buf.partition(b"\n")
                    cmd = line.decode(errors="replace").strip()
                    if not cmd:
                        continue
                    sniffer_cmds.append(cmd)
                    if cmd.startswith("SYNC "):
                        reply = cmd + "\n"
                    elif cmd == "INFO":
                        reply = "C3SDR 6 burst 16380\n"
                    elif cmd.startswith(("FREQ ", "GAIN ")):
                        reply = "OK\n"
                    elif cmd == "ZBTX STOP":
                        reply = "ZBTX STOP OK\n"
                    elif cmd.startswith("ZBKEY "):
                        reply = cmd + " OK\n"
                    elif cmd.startswith("ZBED "):
                        reply = "ZBED ms=1 n=10 r=10..12\n"
                    elif cmd == "ZBRX OFF":
                        reply = "ZBRX OFF OK\n"
                    elif cmd == "ZBRX ON":
                        reply = "ZBRX ON OK\n"
                    elif cmd.startswith("ZBALTCAP "):
                        with stage_lock:
                            out = "".join(stage["pending"])
                            stage["pending"].clear()
                        if out:
                            reply = out + "ZBALTCAP samples=24000 nseg=6\n"
                        else:
                            reply = "ERR no_trigger\n"
                    else:
                        reply = ""
                    if reply:
                        os.write(smaster, reply.encode())

        sthread = threading.Thread(target=sniffer_device, daemon=True)
        sthread.start()

        def joiner_handler(cmd, state):
            if cmd.startswith("SYNC "):
                return cmd + "\n"
            if cmd == "INFO":
                return "C3SDR 6 burst 16380\n"
            if cmd.startswith(("FREQ ", "GAIN ")):
                return "OK\n"
            if cmd == "ZBTX STOP":
                return "ZBTX STOP OK\n"
            if cmd.startswith("ZBKEY"):
                return cmd.split()[0] + " " + (cmd.split()[1] if len(cmd.split()) > 1 else "") + " OK\n"
            if cmd.startswith("ZBTXRX "):
                hex_psdu = cmd.split()[1]
                joiner_tx_frames.append(("ZBTXRX", hex_psdu))
                return (
                    tk_line +
                    "ZBTXRX len=12 freq=2405 frames=1 max_hdr_len=73 ovf=0 stop=1\n"
                )
            if cmd.startswith("ZBTXZBACK "):
                parts = cmd.split()
                hex_psdu = parts[1]
                joiner_tx_frames.append(("ZBTXZBACK", hex_psdu))
                joiner_zback.append(parts)
                ack = 0
                raw = bytes.fromhex(hex_psdu)
                if raw[:2] == b"\x63\xc8" and raw[-1] == 0x04:
                    # Assoc poll -> router replies with assoc response.
                    ack = 1
                    with stage_lock:
                        stage["pending"].append(assoc_line)
                elif raw[:2] == b"\x61\x88":
                    # Track Request Key and Verify Key from joiner to queue
                    # parent's indirect replies for the next Data Request poll.
                    try:
                        dinfo = za.decrypt_nwk_aps_psdu(
                            zc.append_fcs(raw).hex(), net_key, old_link, 5,
                            src_ext=ext)
                        if dinfo["aps"]["type"] == 1:
                            if dinfo["plain"] == b"\x08\x04":
                                state["req_key_seen"] = True
                            elif dinfo["plain"][:2] == b"\x0f\x04":
                                state["verify_seen"] = True
                    except Exception:
                        pass
                elif raw[:2] == b"\x63\x88" and raw[-1] == 0x04:
                    # Short-address Data Request (key delivery ACK or post poll).
                    n = state.get("short_polls", 0)
                    state["short_polls"] = n + 1
                    if n == 0:
                        ack = 1
                    elif not state.get("sent_node_req"):
                        state["sent_node_req"] = True
                        ack = 1
                        with stage_lock:
                            stage["pending"].append(node_req_line)
                    elif state.get("req_key_seen") and not state.get("sent_tc_link"):
                        state["sent_tc_link"] = True
                        ack = 1
                        with stage_lock:
                            stage["pending"].append(tc_link_line)
                    elif state.get("verify_seen") and not state.get("sent_confirm"):
                        state["sent_confirm"] = True
                        ack = 1
                        with stage_lock:
                            stage["pending"].append(confirm_line)
                return (
                    "ZBTXZBACK TX\n"
                    f"ZBTXZBACK ms={parts[5]} freq={parts[2]} pan={parts[6]} "
                    f"short={parts[8]} amp={parts[3]} thr={parts[9]} "
                    f"flags={parts[10]} n={parts[11]} trig={ack} nodone=0 "
                    f"nohdr=0 rej=0 acc={ack} ack={ack} late=0\n"
                )
            return ""

        try:
            result = self.run_tool(
                ["join", "--channel", "11", "--pan", f"0x{pan:04x}",
                 "--dst", f"0x{parent:04x}", "--ext", f"0x{ext:016x}",
                 "--capability", "0x80", "--ack", "--sniff-port", sslave_name,
                 "--assoc-rounds", "1", "--assoc-captures", "5",
                 "--key-rounds", "1", "--post-rounds", "4",
                 "--verify-captures", "5", "--verify-wait-ms", "0",
                 "--post-tail-seconds", "0"],
                joiner_handler,
            )
        finally:
            sstop.set()
            os.close(smaster)
            os.close(sslave)

        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn(f"association response: status=success short_addr=0x{short_addr:04x}",
                      result.stdout)
        self.assertIn(f"transport key: type=1 key={net_key.hex()}", result.stdout)
        self.assertIn(f"post: node-desc-req tsn=10 addr=0x{short_addr:04x}", result.stdout)
        self.assertIn(f"post: tc-link-key type=4 key={new_link.hex()}", result.stdout)
        self.assertIn(f"post: confirm-key status=0 type=4 dst={ext:016x} ok=True",
                      result.stdout)
        self.assertIn(f"post-join: node_desc_rsp=1 tc_link_key={new_link.hex()} confirmed=1",
                      result.stdout)
        self.assertIn("join: complete", result.stdout)

        # Verify default --sniff-mode alt prepared RX with ZBED 1, used ZBALTCAP,
        # and pipelined ZBRX ON + ZBALTCAP in a single write after ZBRX OFF.
        self.assertIn("ZBED 1", sniffer_cmds)
        self.assertIn("ZBRX OFF", sniffer_cmds)
        self.assertTrue(any(c.startswith("ZBALTCAP 0 45 ") for c in sniffer_cmds))
        self.assertTrue(any("ZBRX ON\nZBALTCAP " in ch for ch in sniffer_chunks))

        # Verify ZBTXZBACK defaults (flags=7 n=6144 for ext, n=8192 for short).
        self.assertEqual(joiner_zback[0][10], "7")
        self.assertEqual(joiner_zback[0][11], "6144")
        short_zbacks = [p for p in joiner_zback if p[8] == f"{short_addr:04x}"]
        self.assertTrue(short_zbacks)
        self.assertTrue(all(p[11] == "8192" for p in short_zbacks))

        # Verify transmitted data frames: Device Announce, Request Key,
        # Node Descriptor Response, and Verify Key all use MAC dst = router
        # while routing NWK dst appropriately (0xfffd or 0x0000).
        data_frames = [
            bytes.fromhex(h) for _, h in joiner_tx_frames
            if bytes.fromhex(h)[:2] == b"\x61\x88"
        ]
        self.assertGreaterEqual(len(data_frames), 4)
        parsed = []
        for raw in data_frames:
            mac = za.parse_mac_psdu(zc.append_fcs(raw))
            self.assertEqual(mac["dst"], parent)
            info = za.decrypt_nwk_aps_psdu(
                zc.append_fcs(raw).hex(), net_key, old_link, 5, src_ext=ext)
            parsed.append(info)

        # Device Announce: NWK dst 0xfffd, APS FC 0x08, capability 0x80.
        ann_info = parsed[0]
        self.assertEqual(ann_info["nwk"]["dst"], 0xFFFD)
        self.assertEqual(ann_info["aps"]["fc"], 0x08)
        self.assertEqual(ann_info["aps"]["cluster_id"], 0x0013)
        self.assertEqual(ann_info["plain"][11], 0x80)

        # Node Descriptor Response: NWK dst 0x0000, mac_cap 0x80.
        nd_rsps = [
            i for i in parsed
            if i["aps"]["type"] == 0 and i["aps"]["cluster_id"] == 0x8002
        ]
        self.assertEqual(len(nd_rsps), 1)
        self.assertEqual(nd_rsps[0]["nwk"]["dst"], 0x0000)
        self.assertEqual(nd_rsps[0]["plain"][0], 0x0A)
        self.assertEqual(nd_rsps[0]["plain"][6], 0x80)

        # Request Key: NWK dst 0x0000, APS cmd 0x08 type 0x04.
        req_keys = [
            i for i in parsed
            if i["aps"]["type"] == 1 and i["plain"] == b"\x08\x04"
        ]
        self.assertGreaterEqual(len(req_keys), 1)
        self.assertTrue(all(i["nwk"]["dst"] == 0x0000 for i in req_keys))

        # Verify Key: NWK dst 0x0000, APS cmd 0x0f type 0x04 + ext + hash.
        ver_keys = [
            i for i in parsed
            if i["aps"]["type"] == 1 and i["plain"][:2] == b"\x0f\x04"
        ]
        self.assertGreaterEqual(len(ver_keys), 1)
        self.assertTrue(all(i["nwk"]["dst"] == 0x0000 for i in ver_keys))
        self.assertEqual(ver_keys[0]["plain"][10:26], za.verify_key_hash(new_link))

        # Post-join MAC Data Requests were sent (post_poll_burst for cap=0x80).
        short_polls = [
            h for cmd, h in joiner_tx_frames
            if cmd == "ZBTXZBACK" and h.startswith("6388") and h.endswith("04")
        ]
        self.assertGreaterEqual(len(short_polls), 3)

    def test_sniffer_thread_alt_pause_and_stop(self):
        """SnifferThread(mode='alt') interrupts blocked ZBALTCAP and wakes on stop()."""
        master, slave = pty.openpty()
        slave_name = os.ttyname(slave)
        stop_dev = threading.Event()
        blocked_alt = threading.Event()
        saw_interrupt = threading.Event()
        cmds = []

        def dev():
            buf = b""
            in_alt = False
            while not stop_dev.is_set():
                r, _, _ = select.select([master], [], [], 0.05)
                if not r:
                    continue
                try:
                    data = os.read(master, 4096)
                except OSError:
                    return
                if not data:
                    return
                buf += data
                while b"\n" in buf:
                    raw_line, _, buf = buf.partition(b"\n")
                    cmd = raw_line.decode(errors="replace").strip()
                    if in_alt and not cmd:
                        saw_interrupt.set()
                        in_alt = False
                        os.write(master, b"ERR no_trigger\n")
                        continue
                    if not cmd:
                        continue
                    cmds.append(cmd)
                    if cmd.startswith("SYNC "):
                        os.write(master, (cmd + "\n").encode())
                    elif cmd == "INFO":
                        os.write(master, b"C3SDR 6 burst 16380\n")
                    elif cmd.startswith(("FREQ ", "GAIN ")):
                        os.write(master, b"OK\n")
                    elif cmd == "ZBTX STOP":
                        os.write(master, b"ZBTX STOP OK\n")
                    elif cmd.startswith("ZBED "):
                        os.write(master, b"ZBED ms=1 n=10 r=8..10\n")
                    elif cmd == "ZBRX OFF":
                        os.write(master, b"ZBRX OFF OK\n")
                    elif cmd == "ZBRX ON":
                        os.write(master, b"ZBRX ON OK\n")
                    elif cmd.startswith("ZBALTCAP "):
                        in_alt = True
                        blocked_alt.set()

        t = threading.Thread(target=dev, daemon=True)
        t.start()
        try:
            sniffer = za.SnifferThread(slave_name, 2405, mode="alt",
                                       trig_thr=45, batch_ms=500, blank_rx=True)
            sniffer.start()
            self.assertTrue(sniffer.ready.wait(2.0))
            self.assertIsNone(sniffer.error)
            self.assertTrue(blocked_alt.wait(2.0))

            # Pause interrupts the blocked ZBALTCAP and blanks RX.
            sniffer.pause(timeout=1.5)
            self.assertTrue(saw_interrupt.is_set())
            self.assertIn("ZBRX OFF", cmds)

            # Stop while paused must wake immediately rather than waiting 2s.
            t0 = time.monotonic()
            sniffer.stop()
            dt = time.monotonic() - t0
            self.assertFalse(sniffer.is_alive())
            self.assertLess(dt, 0.8)
            self.assertIn("ZBED 1", cmds)
        finally:
            stop_dev.set()
            os.close(master)
            os.close(slave)


if __name__ == "__main__":
    unittest.main()
