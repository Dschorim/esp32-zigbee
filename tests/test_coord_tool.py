#!/usr/bin/env python3
"""Tests for tools/zigbee_coord.py (frame builders and PTY mock flow)."""

import os
import pty
import subprocess
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import zigbee_active as za  # noqa: E402
import zigbee_coord as zco  # noqa: E402
import zigbee_crypto as zc  # noqa: E402


class CoordToolTest(unittest.TestCase):
    def test_builders(self):
        rsp = zco.build_assoc_response(
            0x30, 0x1A2B, 0x348D13FFFE11496D, 0x00124B0000000001, 0x1234, 0
        )
        mac = za.parse_mac_psdu(zc.append_fcs(rsp))
        self.assertEqual(mac["type"], 3)
        self.assertEqual(mac["seq"], 0x30)
        self.assertEqual(mac["payload"], b"\x02\x34\x12\x00")

        net_key = bytes.fromhex("00112233445566778899aabbccddeeff")
        link_key = bytes.fromhex(zc.DEFAULT_TC_LINK_KEY.hex())
        tk = zco.build_transport_key_frame(
            0x1A2B, 0x1234, 0x0000, net_key, 0,
            0x348D13FFFE11496D, 0x00124B0000000001, link_key,
            0x1000, 0x40, 0x80, 0x20,
        )
        # MAC header 9, NWK header 8, then APS secured command.
        aps = tk[17:]
        plain, _ = zc.aps_decrypt(
            link_key, aps, 2, aps[0], 5, 0x00124B0000000001
        )
        self.assertEqual(plain[:2], b"\x05\x01")
        self.assertEqual(plain[2:18], net_key)

        resp = zco.build_nwk_secured_aps(
            0x1A2B, 0x1234, 0x0000, net_key, 0, 0x1000,
            0x00124B0000000001, 0x8002, b"\x00", 0x41, 0x81, 0x21,
        )
        nwk = resp[9:]
        plain, _ = zc.nwk_decrypt(net_key, nwk, 8, 5, None)
        self.assertEqual(plain[:8], b"\x00\x00\x02\x80\x00\x00\x00\x41")

    def test_mock_flow(self):
        sent = []
        net_key = bytes.fromhex("00112233445566778899aabbccddeeff")
        link_key = bytes.fromhex(zc.DEFAULT_TC_LINK_KEY.hex())
        new_link_key = bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        ext = 0x348D13FFFE11496D
        coord_ext = 0x00124B0000000001
        pan = 0x1A2B
        join_short = 0x1234
        coord_short = 0x0000

        assoc_req = bytes.fromhex(
            za.build_assoc_request(0x10, pan, coord_short, ext, 0xC0)
        )
        assoc_line = (
            "ZBFRAME fcs=ok len=19 lqi=200 start=100 end=3300 type=cmd "
            "cmd=assoc-request seq=16 ackreq=1 pan=0x1a2b dst=0x0000 "
            f"src={ext:016x} psdu={zc.append_fcs(assoc_req).hex()}\n"
        )
        data_req = bytes.fromhex(
            za.build_data_request(0x70, pan, coord_short, join_short)
        )
        data_line = (
            "ZBFRAME fcs=ok len=12 lqi=200 start=100 end=2500 type=cmd "
            "cmd=data-request seq=112 ackreq=1 pan=0x1a2b dst=0x0000 "
            "src=0x1234 psdu=" + zc.append_fcs(data_req).hex() + "\n"
        )
        ann = za.build_device_announce(
            join_short, ext, 0xC0, pan, net_key, 0, 1, 0x80, 0x80, 0x80
        )
        ann_line = (
            "ZBFRAME fcs=ok len=57 lqi=255 start=0 end=7692 type=data "
            "seq=128 pan=0x1a2b dst=0xffff src=0x1234 plen=45 nwk=data "
            "dec=1 aps=data dep=0 cluster=0x0013 profile=0x0000 sep=0 "
            "aseq=128 apslen=12 psdu=" + zc.append_fcs(ann).hex() + "\n"
        )
        node_desc = za.build_node_descriptor(logical_type=2, stack_rev=23)
        nd_rsp = za.build_nwk_secured_aps_data(
            pan, coord_short, join_short, net_key, 0, 0x2001, ext, 0x8002,
            za.build_node_desc_response_payload(0x31, 0, join_short, node_desc),
            0x43, 0x82, 0x82,
        )
        nd_rsp_line = (
            "ZBFRAME fcs=ok len=60 type=data psdu=" +
            zc.append_fcs(nd_rsp).hex() + "\n"
        )
        req_key = za.build_nwk_secured_aps_command(
            pan, coord_short, join_short, net_key, link_key, 0, 0x2002, ext,
            za.build_request_key_payload(0x04), 0x44, 0x83, 0x83,
            aps_security=True, aps_key_id=0, aps_frame_counter=0x2000,
        )
        req_key_line = (
            "ZBFRAME fcs=ok len=70 type=data psdu=" +
            zc.append_fcs(req_key).hex() + "\n"
        )
        verify_key = za.build_nwk_secured_aps_command(
            pan, coord_short, join_short, net_key, link_key, 0, 0x2003, ext,
            za.build_verify_key_payload(0x04, ext, new_link_key),
            0x45, 0x84, 0x84, aps_security=False,
        )
        verify_line = (
            "ZBFRAME fcs=ok len=70 type=data psdu=" +
            zc.append_fcs(verify_key).hex() + "\n"
        )

        master, slave = pty.openpty()
        slave_name = os.ttyname(slave)
        stop = threading.Event()
        state = {"sniffs": 0}
        frames = [assoc_line, data_line, ann_line, nd_rsp_line,
                  req_key_line, verify_line]

        def handler(cmd):
            if cmd.startswith("SYNC "):
                return cmd + "\n"
            if cmd == "INFO":
                return "C3SDR 6 burst 16380\n"
            if cmd.startswith("FREQ ") or cmd.startswith("GAIN "):
                return "OK\n"
            if cmd == "ZBTX STOP":
                return "ZBTX STOP OK\n"
            if cmd.startswith("ZBKEY"):
                return cmd + " OK\n"
            if cmd.startswith("ZBTX FRAME "):
                sent.append(cmd.split()[2])
                return "ZBTX FRAME len=1 samples=1 amp=350 mode=1029 pre=0\n"
            if cmd.startswith("ZBTX BURST "):
                sent.append(cmd.split()[2])
                return "ZBTX BURST len=1 samples=1 amp=350 mode=5125 copies=1\n"
            if cmd.startswith("ZBSNIFF "):
                state["sniffs"] += 1
                idx = state["sniffs"] - 1
                reply = frames[idx] if idx < len(frames) else ""
                return reply + "ZBSTAT snaps=1 good=1 bad=0\n"
            return ""

        def device():
            buf = b""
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
                    reply = handler(line.decode(errors="replace").strip())
                    if reply:
                        os.write(master, reply.encode())

        thread = threading.Thread(target=device, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "zigbee_coord.py"),
                 "--port", slave_name, "--channel", "20", "--pan", "0x1a2b",
                 "--ext", f"0x{coord_ext:016x}", "--joiner-ext", f"0x{ext:016x}",
                 "--join-short", "0x1234", "--captures", "1", "--repeat", "1",
                 "--seconds", "5", "--max-joins", "1",
                 "--complete-grace-seconds", "0"],
                capture_output=True, text=True, timeout=10,
            )
        finally:
            stop.set()
            os.close(master)
            os.close(slave)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("assoc-request", result.stdout)
        self.assertIn("transport-key sent", result.stdout)
        self.assertIn("Device Announce decrypted: tsn=1 addr=0x1234 "
                      f"ext={ext:016x} cap=0xc0 len=57", result.stdout)
        self.assertIn("peer: node-desc-req -> 0x1234", result.stdout)
        self.assertIn("peer: node-desc-rsp tsn=49 status=0 "
                      "addr=0x1234 dlen=13 stack_rev=23 ok=True", result.stdout)
        self.assertIn("peer: request-key type=0x04", result.stdout)
        self.assertIn("peer: tc-link-key sent key=" + new_link_key.hex(),
                      result.stdout)
        self.assertIn("peer: verify-key type=0x04", result.stdout)
        self.assertIn("ok=True", result.stdout)
        self.assertIn("peer: confirm-key sent status=0", result.stdout)
        self.assertIn("node_desc_rsp=1 tc_link=1 confirm_sent=1 complete=1",
                      result.stdout)
        self.assertEqual(len(sent), 7)
        self.assertEqual(sent[0], "020010")
        rsp = za.parse_mac_psdu(zc.append_fcs(bytes.fromhex(sent[1])))
        self.assertEqual(rsp["payload"], b"\x02\x34\x12\x00")
        self.assertEqual(sent[2], "020070")
        self.assertTrue(sent[3].startswith("6188"))
        # Transport key decrypts with the default TC link key.
        tk = bytes.fromhex(sent[3])
        aps = tk[17:]
        plain, _ = zc.aps_decrypt(link_key, aps, 2, aps[0], 5, coord_ext)
        self.assertEqual(plain[:2], b"\x05\x01")
        self.assertEqual(plain[2:18], net_key)

        # Node Descriptor Request is NWK-secured with the network key.
        req = bytes.fromhex(sent[4])
        self.assertTrue(req.startswith(b"\x61\x88"))
        info = za.decrypt_nwk_aps_psdu(zc.append_fcs(req).hex(),
                                       net_key, link_key)
        self.assertEqual(info["aps"]["type"], 0)
        self.assertEqual(info["aps"]["cluster_id"], 0x0002)
        self.assertEqual(info["plain"], b"\x31\x34\x12")

        # TC link key update uses APS key-load (key id 3, derived from the
        # old link key) and carries the new link key (type 0x04).
        upd = bytes.fromhex(sent[5])
        self.assertTrue(upd.startswith(b"\x61\x88"))
        info = za.decrypt_nwk_aps_psdu(zc.append_fcs(upd).hex(),
                                       net_key, link_key)
        self.assertEqual(info["aps"]["type"], 1)
        self.assertEqual(info["aps_aux"]["key_id"], 3)
        cmd = za.parse_aps_command_payload(info["plain"])
        self.assertEqual(cmd["cmd"], "transport-key")
        self.assertEqual(cmd["key_type"], 0x04)
        self.assertEqual(cmd["key"], new_link_key)
        self.assertEqual(cmd["dst_ext"], ext)
        self.assertEqual(cmd["src_ext"], coord_ext)

        # Confirm Key uses APS encryption with the new link key (key id 0).
        conf = bytes.fromhex(sent[6])
        self.assertTrue(conf.startswith(b"\x61\x88"))
        info = za.decrypt_nwk_aps_psdu(zc.append_fcs(conf).hex(),
                                       net_key, new_link_key)
        self.assertEqual(info["aps"]["type"], 1)
        self.assertEqual(info["aps_aux"]["key_id"], 0)
        cmd = za.parse_aps_command_payload(info["plain"])
        self.assertEqual(cmd["cmd"], "confirm-key")
        self.assertEqual(cmd["status"], 0)
        self.assertEqual(cmd["key_type"], 0x04)
        self.assertEqual(cmd["dest_ext"], ext)


if __name__ == "__main__":
    unittest.main()
