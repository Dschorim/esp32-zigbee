#!/usr/bin/env python3
"""Two-process RF-bridge tests for Zigbee 4.0 and Zigbee 3.0 fallback.

The bridge connects zigbee_active.py and zigbee_coord.py through two PTY
device mocks, moving transmitted PSDU frames between the processes in
memory so the full R23 commissioning / DLK / Security ZDO / ZCL 8 exchange
runs end to end without radio hardware.
"""

import os
import pty
import queue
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


def mac_frame_kind(psdu_without_fcs):
    mac = za.parse_mac_psdu(zc.append_fcs(psdu_without_fcs))
    typ = mac["type"]
    if typ == 0:
        return "beacon"
    if typ == 1:
        return "data"
    if typ == 2:
        return "ack"
    if typ == 3:
        body = mac["payload"]
        cid = body[0] if body else -1
        names = {
            0x01: "assoc-request", 0x02: "assoc-response",
            0x04: "data-request", 0x07: "beacon-request",
        }
        return "cmd:" + names.get(cid, f"0x{cid:02x}")
    return "other"


class Zigbee4FlowTest(unittest.TestCase):
    def run_bridge(self, joiner_args, coord_args, timeout=15, drop_pred=None):
        jm, js = pty.openpty()
        cm, cs = pty.openpty()
        jname = os.ttyname(js)
        cname = os.ttyname(cs)
        to_joiner = queue.Queue()
        to_coord = queue.Queue()
        stop = threading.Event()

        def handle_command(name, cmd, fd, outgoing):
            if not cmd:
                return
            if cmd.startswith("SYNC "):
                os.write(fd, (cmd + "\n").encode())
            elif cmd == "INFO":
                os.write(fd, b"C3SDR 6 burst 16380\n")
            elif cmd.startswith(("FREQ ", "GAIN ")):
                os.write(fd, b"OK\n")
            elif cmd == "ZBTX STOP":
                os.write(fd, b"ZBTX STOP OK\n")
            elif cmd.startswith("ZBKEY"):
                os.write(fd, (cmd + " OK\n").encode())
            elif cmd.startswith(("ZBTX BURST ", "ZBTX FRAME ")):
                parts = cmd.split()
                body = bytes.fromhex(parts[2])
                kind = mac_frame_kind(body)
                if kind != "ack":
                    psdu = zc.append_fcs(body).hex()
                    if kind == "beacon":
                        line = f"ZBFRAME fcs=ok type=beacon psdu={psdu}"
                    elif kind == "data":
                        line = f"ZBFRAME fcs=ok type=data psdu={psdu}"
                    else:
                        cname_kind = kind.split(":", 1)[1]
                        line = (f"ZBFRAME fcs=ok type=cmd "
                                f"cmd={cname_kind} psdu={psdu}")
                    if drop_pred is None or not drop_pred(name, body):
                        outgoing.put(line + "\n")
                if cmd.startswith("ZBTX BURST"):
                    os.write(fd, b"ZBTX BURST len=1 samples=1 amp=350 "
                                 b"mode=1029 pre=0\n")
                else:
                    os.write(fd, b"ZBTX FRAME len=1 samples=1 amp=350 "
                                 b"mode=1028 pre=0\n")
            elif cmd.startswith("ZBSNIFF "):
                # Give the peer process a chance to run before draining.
                time.sleep(0.01)
                lines = []
                while True:
                    try:
                        lines.append(to_coord.get_nowait() if name == "coord"
                                     else to_joiner.get_nowait())
                    except queue.Empty:
                        break
                out = "".join(lines) + "ZBSTAT snaps=1 good=1 bad=0\n"
                os.write(fd, out.encode())
            elif cmd.startswith("ZBED "):
                os.write(fd, b"ZBED ms=1 n=10 r=10..12\n")
            elif cmd in ("ZBRX OFF", "ZBRX ON"):
                os.write(fd, (cmd + " OK\n").encode())
            elif cmd.startswith("ZBALTCAP "):
                time.sleep(0.01)
                lines = []
                while True:
                    try:
                        lines.append(to_coord.get_nowait() if name == "coord"
                                     else to_joiner.get_nowait())
                    except queue.Empty:
                        break
                if lines:
                    out = "".join(lines) + "ZBALTCAP samples=24000 nseg=6\n"
                else:
                    out = "ERR no_trigger\n"
                os.write(fd, out.encode())

        def device_loop(name, master, incoming, outgoing):
            buf = b""
            while not stop.is_set():
                try:
                    ready, _, _ = select.select([master], [], [], 0.05)
                except (OSError, ValueError):
                    return
                if not ready:
                    continue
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
                    handle_command(name, cmd, master, outgoing)

        tj = threading.Thread(
            target=device_loop, args=("joiner", jm, to_joiner, to_coord),
            daemon=True)
        tc = threading.Thread(
            target=device_loop, args=("coord", cm, to_coord, to_joiner),
            daemon=True)
        tj.start()
        tc.start()
        jp = subprocess.Popen(
            [sys.executable, str(ROOT / "tools/zigbee_active.py"),
             "--port", jname] + joiner_args,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        cp = subprocess.Popen(
            [sys.executable, str(ROOT / "tools/zigbee_coord.py"),
             "--port", cname] + coord_args,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            jout, _ = jp.communicate(timeout=timeout)
            cout, _ = cp.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            jp.kill()
            cp.kill()
            jout, _ = jp.communicate()
            cout, _ = cp.communicate()
            self.fail(f"flow timed out\nJOINER:\n{jout[-4000:]}\n"
                      f"COORD:\n{cout[-4000:]}")
        finally:
            stop.set()
            for fd in (jm, js, cm, cs):
                try:
                    os.close(fd)
                except OSError:
                    pass
        return jp.returncode, cout, cp.returncode, jout

    @staticmethod
    def joiner_common(version, extra=()):
        return [
            "join", "--channel", "21", "--pan", "0x1a2b",
            "--dst", "0x0000", "--ext", "0x348d13fffe11496d",
            "--zigbee-version", version,
            "--assoc-rounds", "2", "--assoc-captures", "2",
            "--key-rounds", "20", "--key-captures", "2",
            "--poll-repeat", "1", "--announce-repeat", "1",
            "--announce-listen-captures", "1",
            "--post-rounds", "20", "--post-repeat", "1",
            "--post-tail-seconds", "1", "--tail-captures", "2",
            "--verify-captures", "2", "--verify-wait-ms", "0",
            "--post-gap-ms", "0",
            "--burst-gap-us", "0", "--burst-jitter-us", "0",
            *extra,
        ]

    @staticmethod
    def coord_common(version, extra=()):
        return [
            "--channel", "21", "--pan", "0x1a2b",
            "--ext", "0x00124b0000000001",
            "--joiner-ext", "0x348d13fffe11496d", "--join-short", "0x1234",
            "--zigbee-version", version, *extra,
            "--captures", "1", "--repeat", "1",
            "--tc-repeat", "1", "--confirm-repeat", "1",
            "--seconds", "15", "--max-joins", "1",
            "--complete-grace-seconds", "0",
            "--burst-gap-us", "0", "--burst-jitter-us", "0",
        ]

    def test_r23_auto_beacon_flow(self):
        jargs = self.joiner_common("auto", [
            "--beacon-probe", "--allow-anon-dlk",
            "--commissioning-rounds", "3",
        ])
        cargs = self.coord_common("auto", ["--allow-anon-dlk"])
        jrc, cout, crc, jout = self.run_bridge(jargs, cargs)
        self.assertEqual(jrc, 0, jout + "\n---\n" + cout)
        self.assertEqual(crc, 0, cout + "\n---\n" + jout)

        self.assertIn("beacon: R23 appendix tlvs=tlv70,tlv65 proto_ver=2",
                      jout)
        self.assertIn("nwk commissioning response: status=success "
                      "short_addr=0x1234", jout)
        self.assertIn("prekey: start-key-update tsn=", jout)
        self.assertIn("prekey: start-key-neg-rsp sent", jout)
        self.assertIn("prekey: verify-key sent", jout)
        self.assertIn("prekey: confirm-key status=0", jout)
        self.assertIn("transport key: type=1 "
                      "key=00112233445566778899aabbccddeeff", jout)
        self.assertIn("post: node-desc-req r23 tlvs=[71, 65]", jout)
        self.assertIn("post: active-ep-req tsn=", jout)
        self.assertIn("post: simple-desc-req tsn=", jout)
        self.assertIn("post: zcl cluster=0x0000", jout)
        self.assertIn("post: retrieve-auth-token-rsp sent", jout)
        self.assertIn("post: challenge-rsp sent", jout)
        self.assertIn("post: get-auth-level-rsp sent", jout)
        self.assertIn("post: get-config-rsp sent", jout)
        self.assertIn(
            "r23: mode=auto nwk_commissioning=1 relay=1 dlk=1 "
            "node_desc_rsp=1 confirmed=1 zcl8=1 auth_token=1 challenge=1 "
            "security_clusters=4", jout)
        self.assertIn("join: complete", jout)

        self.assertIn("peer: beacon sent r23=1", cout)
        self.assertIn("peer: nwk-commissioning-request from "
                      "348d13fffe11496d comm_type=0 cap=0xc0 tlvs=[71, 65]",
                      cout)
        self.assertIn("peer: start-key-update sent tsn=", cout)
        self.assertIn("peer: relayed APS cmd=0x12 "
                      "eui64=348d13fffe11496d", cout)
        self.assertIn("peer: confirm-key sent status=0 "
                      "(pre-NWK-key DLK)", cout)
        self.assertIn("peer: node-desc-rsp r23 tlvs=[0, 71] "
                      "frag_supported=1", cout)
        self.assertIn("peer: node-desc-rsp tsn=", cout)
        self.assertIn("dlen=32 stack_rev=23 ok=True", cout)
        self.assertIn("peer: active-ep-rsp tsn=", cout)
        self.assertIn("endpoints=[1] ok=True", cout)
        self.assertIn("peer: simple-desc-rsp tsn=", cout)
        self.assertIn("ep=1 profile=0x0104 device=0x0100 "
                      "clusters=['0x0', '0x3', '0x6'] ok=True", cout)
        self.assertIn("peer: zcl read-attr-rsp cluster=0x0000 "
                      "zcl_version=8 ok=True", cout)
        self.assertIn("peer: auth-token-rsp tsn=", cout)
        self.assertIn("token=5a6967426565416c6c69616e63653138 ok=True",
                      cout)
        self.assertIn("peer: challenge-rsp tsn=", cout)
        self.assertIn("peer: get-auth-level-rsp tsn=", cout)
        self.assertIn("peer: get-config-rsp tsn=", cout)
        self.assertIn("peer: done joins=1 node_desc_rsp=1 tc_link=0 "
                      "confirm_sent=1 complete=1", cout)
        self.assertIn(
            "peer: r23 done commissioned=1 dlk=1 transport_key=1 "
            "interview=1 auth_token=1 challenge=1 get_auth=1 get_config=1",
            cout)

    def test_r23_joiner_falls_back_to_z3_coordinator(self):
        jargs = self.joiner_common("4.0", ["--commissioning-rounds", "2"])
        cargs = self.coord_common("3.0")
        jrc, cout, crc, jout = self.run_bridge(jargs, cargs)
        self.assertEqual(jrc, 0, jout + "\n---\n" + cout)
        self.assertEqual(crc, 0, cout + "\n---\n" + jout)

        self.assertIn("join: trying R23 NWK Commissioning Request", jout)
        self.assertIn("nwk commissioning round 0: no response", jout)
        self.assertIn("join: NWK commissioning unsuccessful; "
                      "falling back to MAC association", jout)
        self.assertIn("association response: status=success "
                      "short_addr=0x1234", jout)
        self.assertIn("post: node-desc-rsp sent", jout)
        self.assertIn("post: request-key sent", jout)
        self.assertIn("post: tc-link-key type=4 "
                      "key=0f1e2d3c4b5a69788796a5b4c3d2e1f0", jout)
        self.assertIn("post: confirm-key status=0 type=4", jout)
        self.assertIn("post-join: node_desc_rsp=1 "
                      "tc_link_key=0f1e2d3c4b5a69788796a5b4c3d2e1f0 "
                      "confirmed=1", jout)
        self.assertIn(
            "r23: mode=4.0 nwk_commissioning=0 relay=0 dlk=0 "
            "node_desc_rsp=1 confirmed=1 zcl8=0 auth_token=0 challenge=0 "
            "security_clusters=0", jout)
        self.assertIn("join: complete", jout)

        self.assertIn("peer: assoc-request from 348d13fffe11496d", cout)
        self.assertIn("peer: assoc-response -> 348d13fffe11496d "
                      "short=0x1234", cout)
        self.assertIn("peer: transport-key sent key="
                      "00112233445566778899aabbccddeeff", cout)
        self.assertIn("peer: node-desc-rsp tsn=", cout)
        self.assertIn("dlen=13 stack_rev=23 ok=True", cout)
        self.assertIn("peer: request-key type=0x04", cout)
        self.assertIn("peer: tc-link-key sent key="
                      "0f1e2d3c4b5a69788796a5b4c3d2e1f0", cout)
        self.assertIn("peer: verify-key type=0x04", cout)
        self.assertIn("peer: confirm-key sent status=0", cout)
        self.assertIn("peer: done joins=1 node_desc_rsp=1 tc_link=1 "
                      "confirm_sent=1 complete=1", cout)

    def test_r23_dlk_and_interview_retries(self):
        raw_ic = bytes.fromhex("83fed3407a939723a5c639b26916d505")
        ic = (raw_ic + zc.install_code_crc16(raw_ic).to_bytes(2, "little")).hex()
        dropped = {"neg_rsp": 0, "active_ep_rsp": 0}

        def drop_first_neg_and_interview(sender, body):
            # Drop the joiner's first 0x8040 (start-key-neg-rsp) so the
            # coordinator retries 0x0040 and exercises SPEKE keypair caching,
            # and drop the joiner's first 0x8005 (active-ep-rsp) so the
            # coordinator retries 0x0005.
            if sender != "joiner":
                return False
            psdu_hex = zc.append_fcs(body).hex()
            try:
                info = za.decrypt_nwk_aps_psdu(psdu_hex, None, None, 5)
                if (info.get("aps", {}).get("cluster_id") == 0x8040 and
                        dropped["neg_rsp"] == 0):
                    dropped["neg_rsp"] += 1
                    return True
            except (ValueError, IndexError):
                pass
            if dropped["neg_rsp"] >= 1 and dropped["active_ep_rsp"] == 0:
                net_key = bytes.fromhex("00112233445566778899aabbccddeeff")
                try:
                    info = za.decrypt_nwk_aps_psdu(psdu_hex, net_key, None, 5)
                    if info.get("aps", {}).get("cluster_id") == 0x8005:
                        dropped["active_ep_rsp"] += 1
                        return True
                except (ValueError, IndexError):
                    pass
            return False

        jargs = self.joiner_common("4.0", [
            "--install-code", ic,
            "--commissioning-rounds", "3",
            "--key-rounds", "40",
        ])
        cargs = self.coord_common("4.0", [
            "--install-code", ic,
            "--rx-mode", "alt",
            "--request-retry-seconds", "0.08",
        ])
        jrc, cout, crc, jout = self.run_bridge(
            jargs, cargs, drop_pred=drop_first_neg_and_interview)
        self.assertEqual(jrc, 0, jout + "\n---\n" + cout)
        self.assertEqual(crc, 0, cout + "\n---\n" + jout)
        self.assertEqual(dropped["neg_rsp"], 1)
        self.assertEqual(dropped["active_ep_rsp"], 1)
        self.assertIn("peer: retry start-key-neg-req", cout)
        self.assertIn("peer: retry active-ep-req", cout)
        self.assertIn("peer: r23 done commissioned=1 dlk=1 transport_key=1 "
                      "interview=1 auth_token=1 challenge=1 get_auth=1 "
                      "get_config=1", cout)


if __name__ == "__main__":
    unittest.main()
