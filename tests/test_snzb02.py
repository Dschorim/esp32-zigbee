#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit and PTY mock tests for SONOFF SNZB-02 Z2M/HA sensor emulation."""

import json
import os
import pty
import random
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import zigbee_active as za  # noqa: E402
import zigbee_crypto as zc  # noqa: E402
import zigbee_snzb02 as snzb  # noqa: E402


class SNZB02UnitTest(unittest.TestCase):
    def test_zcl_and_zdo_codecs(self):
        # APS Data ACK (fc=0x02) swaps endpoints and echoes cluster/profile/counter.
        aps_in = {
            "type": 0,
            "dst_ep": 1,
            "src_ep": 1,
            "cluster_id": 0x0402,
            "profile_id": 0x0104,
            "counter": 0x3A,
            "ack_req": True,
        }
        ack_data = zc.build_aps_ack_frame(aps_in)
        self.assertEqual(ack_data, bytes.fromhex("020102040401013a"))
        parsed_ack = za.parse_aps_header(ack_data)
        self.assertEqual(parsed_ack["type"], 2)
        self.assertEqual(parsed_ack["counter"], 0x3A)

        # APS Command ACK (fc=0x12) echoes only counter.
        ack_cmd = zc.build_aps_ack_frame({"type": 1, "counter": 0x77})
        self.assertEqual(ack_cmd, bytes([0x12, 0x77]))

        # ZDO Bind_req / Bind_rsp and Power_Desc_rsp.
        bind_req = (
            bytes([0x22]) +
            (0x348D13FFFE226199).to_bytes(8, "little") +
            bytes([0x01]) +
            (0x0402).to_bytes(2, "little") +
            bytes([0x03]) +
            (0x00124B0018ED1234).to_bytes(8, "little") +
            bytes([0x01])
        )
        b_parsed = zc.parse_bind_req_payload(bind_req)
        self.assertEqual(b_parsed["tsn"], 0x22)
        self.assertEqual(b_parsed["cluster_id"], 0x0402)
        self.assertEqual(b_parsed["dst_ep"], 1)
        self.assertEqual(zc.build_bind_rsp_payload(0x22), bytes([0x22, 0x00]))

        pdesc = zc.build_power_desc_rsp_payload(0x09, 0x2A6C, 0xC121)
        self.assertEqual(pdesc, bytes.fromhex("09006c2a21c1"))

        # ZCL Configure Reporting request + single-status SUCCESS response.
        cfg_payload = (
            bytes([0x00]) + (0x0000).to_bytes(2, "little") +
            bytes([zc.ZCL_TYPE_INT16]) +
            (5).to_bytes(2, "little") +
            (1800).to_bytes(2, "little") +
            (20).to_bytes(2, "little", signed=True)
        )
        cfgs = zc.parse_zcl_config_report_req(cfg_payload)
        self.assertEqual(len(cfgs), 1)
        self.assertEqual(cfgs[0]["attr_id"], 0x0000)
        self.assertEqual(cfgs[0]["min_interval"], 5)
        self.assertEqual(cfgs[0]["max_interval"], 1800)
        self.assertEqual(cfgs[0]["reportable_change"], 20)
        cfg_rsp = zc.parse_zcl_frame(zc.build_zcl_config_report_rsp(0x14))
        self.assertEqual(cfg_rsp["cmd_id"], zc.ZCL_CMD_CONFIG_REPORT_RSP)
        self.assertEqual(cfg_rsp["payload"], b"\x00")

        # ZCL Report Attributes including negative int16 temperature.
        _, neg_raw = snzb.SensorCurveModel.encode_temp_centi(-5.25)
        rep_frame = zc.build_zcl_report_attr(
            0x05, [(0x0000, zc.ZCL_TYPE_INT16, neg_raw)])
        rep_zcl = zc.parse_zcl_frame(rep_frame)
        self.assertEqual(rep_zcl["cmd_id"], zc.ZCL_CMD_REPORT_ATTR)
        recs = zc.parse_zcl_report_attr(rep_zcl["payload"])
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["value"], -525)

    def test_static_battery_and_smooth_curves(self):
        for seed in range(25):
            b = snzb.pick_static_battery(rng=random.Random(seed))
            self.assertGreaterEqual(b["battery_pct"], 72)
            self.assertLessEqual(b["battery_pct"], 98)
            self.assertEqual(b["battery_raw"], b["battery_pct"] * 2)
            self.assertIn(b["voltage_mv"], (2900, 3000, 3100))
            self.assertEqual(b["voltage_raw"] * 100, b["voltage_mv"])

        curve = snzb.SensorCurveModel(
            temp_center=22.0, temp_swing=2.0,
            hum_center=50.0, hum_drift=0.0,
            period_sec=240.0, phase_rad=0.0,
        )
        samples = [curve.sample(t * 5.0) for t in range(49)]
        temps = [s[0] for s in samples]
        hums = [s[1] for s in samples]
        self.assertGreater(max(temps) - min(temps), 2.5)
        self.assertGreater(max(hums) - min(hums), 6.0)
        # Smoothness: 5-second step changes stay gentle (< 0.5 C, < 1.5 %RH).
        for i in range(1, len(samples)):
            self.assertLess(abs(temps[i] - temps[i - 1]), 0.5)
            self.assertLess(abs(hums[i] - hums[i - 1]), 1.5)
        # Psychrometric anti-correlation when hum_drift=0: peak temp -> min RH.
        self.assertEqual(temps.index(max(temps)), hums.index(min(hums)))

    def test_snzb02_zcl_handlers(self):
        clock = [0.0]
        curve = snzb.SensorCurveModel(
            temp_center=23.4, temp_swing=0.0, hum_center=46.8, hum_drift=0.0)
        batt = snzb.pick_static_battery(battery_pct=86, voltage_mv=3000)
        dev = snzb.SNZB02Device(curve, batt, clock_fn=lambda: clock[0])
        dev_state = {}

        # Read Basic attributes expected by Zigbee2MQTT interview.
        read_basic = zc.build_zcl_frame(
            zc.ZCL_CMD_READ_ATTR, 0x01,
            b"\x04\x00\x05\x00\x07\x00\x00\x40",
        )
        rsp_basic = zc.parse_zcl_frame(
            dev.handle_zcl(zc.ZCL_CLUSTER_BASIC, read_basic, dev_state))
        attrs = {
            r["attr_id"]: r["value"]
            for r in zc.parse_zcl_read_attr_rsp(rsp_basic["payload"])
        }
        self.assertEqual(attrs[0x0004], "eWeLink")
        self.assertEqual(attrs[0x0005], "TH01")
        self.assertEqual(attrs[0x0007], zc.ZCL_POWER_SOURCE_BATTERY)
        self.assertEqual(attrs[0x4000], "1.0.5")

        # Read PowerCfg, Temperature, Humidity.
        read_pwr = zc.build_zcl_frame(
            zc.ZCL_CMD_READ_ATTR, 0x02, b"\x20\x00\x21\x00")
        pwr_attrs = {
            r["attr_id"]: r["value"]
            for r in zc.parse_zcl_read_attr_rsp(
                zc.parse_zcl_frame(
                    dev.handle_zcl(zc.ZCL_CLUSTER_POWER_CFG, read_pwr, dev_state)
                )["payload"])
        }
        self.assertEqual(pwr_attrs[0x0020], 30)
        self.assertEqual(pwr_attrs[0x0021], 172)

        read_val = zc.build_zcl_frame(zc.ZCL_CMD_READ_ATTR, 0x03, b"\x00\x00")
        t_rec = zc.parse_zcl_read_attr_rsp(
            zc.parse_zcl_frame(
                dev.handle_zcl(zc.ZCL_CLUSTER_TEMP_MEASUREMENT, read_val, dev_state)
            )["payload"])[0]
        h_rec = zc.parse_zcl_read_attr_rsp(
            zc.parse_zcl_frame(
                dev.handle_zcl(zc.ZCL_CLUSTER_REL_HUMIDITY, read_val, dev_state)
            )["payload"])[0]
        self.assertEqual(t_rec["value"], 2340)
        self.assertEqual(h_rec["value"], 4680)

        # Incoming Default Response (direction=1 or cmd=0x0B) must not reply.
        dflt = zc.build_zcl_default_rsp(0x09, zc.ZCL_CMD_REPORT_ATTR, 0x00)
        self.assertIsNone(
            dev.handle_zcl(zc.ZCL_CLUSTER_TEMP_MEASUREMENT, dflt, dev_state))


class SNZB02MockIntegrationTest(unittest.TestCase):
    def _run_snzb02_cli(self, cli_args, joiner_handler):
        master, slave = pty.openpty()
        slave_name = os.ttyname(slave)
        stop = threading.Event()

        def device_loop():
            buf = b""
            state = {}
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
                    reply = joiner_handler(cmd, state)
                    if reply:
                        os.write(master, reply.encode())

        t = threading.Thread(target=device_loop, daemon=True)
        t.start()
        try:
            return subprocess.run(
                [sys.executable, str(ROOT / "tools" / "zigbee_snzb02.py"),
                 "--port", slave_name] + cli_args,
                capture_output=True, text=True, timeout=15,
            )
        finally:
            stop.set()
            os.close(master)
            os.close(slave)

    def test_full_z2m_interview_configure_reports_and_session_resume(self):
        pan = 0x4321
        parent = 0x1200
        router_ext = 0x00124B0001020304
        tc_ext = 0x00124B0099887766
        ext = 0x348D13FFFE778899
        short_addr = 0x3B4C
        net_key = bytes.fromhex("112233445566778899aabbccddeeff00")
        old_link = zc.DEFAULT_TC_LINK_KEY
        new_link = bytes.fromhex("cafebabefeedface0123456789abcdef")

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

        tk_payload = (
            bytes([0x05, 0x01]) + net_key + bytes([0x00]) +
            ext.to_bytes(8, "little") + tc_ext.to_bytes(8, "little")
        )
        aps_tk = zc.aps_encrypt(
            old_link, bytes([0x21, 0x03]), tk_payload, 5, 2, True, 0,
            0x00002001, tc_ext,
        )
        mac_tk = (
            bytes([0x71, 0x88, 0x49]) + pan.to_bytes(2, "little") +
            short_addr.to_bytes(2, "little") + parent.to_bytes(2, "little") +
            bytes([0x08, 0x00]) + short_addr.to_bytes(2, "little") +
            parent.to_bytes(2, "little") + bytes([0x01, 0x45]) + aps_tk
        )
        tk_line = (
            "ZBFRAME fcs=ok len=73 lqi=230 start=0 end=10069 type=data "
            f"seq=73 ackreq=1 pending=1 pan=0x{pan:04x} dst=0x{short_addr:04x} "
            f"src=0x{parent:04x} nwk=data nsrc=0x{parent:04x} aps=cmd "
            f"apssec=1 apsdec=1 acmdname=transport-key tkeytype=1 "
            f"tkey={net_key.hex()} tseq=0 tdst={ext:016x} tsrc={tc_ext:016x} "
            f"psdu={zc.append_fcs(mac_tk).hex()}\n"
        )

        seq_box = {"mac": 0x50, "nwk": 0x20, "fc": 0x1000, "aps": 0x30}

        def build_routed_line(aps_frame):
            ms = seq_box["mac"]
            ns = seq_box["nwk"]
            fc = seq_box["fc"]
            seq_box["mac"] = (ms + 1) & 0xFF
            seq_box["nwk"] = (ns + 1) & 0xFF
            seq_box["fc"] += 1
            nwk_hdr = (
                (0x0248).to_bytes(2, "little") +
                short_addr.to_bytes(2, "little") +
                (0x0000).to_bytes(2, "little") +
                bytes([0x1C, ns])
            )
            nwk = zc.nwk_encrypt(net_key, nwk_hdr, aps_frame, 5, 0, fc, router_ext)
            mac = (
                bytes([0x71, 0x88, ms]) + pan.to_bytes(2, "little") +
                short_addr.to_bytes(2, "little") + parent.to_bytes(2, "little")
            )
            full = zc.append_fcs(mac + nwk)
            return (
                f"ZBFRAME fcs=ok len={len(full)} type=data "
                f"dst=0x{short_addr:04x} decfail=1 psdu={full.hex()}\n"
            )

        def build_aps_req(cluster, payload, dst_ep=0, src_ep=0, profile=0x0000):
            cnt = seq_box["aps"]
            seq_box["aps"] = (cnt + 1) & 0xFF
            # fc=0x40 sets ack_req=True (matching zigbee-herdsman unicasts).
            return (
                bytes([0x40, dst_ep & 0xFF]) +
                (cluster & 0xFFFF).to_bytes(2, "little") +
                (profile & 0xFFFF).to_bytes(2, "little") +
                bytes([src_ep & 0xFF, cnt]) +
                payload
            )

        # Prepare Z2M interview + SNZB-02 configure() frames.
        node_req_line = build_routed_line(
            build_aps_req(0x0002, za.build_node_desc_request_payload(0x0A, short_addr)))
        power_req_line = build_routed_line(
            build_aps_req(0x0003, bytes([0x0B]) + short_addr.to_bytes(2, "little")))
        active_ep_line = build_routed_line(
            build_aps_req(0x0005, bytes([0x0C]) + short_addr.to_bytes(2, "little")))
        simple_desc_line = build_routed_line(
            build_aps_req(0x0004, bytes([0x0D]) + short_addr.to_bytes(2, "little") + bytes([1])))
        basic_read_line = build_routed_line(
            build_aps_req(
                zc.ZCL_CLUSTER_BASIC,
                zc.build_zcl_frame(zc.ZCL_CMD_READ_ATTR, 0x21,
                                   b"\x04\x00\x05\x00\x07\x00"),
                dst_ep=1, src_ep=1, profile=0x0104,
            ))

        def make_bind_line(tsn, cluster_id):
            payload = (
                bytes([tsn]) + ext.to_bytes(8, "little") + bytes([1]) +
                cluster_id.to_bytes(2, "little") + bytes([0x03]) +
                tc_ext.to_bytes(8, "little") + bytes([1])
            )
            return build_routed_line(build_aps_req(0x0021, payload))

        bind_lines = [
            make_bind_line(0x31, zc.ZCL_CLUSTER_TEMP_MEASUREMENT),
            make_bind_line(0x32, zc.ZCL_CLUSTER_REL_HUMIDITY),
            make_bind_line(0x33, zc.ZCL_CLUSTER_POWER_CFG),
        ]

        cfg_temp_line = build_routed_line(build_aps_req(
            zc.ZCL_CLUSTER_TEMP_MEASUREMENT,
            zc.build_zcl_frame(
                zc.ZCL_CMD_CONFIG_REPORT, 0x41,
                b"\x00\x00\x00\x29" + (5).to_bytes(2, "little") +
                (1800).to_bytes(2, "little") + (20).to_bytes(2, "little"),
            ),
            dst_ep=1, src_ep=1, profile=0x0104,
        ))
        cfg_hum_line = build_routed_line(build_aps_req(
            zc.ZCL_CLUSTER_REL_HUMIDITY,
            zc.build_zcl_frame(
                zc.ZCL_CMD_CONFIG_REPORT, 0x42,
                b"\x00\x00\x00\x21" + (5).to_bytes(2, "little") +
                (1800).to_bytes(2, "little") + (100).to_bytes(2, "little"),
            ),
            dst_ep=1, src_ep=1, profile=0x0104,
        ))
        cfg_pwr_line = build_routed_line(build_aps_req(
            zc.ZCL_CLUSTER_POWER_CFG,
            zc.build_zcl_frame(
                zc.ZCL_CMD_CONFIG_REPORT, 0x43,
                b"\x00\x20\x00\x20" + (3600).to_bytes(2, "little") +
                (7200).to_bytes(2, "little") + b"\x01" +
                b"\x00\x21\x00\x20" + (3600).to_bytes(2, "little") +
                (7200).to_bytes(2, "little") + b"\x02",
            ),
            dst_ep=1, src_ep=1, profile=0x0104,
        ))

        tc_link_payload = (
            bytes([0x05, 0x04]) + new_link +
            ext.to_bytes(8, "little") + tc_ext.to_bytes(8, "little")
        )
        tc_link_line = build_routed_line(zc.aps_encrypt(
            old_link, bytes([0x21, 0x11]), tc_link_payload, 5, 2, False, 0,
            0x00001001, tc_ext,
        ))
        confirm_line = build_routed_line(zc.aps_encrypt(
            new_link, bytes([0x21, 0x12]),
            za.build_confirm_key_payload(0x00, 0x04, ext), 5, 0, False, 0,
            0x00001002, tc_ext,
        ))

        interview_queue = [
            power_req_line,
            active_ep_line,
            simple_desc_line,
            basic_read_line,
            *bind_lines,
            cfg_temp_line,
            cfg_hum_line,
            cfg_pwr_line,
        ]

        tx_frames = []
        stage = {"pending": [], "announced": False}
        stage_lock = threading.Lock()

        smaster, sslave = pty.openpty()
        sslave_name = os.ttyname(sslave)
        sstop = threading.Event()

        def sniffer_loop():
            buf = b""
            while not sstop.is_set():
                try:
                    data = os.read(smaster, 4096)
                except OSError:
                    return
                if not data:
                    return
                buf += data
                while b"\n" in buf:
                    line, _, buf = buf.partition(b"\n")
                    cmd = line.decode(errors="replace").strip()
                    if not cmd:
                        continue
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
                    elif cmd in ("ZBRX OFF", "ZBRX ON"):
                        reply = cmd + " OK\n"
                    elif cmd.startswith("ZBALTCAP "):
                        with stage_lock:
                            out = "".join(stage["pending"])
                            stage["pending"].clear()
                        reply = (out + "ZBALTCAP samples=24000 nseg=6\n"
                                 if out else "ERR no_trigger\n")
                    else:
                        reply = ""
                    if reply:
                        os.write(smaster, reply.encode())

        sthread = threading.Thread(target=sniffer_loop, daemon=True)
        sthread.start()

        def joiner_handler(cmd, _state):
            if cmd.startswith("SYNC "):
                return cmd + "\n"
            if cmd == "INFO":
                return "C3SDR 6 burst 16380\n"
            if cmd.startswith(("FREQ ", "GAIN ")):
                return "OK\n"
            if cmd == "ZBTX STOP":
                return "ZBTX STOP OK\n"
            if cmd.startswith("ZBKEY"):
                parts = cmd.split()
                return parts[0] + " " + (parts[1] if len(parts) > 1 else "") + " OK\n"
            if cmd.startswith("ZBTXRX "):
                tx_frames.append(cmd.split()[1])
                return (
                    tk_line +
                    "ZBTXRX len=12 freq=2405 frames=1 max_hdr_len=73 ovf=0 stop=1\n"
                )
            if cmd.startswith("ZBTXZBACK "):
                parts = cmd.split()
                hex_psdu = parts[1]
                tx_frames.append(hex_psdu)
                raw = bytes.fromhex(hex_psdu)
                ack = 0
                if raw[:2] == b"\x63\xc8" and raw[-1] == 0x04:
                    with stage_lock:
                        stage["pending"].append(assoc_line)
                    ack = 1
                elif raw[:2] == b"\x61\x88":
                    try:
                        info = za.decrypt_nwk_aps_psdu(
                            zc.append_fcs(raw).hex(), net_key, old_link, 5,
                            src_ext=ext)
                    except Exception:
                        info = None
                    if info is not None:
                        aps = info["aps"]
                        plain = info["plain"]
                        if aps["type"] == 0 and aps["cluster_id"] == 0x0013:
                            with stage_lock:
                                stage["announced"] = True
                                stage["pending"].append(node_req_line)
                        elif aps["type"] == 1 and plain == b"\x08\x04":
                            with stage_lock:
                                stage["pending"].append(tc_link_line)
                        elif aps["type"] == 1 and plain[:2] == b"\x0f\x04":
                            with stage_lock:
                                stage["pending"].append(confirm_line)
                elif raw[:2] == b"\x63\x88" and raw[-1] == 0x04:
                    with stage_lock:
                        if stage["announced"] and interview_queue:
                            stage["pending"].append(interview_queue.pop(0))
                            ack = 1
                return (
                    "ZBTXZBACK TX\n" +
                    f"ZBTXZBACK ms={parts[5]} freq={parts[2]} pan={parts[6]} "
                    f"short={parts[8]} amp={parts[3]} thr={parts[9]} "
                    f"flags={parts[10]} n={parts[11]} trig={ack} nodone=0 "
                    f"nohdr=0 rej=0 acc={ack} ack={ack} late=0\n"
                )
            if cmd.startswith("ZBACK "):
                parts = cmd.split()
                return (
                    f"ZBACK ms={parts[7]} freq={parts[1]} pan={parts[2]} "
                    f"short={parts[4]} amp={parts[5]} thr={parts[6]} "
                    f"flags={parts[8]} n={parts[9]} trig=0 nodone=0 "
                    "nohdr=0 rej=0 acc=0 ack=0 late=0\n"
                )
            return ""

        with tempfile.TemporaryDirectory() as tmpdir:
            sess_file = str(Path(tmpdir) / "snzb02_session.json")
            try:
                res = self._run_snzb02_cli(
                    ["--sniff-port", sslave_name,
                     "--channel", "11",
                     "--pan", f"0x{pan:04x}",
                     "--dst", f"0x{parent:04x}",
                     "--ext", f"0x{ext:016x}",
                     "--seed", "7",
                     "--assoc-rounds", "1",
                     "--assoc-captures", "2",
                     "--key-rounds", "1",
                     "--post-rounds", "4",
                     "--verify-captures", "3",
                     "--verify-wait-ms", "0",
                     "--post-tail-seconds", "0",
                     "--interview-seconds", "3.0",
                     "--report-interval", "0.5",
                     "--curve-period", "20.0",
                     "--no-idle-poll",
                     "--count", "2",
                     "--session-file", sess_file],
                    joiner_handler,
                )
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                self.assertIn("snzb02: all 3 reporting clusters configured by Z2M",
                              res.stdout)
                self.assertIn("snzb02: report #1", res.stdout)
                self.assertIn("snzb02: report #2", res.stdout)

                # Decrypt every data frame sent by our emulated SNZB-02.
                decoded = []
                for h in tx_frames:
                    raw = bytes.fromhex(h)
                    if raw[:2] != b"\x61\x88":
                        continue
                    for lk in (new_link, old_link):
                        try:
                            decoded.append(za.decrypt_nwk_aps_psdu(
                                zc.append_fcs(raw).hex(), net_key, lk, 5,
                                src_ext=ext))
                            break
                        except Exception:
                            continue

                # 1. APS ACKs (type=2) were transmitted for incoming ack_req frames.
                aps_acks = [d for d in decoded if d["aps"]["type"] == 2]
                self.assertGreaterEqual(len(aps_acks), 8)

                # 2. Simple_Desc_rsp (0x8004) advertised SNZB-02 endpoint 1.
                sd_rsps = [
                    d for d in decoded
                    if d["aps"]["type"] == 0 and d["aps"]["cluster_id"] == 0x8004
                ]
                self.assertEqual(len(sd_rsps), 1)
                sd = sd_rsps[0]["plain"]
                self.assertEqual(sd[1], 0x00)
                self.assertEqual(sd[5], 1)  # endpoint 1
                self.assertEqual(int.from_bytes(sd[6:8], "little"), 0x0104)
                self.assertEqual(int.from_bytes(sd[8:10], "little"), 0x0302)
                self.assertEqual(sd[11], 5)  # 5 input clusters

                # 3. Power_Desc_rsp (0x8003) and 3x Bind_rsp (0x8021) succeeded.
                p_rsps = [
                    d for d in decoded
                    if d["aps"]["type"] == 0 and d["aps"]["cluster_id"] == 0x8003
                ]
                self.assertEqual(len(p_rsps), 1)
                b_rsps = [
                    d for d in decoded
                    if d["aps"]["type"] == 0 and d["aps"]["cluster_id"] == 0x8021
                ]
                self.assertEqual(len(b_rsps), 3)

                # 4. Basic Read Attributes Response had eWeLink / TH01.
                basic_rsps = [
                    d for d in decoded
                    if d["aps"]["type"] == 0 and d["aps"]["cluster_id"] == 0x0000
                ]
                self.assertEqual(len(basic_rsps), 1)
                b_zcl = zc.parse_zcl_frame(basic_rsps[0]["plain"])
                b_map = {
                    r["attr_id"]: r["value"]
                    for r in zc.parse_zcl_read_attr_rsp(b_zcl["payload"])
                }
                self.assertEqual(b_map[0x0004], "eWeLink")
                self.assertEqual(b_map[0x0005], "TH01")

                # 5. Periodic ZCL Report Attributes (0x0A) for Power, Temp, Humidity.
                temp_reports = []
                hum_reports = []
                pwr_reports = []
                for d in decoded:
                    if d["aps"]["type"] != 0 or d["aps"]["profile_id"] != 0x0104:
                        continue
                    z = zc.parse_zcl_frame(d["plain"])
                    if z["cmd_id"] != zc.ZCL_CMD_REPORT_ATTR:
                        continue
                    recs = zc.parse_zcl_report_attr(z["payload"])
                    cid = d["aps"]["cluster_id"]
                    if cid == zc.ZCL_CLUSTER_TEMP_MEASUREMENT:
                        temp_reports.append(recs[0]["value"])
                    elif cid == zc.ZCL_CLUSTER_REL_HUMIDITY:
                        hum_reports.append(recs[0]["value"])
                    elif cid == zc.ZCL_CLUSTER_POWER_CFG:
                        pwr_reports.append({r["attr_id"]: r["value"] for r in recs})

                self.assertEqual(len(temp_reports), 2)
                self.assertEqual(len(hum_reports), 2)
                self.assertEqual(len(pwr_reports), 1)
                # Temperature moved between report #1 and report #2.
                self.assertNotEqual(temp_reports[0], temp_reports[1])

                # 6. Resume from saved session file without re-associating.
                saved_before = json.loads(Path(sess_file).read_text())
                tx_frames.clear()
                res2 = self._run_snzb02_cli(
                    ["--sniff-port", sslave_name,
                     "--report-interval", "0.5",
                     "--no-idle-poll",
                     "--count", "1",
                     "--session-file", sess_file],
                    joiner_handler,
                )
                self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
                self.assertIn("mode=resume", res2.stdout)
                self.assertIn(f"resumed: short_addr=0x{short_addr:04x}", res2.stdout)
                # No MAC association request (0x63c8) on resumed session.
                self.assertFalse(
                    any(bytes.fromhex(h)[:2] == b"\x63\xc8" for h in tx_frames))
                saved_after = json.loads(Path(sess_file).read_text())
                self.assertEqual(saved_after["battery"], saved_before["battery"])
                self.assertGreater(saved_after["nwk_fc"], saved_before["nwk_fc"])
            finally:
                sstop.set()
                os.close(smaster)
                os.close(sslave)


if __name__ == "__main__":
    unittest.main()
