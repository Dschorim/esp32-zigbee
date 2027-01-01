#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Emulate a SONOFF SNZB-02 temperature/humidity sensor for Zigbee2MQTT & HA.

Joins a Zigbee 3.0 / 4.0 network over the two-board ESP32-C3 SDR stack,
completes the Zigbee2MQTT interview and reporting configuration as an
'eWeLink' / 'TH01' (SONOFF 'SNZB-02') sleepy battery End Device on
endpoint 1, reports realistic static CR2450 battery % + voltage (mV), and
pushes smooth, psychrometrically consistent temperature and humidity curves
at regular intervals.

Typical two-board run (after enabling Permit Join in Zigbee2MQTT):
    python3 tools/zigbee_snzb02.py \
        --port /dev/ttyACM0 --sniff-port /dev/ttyACM1 \
        --channel 11 --pan 0x1234 --dst 0x0000

Subsequent runs automatically resume the saved session from
.snzb02_session.json without re-pairing (pass --rejoin for a fresh
join with a new IEEE address).
"""

import argparse
import json
import math
import os
import random
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import esp_sdr_capture as cap
import zigbee_active as za
import zigbee_crypto as zc


SNZB02_ENDPOINT = 1
SNZB02_IN_CLUSTERS = [
    zc.ZCL_CLUSTER_BASIC,             # 0x0000 genBasic
    zc.ZCL_CLUSTER_IDENTIFY,          # 0x0003 genIdentify
    zc.ZCL_CLUSTER_TEMP_MEASUREMENT,  # 0x0402 msTemperatureMeasurement
    zc.ZCL_CLUSTER_REL_HUMIDITY,      # 0x0405 msRelativeHumidity
    zc.ZCL_CLUSTER_POWER_CFG,         # 0x0001 genPowerCfg
]
SNZB02_OUT_CLUSTERS = [
    zc.ZCL_CLUSTER_IDENTIFY,          # 0x0003 genIdentify
]

DEFAULT_SESSION_FILE = str(Path(__file__).resolve().parents[1] / ".snzb02_session.json")
DEFAULT_EXT_PREFIX = 0x348D13FFFE000000


def pick_static_battery(rng=None, battery_pct=None, voltage_mv=None):
    """Choose sensible, physically consistent static CR2450 battery telemetry.

    ZCL genPowerCfg encodes batteryVoltage (0x0020) in 100 mV units (uint8)
    and batteryPercentageRemaining (0x0021) in 0.5 % units (uint8, 200 = 100%).
    Zigbee2MQTT exposes voltage in mV and battery in %.
    """
    r = rng if rng is not None else random.Random()
    if battery_pct is None:
        pct = r.randint(72, 98)
    else:
        pct = max(1, min(100, int(round(battery_pct))))

    if voltage_mv is None:
        if pct >= 93:
            dv = r.choice((30, 31))
        elif pct >= 78:
            dv = 30
        elif pct >= 55:
            dv = 29
        elif pct >= 30:
            dv = 28
        else:
            dv = 27
    else:
        dv = max(20, min(33, int(round(float(voltage_mv) / 100.0))))

    return {
        "battery_pct": pct,
        "battery_raw": max(0, min(200, pct * 2)),
        "voltage_mv": dv * 100,
        "voltage_raw": dv,
    }


class SensorCurveModel:
    """Smooth, realistic indoor temperature and relative-humidity generator.

    Temperature follows a two-harmonic wave so the trace looks organic in
    Home Assistant rather than like a pure sinusoid.  Relative humidity is
    anti-correlated with temperature (warming air lowers %RH at roughly
    constant absolute moisture) plus a slower room-ventilation drift wave.
    """

    def __init__(self, temp_center=22.2, temp_swing=1.8,
                 hum_center=48.5, hum_drift=2.2,
                 period_sec=300.0, phase_rad=0.0):
        self.temp_center = float(temp_center)
        self.temp_swing = max(0.0, float(temp_swing))
        self.hum_center = float(hum_center)
        self.hum_drift = max(0.0, float(hum_drift))
        self.period_sec = max(10.0, float(period_sec))
        self.phase = float(phase_rad)

    def sample(self, elapsed_sec):
        """Return (temp_c, hum_pct) at elapsed_sec seconds."""
        t = float(elapsed_sec)
        omega = (2.0 * math.pi) / self.period_sec
        primary = math.sin(omega * t + self.phase)
        harmonic = math.sin(2.0 * omega * t + 0.65 * self.phase + 0.4)
        temp_delta = self.temp_swing * (0.78 * primary + 0.22 * harmonic)
        temp_c = max(-20.0, min(50.0, self.temp_center + temp_delta))

        # Psychrometric coupling (~ -2.8 %RH per +1 C around room temperature)
        # combined with an incommensurate slow moisture drift wave.
        vent_wave = math.sin((omega / 1.61803398875) * t +
                             1.3 * self.phase + 1.1)
        hum_pct = (self.hum_center
                   - 2.8 * (temp_c - self.temp_center)
                   + self.hum_drift * vent_wave)
        hum_pct = max(15.0, min(90.0, hum_pct))
        return round(temp_c, 2), round(hum_pct, 2)

    @staticmethod
    def encode_temp_centi(temp_c):
        val = max(-3200, min(9500, int(round(float(temp_c) * 100.0))))
        return val, val.to_bytes(2, "little", signed=True)

    @staticmethod
    def encode_hum_centi(hum_pct):
        val = max(0, min(10000, int(round(float(hum_pct) * 100.0))))
        return val, val.to_bytes(2, "little", signed=False)


class SNZB02Device:
    """ZCL state & attribute responder for an emulated SONOFF SNZB-02."""

    def __init__(self, curve, battery_info, manufacturer="eWeLink",
                 model_id="TH01", date_code="20230518", sw_build_id="1.0.5",
                 clock_fn=time.monotonic):
        self.curve = curve
        self.battery = dict(battery_info)
        self.manufacturer = manufacturer
        self.model_id = model_id
        self.date_code = date_code
        self.sw_build_id = sw_build_id
        self.clock_fn = clock_fn
        self.t0 = clock_fn()
        self.zcl_seq = 1
        self.configured_clusters = set()
        self.report_configs = {}
        self.last_sample = self.curve.sample(0.0)

    def next_zcl_seq(self):
        s = self.zcl_seq & 0xFF
        self.zcl_seq = (self.zcl_seq + 1) & 0xFF
        return s

    def current_readings(self, elapsed_sec=None):
        if elapsed_sec is None:
            elapsed_sec = max(0.0, self.clock_fn() - self.t0)
        self.last_sample = self.curve.sample(elapsed_sec)
        return self.last_sample

    def _cluster_attrs(self, cluster, dev_state):
        temp_c, hum_pct = self.current_readings()
        _, temp_raw = self.curve.encode_temp_centi(temp_c)
        _, hum_raw = self.curve.encode_hum_centi(hum_pct)

        if cluster == zc.ZCL_CLUSTER_BASIC:
            dev_state["zcl_version"] = zc.ZCL_VERSION_8
            return {
                0x0000: (zc.ZCL_TYPE_UINT8, bytes([zc.ZCL_VERSION_8])),
                0x0001: (zc.ZCL_TYPE_UINT8, bytes([5])),
                0x0002: (zc.ZCL_TYPE_UINT8, bytes([2])),
                0x0003: (zc.ZCL_TYPE_UINT8, bytes([1])),
                0x0004: (zc.ZCL_TYPE_CHAR_STR,
                         zc.encode_zcl_char_string(self.manufacturer)),
                0x0005: (zc.ZCL_TYPE_CHAR_STR,
                         zc.encode_zcl_char_string(self.model_id)),
                0x0006: (zc.ZCL_TYPE_CHAR_STR,
                         zc.encode_zcl_char_string(self.date_code)),
                0x0007: (zc.ZCL_TYPE_ENUM8,
                         bytes([zc.ZCL_POWER_SOURCE_BATTERY])),
                0x4000: (zc.ZCL_TYPE_CHAR_STR,
                         zc.encode_zcl_char_string(self.sw_build_id)),
                0xFFFD: (zc.ZCL_TYPE_UINT16, (3).to_bytes(2, "little")),
            }
        if cluster == zc.ZCL_CLUSTER_POWER_CFG:
            return {
                0x0020: (zc.ZCL_TYPE_UINT8,
                         bytes([self.battery["voltage_raw"] & 0xFF])),
                0x0021: (zc.ZCL_TYPE_UINT8,
                         bytes([self.battery["battery_raw"] & 0xFF])),
                0x0031: (zc.ZCL_TYPE_ENUM8, bytes([0x02])),
                0x0033: (zc.ZCL_TYPE_UINT8, bytes([1])),
                0xFFFD: (zc.ZCL_TYPE_UINT16, (2).to_bytes(2, "little")),
            }
        if cluster == zc.ZCL_CLUSTER_IDENTIFY:
            ident = int(dev_state.get("identify_time", 0)) & 0xFFFF
            return {
                0x0000: (zc.ZCL_TYPE_UINT16, ident.to_bytes(2, "little")),
                0xFFFD: (zc.ZCL_TYPE_UINT16, (2).to_bytes(2, "little")),
            }
        if cluster == zc.ZCL_CLUSTER_TEMP_MEASUREMENT:
            return {
                0x0000: (zc.ZCL_TYPE_INT16, temp_raw),
                0x0001: (zc.ZCL_TYPE_INT16,
                         (-1000).to_bytes(2, "little", signed=True)),
                0x0002: (zc.ZCL_TYPE_INT16,
                         (6000).to_bytes(2, "little", signed=True)),
                0x0003: (zc.ZCL_TYPE_UINT16, (20).to_bytes(2, "little")),
                0xFFFD: (zc.ZCL_TYPE_UINT16, (3).to_bytes(2, "little")),
            }
        if cluster == zc.ZCL_CLUSTER_REL_HUMIDITY:
            return {
                0x0000: (zc.ZCL_TYPE_UINT16, hum_raw),
                0x0001: (zc.ZCL_TYPE_UINT16, (0).to_bytes(2, "little")),
                0x0002: (zc.ZCL_TYPE_UINT16, (10000).to_bytes(2, "little")),
                0x0003: (zc.ZCL_TYPE_UINT16, (200).to_bytes(2, "little")),
                0xFFFD: (zc.ZCL_TYPE_UINT16, (3).to_bytes(2, "little")),
            }
        return {}

    def handle_zcl(self, cluster, payload, dev_state, aps=None, info=None):
        """Process a ZCL frame addressed to endpoint 1 and build a reply."""
        try:
            zcl = zc.parse_zcl_frame(payload)
        except ValueError:
            return None

        seq = zcl["seq"]
        cmd = zcl["cmd_id"]
        body = zcl["payload"]

        # Never answer server->client frames or Default Responses (avoids loops).
        if zcl["direction_to_client"]:
            return None

        if not zcl["cluster_specific"]:
            if cmd == zc.ZCL_CMD_DEFAULT_RSP:
                return None

            if cmd == zc.ZCL_CMD_READ_ATTR:
                attrs = self._cluster_attrs(cluster, dev_state)
                recs = []
                attr_ids = [
                    int.from_bytes(body[i:i + 2], "little")
                    for i in range(0, len(body) - (len(body) % 2), 2)
                ]
                for aid in attr_ids:
                    if aid in attrs:
                        tid, raw = attrs[aid]
                        recs.append((aid, zc.ZCL_STATUS_SUCCESS, tid, raw))
                    else:
                        recs.append((aid, zc.ZCL_STATUS_UNSUPPORTED_ATTR,
                                     0, b""))
                print(
                    f"snzb02: read cluster=0x{cluster:04x} "
                    f"attrs={[f'0x{a:04x}' for a in attr_ids]}",
                    flush=True,
                )
                return zc.build_zcl_read_attr_rsp(seq, recs)

            if cmd == zc.ZCL_CMD_CONFIG_REPORT:
                try:
                    cfgs = zc.parse_zcl_config_report_req(body)
                except ValueError:
                    cfgs = []
                for cfg in cfgs:
                    self.report_configs[(cluster, cfg["attr_id"])] = cfg
                self.configured_clusters.add(cluster)
                summary = [
                    f"0x{c['attr_id']:04x}({c.get('min_interval')}.."
                    f"{c.get('max_interval')}s)"
                    for c in cfgs
                ]
                print(
                    f"snzb02: configure-reporting cluster=0x{cluster:04x} "
                    f"records={summary}",
                    flush=True,
                )
                return zc.build_zcl_config_report_rsp(seq)

            if cmd == zc.ZCL_CMD_WRITE_ATTR:
                return zc.build_zcl_frame(
                    zc.ZCL_CMD_WRITE_ATTR_RSP, seq,
                    bytes([zc.ZCL_STATUS_SUCCESS]),
                    cluster_specific=False, direction_to_client=True,
                    disable_default_rsp=True)

            if cmd == zc.ZCL_CMD_DISCOVER_ATTR and len(body) >= 3:
                start_id = int.from_bytes(body[0:2], "little")
                max_cnt = max(1, body[2])
                attrs = self._cluster_attrs(cluster, dev_state)
                matching = [(aid, attrs[aid][0])
                            for aid in sorted(attrs) if aid >= start_id]
                selected = matching[:max_cnt]
                complete = 1 if len(matching) <= max_cnt else 0
                out = bytearray([complete])
                for aid, tid in selected:
                    out.extend(aid.to_bytes(2, "little"))
                    out.append(tid & 0xFF)
                return zc.build_zcl_frame(
                    zc.ZCL_CMD_DISCOVER_ATTR_RSP, seq, bytes(out),
                    cluster_specific=False, direction_to_client=True,
                    disable_default_rsp=True)

            if cmd == zc.ZCL_CMD_READ_REPORT_CFG:
                out = bytearray()
                pos = 0
                attrs = self._cluster_attrs(cluster, dev_state)
                while pos + 3 <= len(body):
                    direction = body[pos]
                    aid = int.from_bytes(body[pos + 1:pos + 3], "little")
                    pos += 3
                    cfg = self.report_configs.get((cluster, aid))
                    if direction == 0 and (cfg is not None or aid in attrs):
                        tid = (cfg["data_type"] if cfg is not None
                               else attrs[aid][0])
                        min_i = cfg["min_interval"] if cfg is not None else 10
                        max_i = cfg["max_interval"] if cfg is not None else 3600
                        out.extend([zc.ZCL_STATUS_SUCCESS, 0x00])
                        out.extend(aid.to_bytes(2, "little"))
                        out.append(tid & 0xFF)
                        out.extend(min_i.to_bytes(2, "little"))
                        out.extend(max_i.to_bytes(2, "little"))
                        if zc.zcl_is_analog_type(tid):
                            chg_len = zc.zcl_attr_value_len(
                                tid, bytes(8), 0)
                            chg_val = (cfg.get("reportable_change") or 1
                                       if cfg is not None else 1)
                            signed = 0x28 <= tid <= 0x2F
                            out.extend(int(chg_val).to_bytes(
                                chg_len, "little", signed=signed))
                    else:
                        out.extend([zc.ZCL_STATUS_UNSUPPORTED_ATTR,
                                    direction & 0xFF])
                        out.extend(aid.to_bytes(2, "little"))
                return zc.build_zcl_frame(
                    zc.ZCL_CMD_READ_REPORT_CFG_RSP, seq, bytes(out),
                    cluster_specific=False, direction_to_client=True,
                    disable_default_rsp=True)

            if zcl["disable_default_rsp"]:
                return None
            return zc.build_zcl_default_rsp(
                seq, cmd, zc.ZCL_STATUS_UNSUPPORTED_ATTR)

        # Cluster-specific commands (e.g. Identify 0x00 / TriggerEffect 0x40).
        if cluster == zc.ZCL_CLUSTER_IDENTIFY:
            if cmd == 0x00 and len(body) >= 2:
                dev_state["identify_time"] = int.from_bytes(body[:2], "little")
            if zcl["disable_default_rsp"]:
                return None
            return zc.build_zcl_default_rsp(seq, cmd, zc.ZCL_STATUS_SUCCESS)

        if zcl["disable_default_rsp"]:
            return None
        return zc.build_zcl_default_rsp(
            seq, cmd, zc.ZCL_STATUS_UNSUPPORTED_ATTR)

    def build_battery_report(self):
        """Build ZCL Report Attributes (0x0A) for static battery + voltage."""
        return zc.build_zcl_report_attr(
            self.next_zcl_seq(),
            [
                (0x0020, zc.ZCL_TYPE_UINT8,
                 bytes([self.battery["voltage_raw"] & 0xFF])),
                (0x0021, zc.ZCL_TYPE_UINT8,
                 bytes([self.battery["battery_raw"] & 0xFF])),
            ],
            disable_default_rsp=True,
        )

    def build_temperature_report(self, temp_c):
        """Build ZCL Report Attributes (0x0A) for temperature (0.01 C)."""
        _, raw = self.curve.encode_temp_centi(temp_c)
        return zc.build_zcl_report_attr(
            self.next_zcl_seq(),
            [(0x0000, zc.ZCL_TYPE_INT16, raw)],
            disable_default_rsp=True,
        )

    def build_humidity_report(self, hum_pct):
        """Build ZCL Report Attributes (0x0A) for relative humidity (0.01 %).
        """
        _, raw = self.curve.encode_hum_centi(hum_pct)
        return zc.build_zcl_report_attr(
            self.next_zcl_seq(),
            [(0x0000, zc.ZCL_TYPE_UINT16, raw)],
            disable_default_rsp=True,
        )

    def make_app_profile(self, run_loop=None, resume_session=None):
        """Build the zigbee_active application profile dictionary."""
        return {
            "endpoint": SNZB02_ENDPOINT,
            "profile_id": zc.ZCL_PROFILE_HA,
            "device_id": zc.ZCL_DEVICE_TEMPERATURE_SENSOR,
            "device_version": 1,
            "in_clusters": list(SNZB02_IN_CLUSTERS),
            "out_clusters": list(SNZB02_OUT_CLUSTERS),
            "zcl_clusters": set(SNZB02_IN_CLUSTERS),
            "zcl_handler": self.handle_zcl,
            "aps_ack": True,
            "dedup_nwk_seq": True,
            "dev_state": {
                "power_source": zc.ZCL_POWER_SOURCE_BATTERY,
                "zcl_version": zc.ZCL_VERSION_8,
            },
            "run_loop": run_loop,
            "resume_session": resume_session,
        }


def load_session_file(path):
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_session_file(path, session, device):
    if not path:
        return
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    ctx = session["ctx"]
    lk = ctx.get("current_link_key")
    data = {
        "channel": int(session["args"].channel),
        "pan": int(session["pan"]),
        "parent": int(session["parent"]),
        "ext": f"0x{int(session['ext']):016x}",
        "short_addr": int(session["short_addr"]),
        "tc_ext": (f"0x{int(session['tc_ext']):016x}"
                   if session.get("tc_ext") is not None else None),
        "net_key": bytes(session["net_key"]).hex(),
        "key_seq": int(session["key_seq"]),
        "current_link_key": bytes(lk).hex() if lk else None,
        "confirmed": bool(ctx.get("confirmed", True)),
        "node_desc_rsp": bool(ctx.get("node_desc_rsp", True)),
        # Advance saved NWK/APS frame counters slightly so an abrupt Ctrl-C
        # never reuses a frame counter on the next run.
        "nwk_fc": (int(ctx["nwk_fc"]) + 32) & 0xFFFFFFFF,
        "aps_fc": (int(ctx["aps_fc"]) + 8) & 0xFFFFFFFF,
        "security_aps_fc": (int(ctx["security_aps_fc"]) + 8) & 0xFFFFFFFF,
        "nwk_seq": int(ctx["nwk_seq"]) & 0xFF,
        "mac_seq": int(ctx["mac_seq"]) & 0xFF,
        "aps_counter": int(ctx["aps_counter"]) & 0xFF,
        "battery": dict(device.battery),
    }
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, p)


def _bound_dst_ep(dev_state, cluster, default_ep=1):
    for b in reversed(dev_state.get("bindings") or ()):
        if b.get("cluster_id") == cluster and b.get("dst_ep"):
            return int(b["dst_ep"]) & 0xFF
    return default_ep


def run_sensor_loop(session, device, args, resumed=False):
    """Complete Z2M interview/configure and stream periodic sensor curves."""
    send_aps = session["send_post_aps_data"]
    poll_burst = session["post_poll_burst"]
    sniff_batch = session["sniff_batch"]
    handle_line = session["handle_post_line"]
    drain_queued = session["drain_queued_post"]
    dev_state = session["dev_state"]
    report_dst = int(args.report_dst) & 0xFFFF

    def poll_and_process(polls=2, listen_ms=220, captures=6):
        got = 0
        if session["use_ack"]:
            poll_burst(max_polls=polls, listen_ms=listen_ms,
                       stop_when_confirmed=False)
        frames, _ = sniff_batch(captures)
        for line in frames:
            if handle_line(line):
                got += 1
            drain_queued()
        return got

    # 1. Allow Zigbee2MQTT to finish Simple_Desc, Basic reads, Bind_req, and
    #    Configure Reporting on 0x0402 / 0x0405 / 0x0001 before pushing our
    #    unsolicited telemetry stream.
    target_cfg = {
        zc.ZCL_CLUSTER_TEMP_MEASUREMENT,
        zc.ZCL_CLUSTER_REL_HUMIDITY,
        zc.ZCL_CLUSTER_POWER_CFG,
    }
    interview_sec = (0.0 if resumed and args.interview_seconds is None
                     else float(args.interview_seconds
                                if args.interview_seconds is not None
                                else 12.0))
    if interview_sec > 0:
        print(
            f"snzb02: servicing Z2M interview/configure for up to "
            f"{interview_sec:.1f}s (short=0x{session['short_addr']:04x})",
            flush=True,
        )
        t_start = time.monotonic()
        deadline = t_start + interview_sec
        hard_cap = t_start + max(interview_sec, interview_sec * 2.0)
        while time.monotonic() < deadline:
            before_cfg = len(device.configured_clusters)
            before_binds = len(dev_state.get("bindings", ()))
            activity = poll_and_process(polls=3, listen_ms=220, captures=8)
            if (len(device.configured_clusters) > before_cfg or
                    len(dev_state.get("bindings", ())) > before_binds or
                    activity > 0):
                deadline = min(hard_cap,
                               max(deadline, time.monotonic() + 2.0))
            if target_cfg.issubset(device.configured_clusters):
                poll_and_process(polls=1, listen_ms=150, captures=4)
                print("snzb02: all 3 reporting clusters configured by Z2M",
                      flush=True)
                break

    session_file = None if args.no_session else args.session_file
    save_session_file(session_file, session, device)

    # Reset curve t0 so the first reported point starts cleanly at t=0.
    device.t0 = device.clock_fn()
    report_idx = 0
    max_reports = max(0, int(args.count))
    interval = max(0.5, float(args.report_interval))
    poll_every = max(0.25, float(args.poll_interval))
    batt_every = max(0, int(args.battery_report_every))

    print(
        f"snzb02: streaming telemetry every {interval:.1f}s "
        f"(static battery={device.battery['battery_pct']}% / "
        f"{device.battery['voltage_mv']} mV; Ctrl-C to stop)",
        flush=True,
    )

    try:
        while max_reports == 0 or report_idx < max_reports:
            elapsed = max(0.0, device.clock_fn() - device.t0)
            temp_c, hum_pct = device.current_readings(elapsed)

            send_batt = (report_idx == 0 or
                         (batt_every > 0 and (report_idx % batt_every) == 0))
            if send_batt:
                dst_ep = _bound_dst_ep(
                    dev_state, zc.ZCL_CLUSTER_POWER_CFG, args.dst_ep)
                send_aps(
                    zc.ZCL_CLUSTER_POWER_CFG,
                    device.build_battery_report(),
                    dst_ep=dst_ep, src_ep=SNZB02_ENDPOINT,
                    profile=zc.ZCL_PROFILE_HA, aps_security=False,
                    nwk_dst=report_dst, label="snzb02-battery-report",
                )
                drain_queued()

            dst_ep_t = _bound_dst_ep(
                dev_state, zc.ZCL_CLUSTER_TEMP_MEASUREMENT, args.dst_ep)
            send_aps(
                zc.ZCL_CLUSTER_TEMP_MEASUREMENT,
                device.build_temperature_report(temp_c),
                dst_ep=dst_ep_t, src_ep=SNZB02_ENDPOINT,
                profile=zc.ZCL_PROFILE_HA, aps_security=False,
                nwk_dst=report_dst, label="snzb02-temp-report",
            )
            drain_queued()

            dst_ep_h = _bound_dst_ep(
                dev_state, zc.ZCL_CLUSTER_REL_HUMIDITY, args.dst_ep)
            send_aps(
                zc.ZCL_CLUSTER_REL_HUMIDITY,
                device.build_humidity_report(hum_pct),
                dst_ep=dst_ep_h, src_ep=SNZB02_ENDPOINT,
                profile=zc.ZCL_PROFILE_HA, aps_security=False,
                nwk_dst=report_dst, label="snzb02-hum-report",
            )
            drain_queued()

            report_idx += 1
            print(
                f"snzb02: report #{report_idx} t=+{elapsed:.1f}s "
                f"temperature={temp_c:.2f} C humidity={hum_pct:.2f} %RH "
                f"battery={device.battery['battery_pct']}% "
                f"voltage={device.battery['voltage_mv']} mV",
                flush=True,
            )
            save_session_file(session_file, session, device)

            if max_reports > 0 and report_idx >= max_reports:
                break

            next_tick = time.monotonic() + interval
            while True:
                rem = next_tick - time.monotonic()
                if rem <= 0:
                    break
                if args.idle_poll and rem > 0.15:
                    wait_chunk = min(rem, poll_every)
                    sleep_part = max(0.0, wait_chunk - 0.12)
                    if sleep_part > 0:
                        time.sleep(sleep_part)
                    if time.monotonic() < next_tick:
                        poll_and_process(polls=1, listen_ms=120, captures=2)
                else:
                    time.sleep(min(rem, 0.2))
    except KeyboardInterrupt:
        print("\nsnzb02: stopped by user", flush=True)
        save_session_file(session_file, session, device)
    return 0


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--port", default="/dev/ttyACM0",
        help="joiner/sensor ESP32-C3 serial device (default /dev/ttyACM0)",
    )
    za.add_join_args(
        parser,
        default_ext=None,
        default_capability=0x80,
        default_ack=True,
    )
    for action in parser._actions:
        if action.dest in ("pan", "dst"):
            action.required = False
        elif action.dest == "sniff_port":
            action.default = "/dev/ttyACM1"

    g = parser.add_argument_group("SNZB-02 sensor & demo curve options")
    g.add_argument(
        "--report-interval", type=float, default=10.0,
        help="seconds between temperature/humidity curve updates (default 10)",
    )
    g.add_argument(
        "--count", type=int, default=0,
        help="number of report cycles to send (0 = run continuously)",
    )
    g.add_argument(
        "--interview-seconds", type=float, default=None,
        help="post-join window to service Z2M interview/configure before "
             "periodic reports (default 12s on join, 0s on resume)",
    )
    g.add_argument(
        "--poll-interval", type=float, default=2.5,
        help="sleepy end-device parent poll interval between reports (default 2.5s)",
    )
    g.add_argument(
        "--idle-poll", action=argparse.BooleanOptionalAction, default=True,
        help="poll parent between reports so Z2M/HA reads work anytime (default on)",
    )
    g.add_argument(
        "--report-dst", type=lambda x: int(x, 0), default=0x0000,
        help="NWK destination for attribute reports (default 0x0000 coordinator)",
    )
    g.add_argument(
        "--dst-ep", type=int, default=1,
        help="fallback destination endpoint for reports if unbound (default 1)",
    )
    g.add_argument(
        "--battery-report-every", type=int, default=6,
        help="re-send static battery/voltage every N report cycles "
             "(0 = initial push + ZCL reads only; default 6)",
    )
    g.add_argument(
        "--battery-pct", type=int, default=None,
        help="override static battery percentage (1..100; default random 72..98)",
    )
    g.add_argument(
        "--voltage-mv", type=int, default=None,
        help="override static battery voltage in mV (default matched to battery %%)",
    )
    g.add_argument(
        "--seed", type=int, default=None,
        help="PRNG seed for reproducible static battery + curve phase",
    )
    g.add_argument(
        "--temp-center", type=float, default=22.2,
        help="curve midpoint temperature in C (default 22.2)",
    )
    g.add_argument(
        "--temp-swing", type=float, default=1.8,
        help="temperature wave half-amplitude in C (default 1.8)",
    )
    g.add_argument(
        "--hum-center", type=float, default=48.5,
        help="curve baseline relative humidity in %%RH (default 48.5)",
    )
    g.add_argument(
        "--hum-drift", type=float, default=2.2,
        help="independent humidity drift wave amplitude in %%RH (default 2.2)",
    )
    g.add_argument(
        "--curve-period", type=float, default=300.0,
        help="primary curve period in seconds (default 300 = 5 min)",
    )
    g.add_argument(
        "--manufacturer", default="eWeLink",
        help="ZCL Basic manufacturerName (default eWeLink -> SONOFF SNZB-02)",
    )
    g.add_argument(
        "--model-id", default="TH01",
        help="ZCL Basic modelId (default TH01 -> SONOFF SNZB-02)",
    )
    g.add_argument(
        "--session-file", default=DEFAULT_SESSION_FILE,
        help=f"persist joined session keys/counters here (default {DEFAULT_SESSION_FILE})",
    )
    g.add_argument(
        "--no-session", action="store_true",
        help="do not load or save --session-file",
    )
    g.add_argument(
        "--rejoin", action="store_true",
        help="ignore any existing --session-file and perform a fresh join",
    )
    g.add_argument(
        "--announce-on-resume", action="store_true",
        help="broadcast ZDO Device Announce when resuming a saved session",
    )
    g.add_argument(
        "--preview", type=int, default=0,
        help="dry-run: print N sample curve points + ZCL report payloads and exit",
    )
    return parser


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    rng = (random.Random(args.seed) if args.seed is not None
           else random.Random())
    phase_rad = rng.uniform(0.0, 2.0 * math.pi)
    curve = SensorCurveModel(
        temp_center=args.temp_center,
        temp_swing=args.temp_swing,
        hum_center=args.hum_center,
        hum_drift=args.hum_drift,
        period_sec=args.curve_period,
        phase_rad=phase_rad,
    )

    saved = (None if (args.no_session or args.rejoin or args.preview > 0)
             else load_session_file(args.session_file))

    if (saved and isinstance(saved.get("battery"), dict) and
            args.battery_pct is None and args.voltage_mv is None):
        battery = dict(saved["battery"])
    else:
        battery = pick_static_battery(
            rng=rng,
            battery_pct=args.battery_pct,
            voltage_mv=args.voltage_mv,
        )

    device = SNZB02Device(
        curve=curve,
        battery_info=battery,
        manufacturer=args.manufacturer,
        model_id=args.model_id,
    )

    if args.preview > 0:
        print(
            f"preview: model={device.manufacturer}/{device.model_id} "
            f"(SONOFF SNZB-02) static_battery={battery['battery_pct']}% "
            f"({battery['voltage_mv']} mV, raw=0x{battery['battery_raw']:02x}/"
            f"0x{battery['voltage_raw']:02x})"
        )
        for idx in range(args.preview):
            t_s = idx * max(0.5, float(args.report_interval))
            tc, rh = curve.sample(t_s)
            t_frame = device.build_temperature_report(tc)
            h_frame = device.build_humidity_report(rh)
            print(
                f"  t=+{t_s:6.1f}s  temp={tc:6.2f} C ({t_frame.hex()})  "
                f"hum={rh:6.2f} %RH ({h_frame.hex()})"
            )
        return 0

    if args.channel < 11 or args.channel > 26:
        parser.error("Zigbee channel must be 11..26")

    if saved is not None:
        if args.pan is None:
            args.pan = int(saved["pan"])
        if args.dst is None:
            args.dst = int(saved["parent"])
        if args.ext is None:
            args.ext = int(saved["ext"], 0)
        if args.tc_ext is None and saved.get("tc_ext"):
            args.tc_ext = int(saved["tc_ext"], 0)
        saved = dict(saved)
        saved["announce"] = bool(args.announce_on_resume)

    if args.pan is None or args.dst is None:
        parser.error("--pan and --dst are required for an initial join "
                     "(or resume from an existing --session-file)")

    if args.ext is None:
        rand24 = secrets.randbits(24) | 0x100000
        args.ext = DEFAULT_EXT_PREFIX | rand24

    if args.sniff_log:
        args.sniff_port = None
    elif not args.ack:
        args.sniff_port = None

    print(
        f"snzb02: target ch={args.channel} pan=0x{args.pan:04x} "
        f"parent=0x{args.dst:04x} ext=0x{args.ext:016x} "
        f"battery={battery['battery_pct']}% ({battery['voltage_mv']} mV) "
        f"mode={'resume' if saved else 'join'}",
        flush=True,
    )

    args.app_profile = device.make_app_profile(
        run_loop=lambda sess: run_sensor_loop(
            sess, device, args, resumed=bool(saved)),
        resume_session=saved,
    )

    fd = cap.open_serial(args.port)
    port = cap.SerialPort(fd)
    try:
        return za.run_join(args, port)
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main())
