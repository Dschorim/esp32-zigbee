#!/usr/bin/env python3
"""Sniff and decode Zigbee/802.15.4 frames on an ESP32-C3 with on-chip PHY.

The custom C3 firmware exposes ZBSNIFF, which repeats the four-bank ~3.29 ms ring
capture and runs the zsdr 802.15.4 PHY on chip. Frames arrive as ZBFRAME
lines with MAC fields already parsed; no host DSP is needed.

Example:
    python3 tools/zigbee_sniff.py --port /dev/ttyACM0 \
        --channels 11 15 20 25 --dwell 6

Channels/ranges: 11-26, or space-separated values like "11 15 20 25".
"""

import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import esp_sdr_capture as cap  # noqa: E402


def parse_channels(values):
    channels = []
    for value in values:
        if "-" in value:
            start, end = value.split("-", 1)
            channels.extend(range(int(start), int(end) + 1))
        else:
            channels.append(int(value))
    for ch in channels:
        if not 11 <= ch <= 26:
            raise argparse.ArgumentTypeError(f"invalid Zigbee channel {ch}")
    return sorted(set(channels))


def parse_stat_line(line):
    """Parse key=value fields from a ZBSTAT line."""
    out = {}
    for token in line.split()[1:]:
        if "=" in token:
            key, value = token.split("=", 1)
            try:
                out[key] = int(value)
            except ValueError:
                out[key] = value
    return out


def sniff_channel(port, channel, dwell, show_bad, max_frames, out):
    freq = 2405 + 5 * (channel - 11)
    cap.command_line(port, f"FREQ {freq}")
    cmd = f"ZBSNIFF 0 16000000 {1 if show_bad else 0}\n"
    port.write(cmd.encode())
    deadline = time.monotonic() + dwell
    stop_sent = False
    stop_deadline = 0.0
    frames = 0
    stats = None
    while True:
        now = time.monotonic()
        if not stop_sent and (now >= deadline or (max_frames and frames >= max_frames)):
            port.write(b"\n")  # serial stop byte consumed by ZBSNIFF
            stop_sent = True
            stop_deadline = now + 2.0
        try:
            line = port.read_line(0.05).decode(errors="replace").strip()
        except TimeoutError:
            if stop_sent and time.monotonic() >= stop_deadline:
                raise RuntimeError("timed out waiting for ZBSTAT after stop")
            continue
        if not line:
            continue
        if line.startswith("ZBFRAME"):
            frames += 1
            stamped = f"{time.strftime('%H:%M:%S')} ch{channel} {line}"
            print(stamped, flush=True)
            if out is not None:
                out.write(stamped + "\n")
                out.flush()
        elif line.startswith("ZBSTAT"):
            stats = parse_stat_line(line)
            break
        elif line.startswith("ERR"):
            raise RuntimeError(f"device error on channel {channel}: {line}")
    return frames, stats


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", required=True, help="serial device, e.g. /dev/ttyACM0")
    parser.add_argument("--channels", nargs="+", default=["11-26"], help="channels/ranges, e.g. 11 15 20 25")
    parser.add_argument("--dwell", type=float, default=6.0, help="seconds of sniffing per channel")
    parser.add_argument("--show-bad", action="store_true", help="also print FCS-failed frames")
    parser.add_argument("--max-frames", type=int, default=0, help="stop a channel after this many frames (0 = dwell)")
    parser.add_argument("--log", help="append decoded frame lines to this file")
    args = parser.parse_args()

    channels = parse_channels(args.channels)
    fd = cap.open_serial(args.port)
    port = cap.SerialPort(fd)
    log = open(args.log, "a") if args.log else None
    total_frames = 0
    try:
        cap.sync(port, 424242, 3.0)
        print(f"device: {cap.command_line(port, 'INFO').strip()}", flush=True)
        cap.command_line(port, "GAIN HARDWARE")
        for ch in channels:
            freq = 2405 + 5 * (ch - 11)
            start = time.monotonic()
            frames, stats = sniff_channel(port, ch, args.dwell, args.show_bad,
                                          args.max_frames, log)
            elapsed = time.monotonic() - start
            total_frames += frames
            snaps = stats.get("snaps", 0) if stats else 0
            print(f"ch{ch} ({freq} MHz): {frames} frames in {snaps} captures over {elapsed:.1f}s",
                  flush=True)
    finally:
        if log is not None:
            log.close()
        os.close(fd)
    print(f"done; total frames={total_frames}")
    return 0 if total_frames else 3


if __name__ == "__main__":
    sys.exit(main())
