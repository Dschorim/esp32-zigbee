#!/usr/bin/env python3
"""Scan Zigbee channels using saved ESP-SDR CAP16/CAP20 captures and host decode.

This is the host-decoded reference path. For live sniffing with the custom
C3 firmware (on-chip PHY, four-bank ~3.29 ms capture, MAC fields), use
tools/zigbee_sniff.py instead. Stock C3 snapshots are ~1 ms each with a USB
round trip per capture, so dwell a channel for several seconds.

Example:
    python3 tools/zigbee_scan.py --port /dev/ttyACM0 --dwell 8 \
        --channels 11 15 20 25 --outdir captures
"""

import argparse
import os
import subprocess
import sys
import tempfile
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", required=True)
    parser.add_argument("--channels", nargs="+", default=["11-26"], help="channels/ranges, e.g. 11 15 20 25")
    parser.add_argument("--dwell", type=float, default=8.0, help="seconds to spend capturing on each channel")
    parser.add_argument("--samples", type=int, default=16380)
    parser.add_argument("--format", choices=("cap16", "cap20"), default="cap16")
    parser.add_argument("--outdir", default="captures")
    parser.add_argument("--zbdecode", default="build/zbdecode")
    parser.add_argument("--max-frames", type=int, default=5, help="stop scanning a channel/save after this many decoded captures")
    args = parser.parse_args()

    channels = parse_channels(args.channels)
    Path(args.outdir).mkdir(parents=True, exist_ok=True)
    fd = cap.open_serial(args.port)
    port = cap.SerialPort(fd)
    tmp = os.path.join(tempfile.gettempdir(), f"zbscan_{os.getpid()}.dat")
    total_frames = 0
    try:
        cap.sync(port, 424242, 3.0)
        print(f"device: {cap.command_line(port, 'INFO')}", flush=True)
        cap.command_line(port, "GAIN HARDWARE")
        for ch in channels:
            freq = 2405 + 5 * (ch - 11)
            cap.command_line(port, f"FREQ {freq}")
            start = time.monotonic()
            captures = 0
            found_here = 0
            while time.monotonic() - start < args.dwell and found_here < args.max_frames:
                cmd = f"{'CAP16' if args.format == 'cap16' else 'CAP20'} {args.samples} {cap.RATE_CODE_BY_MSPS[16]}"
                header = cap.command_line(port, cmd, timeout=3.0)
                parts = header.split()
                if len(parts) != 4 or parts[0] != "DATA":
                    raise RuntimeError(f"unexpected reply: {header!r}")
                n = int(parts[1])
                payload_len = n * 2 if args.format == "cap16" else (n * 20 + 7) // 8
                payload = port.read_exact(payload_len, 3.0)
                with open(tmp, "wb") as f:
                    f.write((header + "\n").encode())
                    f.write(payload)
                captures += 1
                result = subprocess.run(
                    [args.zbdecode, "--quiet", "--format", args.format, "--rate", "16", tmp],
                    capture_output=True,
                    text=True,
                )
                if result.stdout.strip():
                    found_here += 1
                    total_frames += 1
                    out = os.path.join(args.outdir, f"ch{ch}_{int(time.time() * 1000)}.dat")
                    os.replace(tmp, out)
                    print(f"ch{ch} ({freq} MHz): DECODED after {captures} captures, saved {out}", flush=True)
                    print(result.stdout.strip(), flush=True)
            elapsed = time.monotonic() - start
            print(f"ch{ch} ({freq} MHz): {captures} snapshots in {elapsed:.1f}s, decoded captures={found_here}", flush=True)
    finally:
        try:
            cap.command_line(port, "RELEASE", timeout=1.0)
        except Exception:
            pass
        os.close(fd)
        if os.path.exists(tmp):
            os.unlink(tmp)
    print(f"done; total decoded captures={total_frames}")
    return 0 if total_frames else 3


if __name__ == "__main__":
    sys.exit(main())
