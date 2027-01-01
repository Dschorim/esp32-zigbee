#!/usr/bin/env python3
"""Capture one ESP-SDR snapshot over a serial port and save a DATA log.

No third-party dependencies: Linux termios only. The output is exactly what
the ESP-SDR firmware sent: the DATA header line followed by the binary IQ
payload, which build/zbdecode consumes directly.

Examples:
    python3 tools/esp_sdr_capture.py --port /dev/ttyACM0 --channel 15 --out captures/ch15.dat
    python3 tools/esp_sdr_capture.py --port /dev/ttyACM0 --freq 2425 --format cap20 --out captures/ch15_cap20.dat
    ./build/zbdecode --format cap20 --rate 16 captures/ch15_cap20.dat
"""

import argparse
import os
import select
import sys
import termios
import time

RATE_CODE_BY_MSPS = {
    80: 0,
    40: 1,
    20: 2,
    10: 3,
    8: 4,
    4: 5,
    16: 6,
    32: 7,
}

C3_RATES = (16, 40, 80)


def open_serial(port):
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        # raw 8N1, no flow control
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIOFLUSH)
    except Exception:
        os.close(fd)
        raise
    return fd


class SerialPort:
    def __init__(self, fd):
        self.fd = fd
        self.buf = bytearray()

    def write(self, data):
        while data:
            try:
                written = os.write(self.fd, data)
                data = data[written:]
            except BlockingIOError:
                select.select([], [self.fd], [], 1.0)

    def _read_some(self, timeout):
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return b""
        try:
            return os.read(self.fd, 4096)
        except BlockingIOError:
            return b""

    def drain(self):
        while True:
            chunk = self._read_some(0.05)
            if not chunk:
                break
        self.buf.clear()

    def read_line(self, timeout=3.0):
        deadline = time.monotonic() + timeout
        while True:
            newline = self.buf.find(b"\n")
            if newline >= 0:
                line = bytes(self.buf[:newline])
                del self.buf[:newline + 1]
                return line.rstrip(b"\r")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out reading reply (got {bytes(self.buf)!r})")
            self.buf.extend(self._read_some(min(0.2, max(0.0, deadline - time.monotonic()))))

    def read_exact(self, count, timeout=5.0):
        deadline = time.monotonic() + timeout
        while len(self.buf) < count:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out reading payload: {len(self.buf)}/{count} bytes")
            self.buf.extend(self._read_some(min(0.2, max(0.0, deadline - time.monotonic()))))
        payload = bytes(self.buf[:count])
        del self.buf[:count]
        return payload


def sync(port, nonce, timeout=3.0):
    # Discard anything the board sent before sync, then wait for our nonce.
    port.drain()
    port.write(f"SYNC {nonce}\n".encode())
    deadline = time.monotonic() + timeout
    wanted = f"SYNC {nonce}".encode()
    while time.monotonic() < deadline:
        chunk = port._read_some(0.1)
        if chunk:
            port.buf.extend(chunk)
        while b"\n" in port.buf:
            if port.read_line(0.1) == wanted:
                return
    raise TimeoutError(f"no SYNC reply to nonce {nonce}; got {bytes(port.buf)!r}")


def command_line(port, command, timeout=3.0):
    port.write((command + "\n").encode())
    line = port.read_line(timeout)
    if line.startswith(b"ERR"):
        raise RuntimeError(f"{command!r} failed: {line.decode(errors='replace')}")
    return line.decode(errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", required=True, help="serial device, e.g. /dev/ttyACM0")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--freq", type=int, help="centre frequency in MHz, e.g. 2425")
    target.add_argument("--channel", type=int, help="Zigbee 2.4 GHz channel 11-26 (freq = 2405 + 5*(ch-11))")
    parser.add_argument("--format", choices=("cap16", "cap20"), default="cap16")
    parser.add_argument("--rate", type=int, default=16, help="sample rate in MS/s (C3 supports 16, 40, 80)")
    parser.add_argument("--samples", type=int, default=16380, help="snapshot length (max 16380 on C3)")
    parser.add_argument("--out", required=True, help="output DATA-log file")
    parser.add_argument("--timeout", type=float, default=5.0, help="serial reply/payload timeout in seconds")
    args = parser.parse_args()

    if args.channel is not None:
        if not 11 <= args.channel <= 26:
            parser.error("Zigbee channel must be 11..26")
        freq = 2405 + 5 * (args.channel - 11)
    else:
        freq = args.freq
    if args.rate not in RATE_CODE_BY_MSPS:
        parser.error(f"unsupported rate {args.rate}")
    if args.rate not in C3_RATES:
        print(f"warning: C3 official firmware only accepts rates {C3_RATES}; got {args.rate}",
              file=sys.stderr)
    if not 256 <= args.samples <= 16380:
        parser.error("samples must be 256..16380")
    if args.format == "cap20" and args.samples % 2:
        # C3 accepts CAP20 counts from 256 up; keep even for an integral byte count anyway.
        parser.error("use an even sample count for CAP20")

    fd = open_serial(args.port)
    port = SerialPort(fd)
    try:
        sync(port, 424242, timeout=args.timeout)
        info = command_line(port, "INFO", timeout=args.timeout)
        print(f"device: {info}", file=sys.stderr)
        command_line(port, f"FREQ {freq}", timeout=args.timeout)
        cmd = f"{'CAP16' if args.format == 'cap16' else 'CAP20'} {args.samples} {RATE_CODE_BY_MSPS[args.rate]}"
        header = command_line(port, cmd, timeout=args.timeout)
        parts = header.split()
        if len(parts) != 4 or parts[0] != "DATA":
            raise RuntimeError(f"unexpected capture reply: {header!r}")
        samples = int(parts[1])
        payload_len = samples * 2 if args.format == "cap16" else (samples * 20 + 7) // 8
        payload = port.read_exact(payload_len, timeout=args.timeout)
        command_line(port, "RELEASE", timeout=args.timeout)
    finally:
        os.close(fd)

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "wb") as f:
        f.write((header + "\n").encode())
        f.write(payload)
    print(
        f"saved {args.out}: {samples} samples, {args.format}, {args.rate} MS/s, "
        f"freq {freq} MHz, {payload_len} payload bytes",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
