#!/usr/bin/env python3
"""Smoke test for tools/esp_sdr_capture.py using a pseudo-terminal mock."""

import os
import pty
import subprocess
import sys
import tempfile
import threading
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CaptureToolTest(unittest.TestCase):
    def test_cap16_capture_preserves_data_record(self):
        master, slave = pty.openpty()
        slave_name = os.ttyname(slave)
        samples = 256
        payload = bytes((i * 37) & 0xFF for i in range(samples * 2))
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        expected = f"DATA {samples} {crc:08x} 77\n".encode() + payload
        out = tempfile.NamedTemporaryFile(delete=False)
        out.close()
        stop = threading.Event()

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
                    cmd = line.decode(errors="replace").strip()
                    if cmd.startswith("SYNC "):
                        os.write(master, (cmd + "\n").encode())
                    elif cmd == "INFO":
                        os.write(master, b"C3SDR 6 burst 16380\n")
                    elif cmd.startswith("FREQ "):
                        os.write(master, b"OK\n")
                    elif cmd.startswith("CAP16 "):
                        # Header and payload together exercise buffered reads.
                        os.write(master, expected)
                    elif cmd == "RELEASE":
                        os.write(master, b"OK\n")

        thread = threading.Thread(target=device, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "esp_sdr_capture.py"),
                    "--port",
                    slave_name,
                    "--channel",
                    "15",
                    "--samples",
                    str(samples),
                    "--out",
                    out.name,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
        finally:
            stop.set()
            os.close(master)
            os.close(slave)
        saved = Path(out.name).read_bytes()
        os.unlink(out.name)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(saved, expected)
        self.assertIn("freq 2425 MHz", result.stderr)


if __name__ == "__main__":
    unittest.main()
