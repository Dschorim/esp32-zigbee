#!/usr/bin/env python3
"""Smoke test for tools/zigbee_sniff.py using a pseudo-terminal mock."""

import os
import pty
import subprocess
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SniffToolTest(unittest.TestCase):
    def test_frames_and_stop_sequence(self):
        master, slave = pty.openpty()
        slave_name = os.ttyname(slave)
        stop = threading.Event()

        def device():
            buf = b""
            sniffing = False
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
                    elif cmd.startswith("FREQ ") or cmd.startswith("GAIN "):
                        os.write(master, b"OK\n")
                    elif cmd.startswith("ZBSNIFF "):
                        sniffing = True
                        os.write(master, b"ZBFRAME fcs=ok len=5 lqi=200 start=10 "
                                          b"end=1418 type=ack seq=7 plen=0 psdu=0200070000\n")
                    elif cmd == "" and sniffing:
                        sniffing = False
                        os.write(master, b"ZBSTAT snaps=3 good=1 bad=0 preamble=1 sfd=1 "
                                          b"psdu=1 drop_shr=0 drop_frame=0 short_phr=0 "
                                          b"fcs_good=1 fcs_bad=0 dec_cyc=1 phy_cyc=1\n")

        thread = threading.Thread(target=device, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "zigbee_sniff.py"),
                    "--port",
                    slave_name,
                    "--channels",
                    "11",
                    "--dwell",
                    "5",
                    "--max-frames",
                    "1",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
        finally:
            stop.set()
            os.close(master)
            os.close(slave)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ZBFRAME fcs=ok len=5", result.stdout)
        self.assertIn("type=ack seq=7", result.stdout)
        self.assertIn("ch11 (2405 MHz): 1 frames in 3 captures", result.stdout)


if __name__ == "__main__":
    unittest.main()
