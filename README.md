# esp32-zigbee: Software-Defined Zigbee 3.0 / 4.0 on ESP32-C3

[![CI](https://github.com/Dschorim/esp32-zigbee/actions/workflows/ci.yml/badge.svg)](https://github.com/Dschorim/esp32-zigbee/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](LICENSE)

Run a complete 2.4 GHz IEEE 802.15.4 / Zigbee 3.0 & Zigbee 4.0 transceiver,
sniffer, Trust Center test peer, and Home Assistant / Zigbee2MQTT sensor on
ordinary **ESP32-C3** boards (such as the Seeed XIAO ESP32-C3) using
software-defined radio techniques — **with no native 802.15.4 radio**.

- **Receive (Path 1):** Custom [ESP-SDR](firmware/README.md) firmware captures
  raw 10-bit `(I, -Q)` samples at 16 MS/s from the ESP32-C3 Wi-Fi/BT front end,
  decimates to 4 MS/s, runs the vendored [zsdr](third_party/zsdr/PROVENANCE.md)
  IEEE 802.15.4 O-QPSK PHY on chip, verifies FCS, and parses/decrypts MAC,
  Zigbee NWK, and APS frames.
- **Transmit & Real-Time MAC ACK (Path 2):** Modulates IEEE 802.15.4 PSDUs on
  chip and plays them through the ESP32-C3 DAC held-word register
  (`0x3fcb0000` + `rom_force_txon`), with hardware-timed immediate MAC ACKs
  (`~190 us` turnaround matching IEEE 802.15.4 `aTurnaroundTime = 192 us`)
  accepted by stock commercial Zigbee routers and coordinators.
- **Full Stack & Home Assistant Integration:** Joins live Zigbee 3.0 (R21/R22)
  and 2.4 GHz Zigbee 4.0 (Core R23.2 + BDB 3.1 + ZCL 8) networks, completes
  Trust Center link-key / Dynamic Link Key commissioning, and emulates a
  **SONOFF `SNZB-02`** temperature, humidity, and battery sensor
  (`tools/zigbee_snzb02.py`) that interviews, binds, configures reporting, and
  streams live telemetry into **Zigbee2MQTT** and **Home Assistant**.

See [docs/path1.md](docs/path1.md) for register-level design notes, SRAM ring
timings, RF measurements, and protocol details.

---

## Highlights & Capabilities

- **Contiguous multi-bank & 6.0 ms alternating RX on ESP32-C3:**
  - Four-bank sequential RF SRAM ring (`~3.29 ms`, 52,664 samples at 16 MS/s)
    for `ZBSNIFF`, `ZBTRIG`, and `ZBCAP2`.
  - Energy-triggered 6-phase alternating decimated capture (`ZBALTCAP` /
    `ZBTXRX`) ping-ponging two RF SRAM blocks while live-decimating to 4 MS/s,
    yielding **~6.0 ms** (~24,000 samples at 4 MS/s) — long enough to capture
    both a parent MAC ACK and a maximum-length 127-byte Zigbee PSDU.
- **Cycle-timed SDR TX & ~190 us Real-Time MAC ACK (`ZBACK` / `ZBTXZBACK`):**
  - `ZBTX FRAME` and `ZBTX BURST` modulate once with the zsdr 802.15.4 PHY and
    key single frames or firmware-timed bursts with microsecond gaps + jitter.
  - `ZBACK` / `ZBTXZBACK` poll PHY RSSI (`0x6001c06c`), decode incoming MAC
    headers early (`zb_onchip_decode_header`), synthesize a 5-byte ACK from a
    precomputed 16-nibble template in reserved SRAM (`0x3fcd6000`, `~18-30 us`),
    and key the ACK at `196 us` (`late=0`), using `force_txrx_off(1)` blanking
    to prevent the 10-25 ms PHY AGC/RSSI latch.
- **2.4 GHz Zigbee 4.0 (Core R23.2 + BDB 3.1 + ZCL 8) with Zigbee 3.0 fallback:**
  - Automatic protocol negotiation (`--zigbee-version auto|3.0|4.0`, default
    `auto`): R23 Beacon Appendix TLVs (TLV 70 + Global TLV 65), `--beacon-probe`
    active discovery, and NWK Commissioning (`0x0e`/`0x0f`, TLV 72 -> TLVs
    71 + 65) with automatic fallback to classic MAC Association.
  - BDB 3.1 pre-NWK-key Dynamic Link Key (DLK) negotiation using Curve25519
    (RFC 7748 X25519 + SPEKE over Curve25519) authenticated via install codes
    (`--install-code`, CRC-16/X-25 + AES-MMO-128) or passphrases (`--passphrase`),
    carried over R23 APS Relay (`0x11`/`0x12`).
  - R23 Node Descriptor (`stack_compliance_revision=23`), APS Extended Header
    fragmentation, Verified Frame Counter (`apsverfc=1`), and Security ZDO
    clusters (`0x0040..0x0047`).
- **ZDO, APS ACKs, ZCL 8 Reporting & Zigbee2MQTT / Home Assistant Sensor:**
  - ZDO `Node_Desc_rsp` (`0x8002`), `Power_Desc_rsp` (`0x8003`),
    `Simple_Desc_rsp` (`0x8004`), `Active_EP_rsp` (`0x8005`), and
    `Bind_rsp`/`Unbind_rsp` (`0x8021`/`0x8022`), plus unicast APS Data/Command
    ACKs and ZCL `Read Attributes` / `Configure Reporting` / `Report Attributes`.
  - Ready-to-run SONOFF `SNZB-02` (`eWeLink` / `TH01`) temperature, humidity,
    and battery sensor (`tools/zigbee_snzb02.py`) with automatic session
    persistence.

### Current Hardware Limits

- **Two-board pairing for live stock joins:** Live stock-network operation pairs
  two ESP32-C3 boards over USB — `/dev/ttyACM0` as the **joiner/transceiver**
  (`ZBTXZBACK` early header decode + real-time MAC ACK + `ZBTXRX` indirect key
  poll) and `/dev/ttyACM1` as the **companion sniffer** (`ZBALTCAP` 6.0 ms
  full-frame capture with `ZBRX OFF/ON` TX blanking). Passive sniffing
  (`zigbee_sniff.py`) and host capture (`esp_sdr_capture.py`) require only a
  single ESP32-C3.
- **Duty-cycled / triggered RX:** Un-gated `ZBSNIFF` decodes a ~3.29 ms window
  roughly every 9.6 ms (~34% duty cycle); active protocol flows use
  energy-triggered `ZBALTCAP`, `ZBTRIG`, and `ZBTXRX` windows.
- **2.4 GHz PHY only:** Sub-GHz Zigbee ("Suzi" 800/900 MHz) is out of scope
  because the ESP32-C3 RF front end operates on 2.4 GHz (channels 11-26,
  2405-2480 MHz).

---

## Requirements

- **Hardware:**
  - 1x ESP32-C3 board (e.g. Seeed XIAO ESP32-C3, native USB Serial/JTAG
    `303a:1001`) for passive sniffing or IQ capture.
  - 2x ESP32-C3 boards (`/dev/ttyACM0` + `/dev/ttyACM1`) for live Zigbee
    joining, Zigbee2MQTT / Home Assistant sensor emulation, or local
    coordinator-to-joiner testing.
- **Host software:**
  - Linux with Python 3.10+ (**zero third-party pip dependencies**; uses standard
    library `termios` and pure-Python Zigbee crypto).
  - C11 compiler (`cc` / `gcc` / `clang`) and `make` for the host decoder and
    unit test suite.
- **Firmware build:**
  - ESP-IDF v6.2 (pinned target metadata in `firmware/firmware-targets.json`;
    `esp-dsp` is vendored in `firmware/components/esp-dsp`).

---

## Build and Test (Host & Protocol Suite)

```sh
git clone https://github.com/Dschorim/esp32-zigbee.git
cd esp32-zigbee
make
make test
```

`make test` builds and runs:
- **6 C test binaries:** synthetic 16 MS/s `CAP16`/`CAP20` captures with
  CFO/DC/AWGN and CRC32 checks, maximum 127-byte PSDU PHY round-trips, IEEE
  802.15.4 MAC parser/builders, Zigbee NWK/APS header parsers, FIPS-197 AES-128
  & CCM*, Ember/R23 security vectors, and join payload helpers.
- **96 Python unit, firmware-command & PTY integration tests (`tests/` +
  `firmware/tests/`):** pure-Python crypto/TLV/Curve25519
  SPEKE/ZDO/ZCL codecs, serial capture & sniffer mocks, router-hopped real-time
  ACK joins, end-to-end Zigbee 4.0 + Zigbee 3.0 fallback RF-bridge flows, and
  full Zigbee2MQTT `SNZB-02` interview, binding, reporting, and session resume.

---

## Building and Flashing the ESP32-C3 Firmware

The custom ESP32-C3 Zigbee SDR firmware lives in `firmware/` (built on top of
ESP-SDR with on-chip Zigbee additions in `firmware/main/zb_*.{c,h}` and
`firmware/main/targets/esp32c3/receiver.c`):

```sh
cd firmware
source /path/to/esp-idf/export.sh
idf.py -B build -DIDF_TARGET=esp32c3 build
idf.py -B build -p /dev/ttyACM0 flash
```

Flash both boards (`/dev/ttyACM0` and `/dev/ttyACM1`) with the same image when
running two-board join or sensor workflows. Optional low-level SRAM/clock probe
commands (`RINGPROBE`, `DUMPPROBE`, `LOWRATE`, etc.) can be enabled with
`-DSAMPLE_RATE_PROBE=ON -DRING_PROBE=ON` and are not required for normal use.

---

## Usage

### 1. Sniff Zigbee Channels On-Chip (Single Board)

```sh
python3 tools/zigbee_sniff.py --port /dev/ttyACM0 \
  --channels 11-26 --dwell 6
```

Tunes each Zigbee channel (`2405 + 5 * (ch - 11)` MHz), runs `ZBSNIFF 0`
on chip, streams decoded `ZBFRAME` lines, and prints per-channel `ZBSTAT`
totals. Useful flags: `--channels 11 15 20 25`, `--show-bad`, `--max-frames N`,
`--log frames.log`.

Example decoded frame:

```text
ZBFRAME fcs=ok len=12 lqi=205 start=3274 end=5578 type=cmd cmd=data-request
  seq=117 ackreq=1 pan=0x8db8 dst=0xa48a src=0x28ca plen=1
  psdu=638875b88d8aa4ca28047f57
```

### 2. Zigbee2MQTT & Home Assistant Sensor (`SONOFF SNZB-02`)

`tools/zigbee_snzb02.py` emulates a battery-powered **SONOFF `SNZB-02`**
(`eWeLink` / `TH01`) temperature and humidity sensor on endpoint 1:

- Picks realistic, physically consistent static CR2450 `battery` (%) and
  `voltage` (mV) values once at startup (`genPowerCfg` `0x0001`).
- Completes the full Zigbee2MQTT interview and `configure()` sequence
  (`Node_Desc`, `Power_Desc`, `Active_EP`, `Simple_Desc`, `genBasic` reads,
  `Bind_req` `0x0021`, and ZCL `Configure Reporting` `0x06`).
- Streams smooth, psychrometrically consistent `temperature` (°C) and
  `humidity` (%RH) demo curves via periodic ZCL `Report Attributes` (`0x0A`)
  while polling the parent between reports.
- Persists session keys, short address, frame counters, and static battery
  telemetry to `.snzb02_session.json` (`0600` permissions, gitignored) so
  subsequent runs resume without re-pairing.

**Dry-run curve & payload preview (no radio hardware needed):**

```sh
python3 tools/zigbee_snzb02.py --preview 8 --report-interval 15
```

**Initial join & live telemetry stream (enable Permit Join in Zigbee2MQTT first):**

```sh
python3 tools/zigbee_snzb02.py \
  --port /dev/ttyACM0 \
  --sniff-port /dev/ttyACM1 \
  --channel 11 \
  --pan <pan_id> \
  --dst <parent_short_addr> \
  --report-interval 10 \
  --curve-period 300
```

**Resume streaming later (no Permit Join needed once paired):**

```sh
python3 tools/zigbee_snzb02.py --port /dev/ttyACM0 --sniff-port /dev/ttyACM1
```

Pass `--rejoin` to ignore `.snzb02_session.json` and pair as a fresh device, or
customize curves with `--temp-center`, `--temp-swing`, `--hum-center`,
`--hum-drift`, `--battery-pct`, and `--voltage-mv`.

### 3. Generic Zigbee 3.0 / 4.0 Network Join & Active Probing

Scan active beacons on a channel:

```sh
python3 tools/zigbee_active.py --port /dev/ttyACM0 beacons --channel 11
```

Join a stock coordinator or router using two ESP32-C3 boards (enable Permit
Join on your network first and use a fresh `--ext` IEEE address per new join
attempt):

```sh
python3 tools/zigbee_active.py --port /dev/ttyACM0 join \
  --channel 11 --pan <pan_id> --dst <parent_short_addr> \
  --ext 0x348d13fffe100001 --capability 0x80 \
  --ack --sniff-port /dev/ttyACM1 \
  --ack-thr 45 --sniff-trig-thr 45 --key-trig-ms 400 --key-trig-thr 45
```

### 4. Local Two-Board Zigbee 4.0 / 3.0 Testbench (No External Hub Needed)

Run `tools/zigbee_coord.py` as a local Trust Center coordinator on
`/dev/ttyACM1` and `tools/zigbee_active.py` on `/dev/ttyACM0` (for example on a
quiet channel such as 21 = 2455 MHz) to test Core R23.2 NWK Commissioning,
APS-relayed Curve25519 SPEKE DLK, ZCL 8, and Security ZDO interviews:

```sh
# Terminal 1 — Coordinator on /dev/ttyACM1:
python3 tools/zigbee_coord.py --port /dev/ttyACM1 \
  --channel 21 --pan 0x1a2b --ext 0x00124b0000000001 \
  --joiner-ext 0x348d13fffe11496d --join-short 0x1234 \
  --zigbee-version 4.0 \
  --install-code 83fed3407a939723a5c639b26916d505c3b5 \
  --rx-mode alt --alt-thr 45 --alt-ms 80 \
  --strict-ack --frame-log /tmp/r23_frames.log

# Terminal 2 — Joiner on /dev/ttyACM0 (auto-detects R23 via beacon probe):
python3 tools/zigbee_active.py --port /dev/ttyACM0 join \
  --channel 21 --pan 0x1a2b --dst 0x0000 --ext 0x348d13fffe11496d \
  --zigbee-version auto --beacon-probe \
  --install-code 83fed3407a939723a5c639b26916d505c3b5 \
  --ack --sniff-log /tmp/r23_frames.log \
  --ack-tx-repeat 16 --poll-repeat 8 --post-tail-seconds 6
```

### 5. Host IQ Capture & Offline Decode

Raw `CAP16`/`CAP20` snapshots from stock or custom ESP-SDR firmware can also be
saved to disk and decoded on the host:

```sh
python3 tools/esp_sdr_capture.py \
  --port /dev/ttyACM0 --channel 15 --out captures/ch15_cap16.dat

./build/zbdecode --format cap16 --rate 16 captures/ch15_cap16.dat
```

`tools/zigbee_scan.py` automates multi-channel host-decoded sweeps over saved
captures.

---

## Custom Firmware CLI Commands

| Command | Description |
| --- | --- |
| `ZBSNIFF <captures> [rate_hz] [show_bad] [min_rssi]` | Repeat four-bank (~3.29 ms) capture + decode (`0` = until serial byte); `min_rssi` skips idle windows |
| `ZBSNIFFC <captures> [rate_hz] [show_bad] [min_rssi]` | High-duty compact (~2.55 ms) ring sniffer |
| `ZBALTCAP [show_bad] [thr] [ms]` | Energy-triggered 6.0 ms alternating decimated capture (~24,000 4 MS/s samples; fits ACK + 127B PSDU) |
| `ZBTXRX <hex> <freq> <amp> <delay_us> <ms> <thr> [min_len] [show_bad] [ed2]` | Transmit one PSDU and immediately run energy-gated `ZBALTCAP` loops to capture indirect responses |
| `ZBTRIG <ms> [thr] [show_bad]` | Energy-triggered ~3.55 ms four-bank capture starting on RSSI threshold |
| `ZBACK <ms> <freq> <pan> <ext> <short> <amp> [thr] [flags] [nwords]` | Real-time MAC ACK listener (~190 us turnaround); `flags`: bit 0 PAN-only ext-cmd, bit 1 `ultra_ext_cmd`, bit 2 exit on first ACK |
| `ZBTXZBACK <hex> <freq> <amp> <delay_us> <ms> <pan> <ext> <short> <thr> [flags] [nwords]` | Transmit one PSDU, blank RX for 680 us post-TX, emit `ZBTXZBACK TX`, and enter `ZBACK` in one command |
| `ZBRX OFF` / `ZBRX ON` | Gate RF front end via `force_txrx_off(1/0)` + `fast_rx_restore()` for companion sniffer blanking |
| `ZBKEY CLEAR \| LINK <hex> \| NWK <hex> \| TC <hex>` | Configure link key, network key, and Trust Center IEEE address for on-chip decryption |
| `ZBTX FRAME <hex> [freq] [amp] [mode] [delay_us] [sniff]` | Modulate PSDU (appending FCS), transmit via held-word DAC, and capture immediate ACK window |
| `ZBTX BURST <hex> [freq] [amp] [mode] [delay_us] [count] [gap_us] [jitter_us]` | Modulate once and key `count` copies in firmware with microsecond gap + LCG jitter |
| `ZBCAP2 [rate_hz] [show_bad]` / `ZBCAPC` | Single full or compact ring capture with bank stitch diagnostics |
| `ZBSCAN <snapshots> [rate_hz] [show_bad]` | Stock 1.024 ms snapshot-mode channel scan (`0` = until serial byte) |
| `ZBRAW <rate_hz>` | Stream one raw 10-bit IQ snapshot for host diagnostics |
| `ZBED <ms> [thr]` | Poll PHY RSSI/CCA registers for energy detection |
| `ZBSTAT?` | Print cumulative PHY/MAC frame and CPU cycle counters |

---

## Repository Layout

- `firmware/` — ESP-IDF firmware based on ESP-SDR (`firmware/components/esp-dsp` vendored):
  - `firmware/main/targets/esp32c3/receiver.c` — C3 four-bank ring, 6.0 ms `ZBALTCAP`/`ZBTXRX`, real-time `ZBACK`/`ZBTXZBACK`, `ZBRX OFF/ON`, and held-word DAC TX.
  - `firmware/main/zb_onchip.c`, `zb_onchip.h` — On-chip 4x decimator, early header decoder, zsdr PHY wrapper, and `ZBFRAME` emitter.
  - `firmware/main/zb_mac.h`, `zb_nwk.h`, `zb_join.h` — IEEE 802.15.4 MAC, Zigbee NWK/APS, Beacon Appendix TLV, and commissioning parsers/builders.
  - `firmware/main/zb_aes.c/.h`, `zb_ccm.c/.h`, `zb_sec.c/.h` — AES-128, CCM*, AES-MMO, key-transport derivation, and NWK/APS frame security.
- `host/` — Host `CAP16`/`CAP20` capture loader, FIR decimator, and `zbdecode` CLI (`zbdecode.c`, `zbdecode.h`, `zbdecode_main.c`).
- `third_party/zsdr/` — Vendored portable IEEE 802.15.4 PHY from zsdr (`PROVENANCE.md`).
- `tools/` — Zero-dependency Python 3 host tools:
  - `tools/zigbee_snzb02.py` — SONOFF `SNZB-02` sensor emulator for Zigbee2MQTT & Home Assistant.
  - `tools/zigbee_active.py` — Active MAC prober and Zigbee 3.0 / 4.0 joiner state machine.
  - `tools/zigbee_coord.py` — Two-board Zigbee 3.0 / 4.0 Trust Center coordinator test peer.
  - `tools/zigbee_crypto.py` — Pure-Python AES-128, CCM*, AES-MMO, Curve25519 SPEKE DLK, R23 TLV, ZDO, APS ACK, and ZCL 8 codecs.
  - `tools/zigbee_sniff.py` — On-chip multi-channel Zigbee sniffer and logger.
  - `tools/zigbee_scan.py` — Host-decoded saved-capture channel scanner.
  - `tools/esp_sdr_capture.py` — Serial framing helper and `CAP16`/`CAP20` snapshot recorder.
- `tests/` — C unit tests (`test_zb*.c`) and Python unit / PTY RF-bridge integration suites (`test_*.py`).
- `docs/path1.md` — Detailed hardware architecture, RF SRAM timing analysis, and live capture/join measurements.

---

## License

[GPL-3.0-or-later](LICENSE), matching upstream ESP-SDR and the vendored
[zsdr](third_party/zsdr/PROVENANCE.md) IEEE 802.15.4 PHY.
