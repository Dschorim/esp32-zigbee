# Path 1: pure-C3 Zigbee receiver / sniffer

## Scope

Path 1 uses the ESP32-C3 as an SDR receiver for IEEE 802.15.4 / Zigbee and is
the receive side of Path 2:

1. **Host decode (done):** capture IQ from a C3 running ESP-SDR and decode on
   a PC with the zsdr 802.15.4 PHY.
2. **On-C3 batch decode (done):** run unpack/decimation, PHY, FCS and MAC
   parsing in C3 firmware and print frames over USB Serial/JTAG.
3. **Longer capture via four-bank ring (done):** use both halves of the
   reserved C3 RF SRAM block plus the adjacent block to get a contiguous
   ~3.29 ms window.
4. **Sniffer loop, triggered ring, and 6.0 ms alternating capture (done):**
   repeat capture+decode in firmware (`ZBSNIFF`), skip empty decodes with a
   peak-RSSI gate, capture energy-triggered ~3.55 ms four-bank windows
   (`ZBTRIG`), and ping-pong two RF SRAM blocks with on-the-fly 4x decimation
   (`ZBALTCAP` / `ZBTXRX`) for a contiguous **~6.0 ms** (~24,000 samples at
   4 MS/s) window that fits a MAC ACK plus a maximum-length 127-byte PSDU.
5. **Path 2 TX, real-time MAC ACK, and live stock Zigbee 3.0 join (done):**
   held-word DAC TX, NWK/APS crypto and header parsing, hardware-timed
   real-time MAC ACKs (`ZBACK` / `ZBTXZBACK`, ~190 us turnaround matching IEEE
   802.15.4 `aTurnaroundTime`), `force_txrx_off(1)` RX blanking to prevent the
   10-25 ms AGC/RSSI latch, a local strict two-board Trust Center test flow,
   and a completed live stock Zigbee 3.0 R21+ join (Association through Trust
   Center link-key Confirm Key) on channel 11.
6. **2.4 GHz Zigbee 4.0 (Core R23.2 + BDB 3.1 + ZCL 8) & Z2M/HA sensor layer
   (done):** R23 Beacon Appendix & NWK Commissioning (`0x0e`/`0x0f`),
   Curve25519 SPEKE Dynamic Link Key negotiation over APS Relay (`0x11`/`0x12`),
   Security ZDO (`0x0040..0x0047`), ZDO `Power_Desc_rsp` / `Bind_rsp`, APS
   unicast ACKs, ZCL `Configure Reporting` / `Report Attributes`, and
   `tools/zigbee_snzb02.py` (SONOFF `SNZB-02` temperature/humidity/battery
   sensor for Zigbee2MQTT & Home Assistant).

## Ring capture on the C3

### Why stock snapshots are short

The C3 dump engine snapshots at 80, 40 or 16 MS/s. At 16 MS/s the hardware
buffer is 64 KiB = 16,384 samples = 1.024 ms. Snapshot counts above 16,384
never set the done flag; only the lower half fills. Lowering the CPU/APB clock
below 80 MHz is not usable because the modem requires a >= 80 MHz APB clock. No
C3 equivalent of `phy_adc_rate_set` (C5) was found, and the low-rate PHY bits,
NRX dump config bits and ADC divider codes tested did not change the dump
rate. Therefore 16 MS/s is the minimum valid rate.

### Four-bank sequential ring

The current firmware extends the original two-bank ring to four sequential
banks, giving a contiguous **~3.29 ms** window (52,664 samples at 16 MS/s).
The reserved RF SRAM blocks are selected through the owner bits in
`0x600c1020`: bit 0 = block 0 (`0x3fc80000`), bit 1 = block 1
(`0x3fca0000`), bit 2 = block 2 (`0x3fcc0000`), and bit 3 = the upper 64 KiB
half of the selected block. A block owned by the RF engine is inaccessible to
the CPU, so no heap or ROM calls may run during ownership switches.

The capture starts on the upper half of block 1 (`0x3fcb0000`, owner `2|8`),
waits for one full ring wrap, then switches at ring-index alignment windows
through block 1 lower (`0x3fca0000`, owner `2`), block 2 lower (`0x3fcc0000`,
owner `4`), and the reserved 32 KiB block 2 upper (`0x3fcd0000`, owner `4|8`,
ending at `0x3fcd8000`). The ring index (`0x60033d60`) continues across every
switch. Each segment's first overwritten sample is found from sentinel marks
(`delay`, `delay2`, `delay3`), and the four segments are stitched in
chronological order:

```text
upper[16384] + block1_lower[lower_n] + block2_lower[third_n] + fourth[fourth_n]
```

Typical four-bank capture on a board (160 MHz CPU, 16 MS/s):
`k=4003 delay=2 lower_n=16011 third_start=3630 third_n=13267 delay2=11
fourth_start=513 fourth_n=7001 delay3=1 total=52663`. The fourth bank is capped
at 32 KiB because expanding it further starved the heap and broke USB serial
init; the 512-640 ring-index switch window is near-optimal. The extended fourth
bank holds a full 90-byte Zigbee PSDU (~3.07 ms) inside the ~3.29 ms window.

The original two-bank description below remains useful for the ownership and
delay mechanics:

The reserved RF SRAM is one 128 KiB block at `0x3fca0000-0x3fcc0000` with two
64 KiB halves: lower `0x3fca0000` and upper `0x3fcb0000`. The C3 circular ring
mode writes a 16,384-word ring and advances a shared write-index register
(`0x60033d60`); the SRAM owner register (`0x600c1020`) bit 3 selects which
half the engine writes.

The custom `zb_ring2_capture()` does:

1. Mark the lower half with a sentinel (`0xa5c33c5a`) and start circular dump
   mode (16 MS/s) on the upper half.
2. Wait 1.125 ms (180,000 CPU cycles) so the entire upper ring is filled.
3. Read the ring index `k0`, then switch the SRAM owner bit 3 to the lower
   half. The ring index continues; the engine writes the next samples into the
   lower half at the continuing index.
4. Wait until ~16,000 lower samples have been written, stop the engine and
   restore the SRAM owner. No CPU reads happen while the engine owns the block.
5. Scan the sentinel-marked lower half to find the first overwritten word.
   Between the index read and the SRAM owner write taking effect, the CPU/MMIO
   race lets a small number of samples (observed 1, occasionally more just
   after boot) land in the upper ring end. This measured `delay` gives the
   exact chronological start index `k = k0 + delay`.
6. The contiguous stream is:

   ```text
   upper[(k + 0) & mask], ..., upper[(k + 16383) & mask],
   lower[(k + 0) & mask], ..., lower[(k + lower_n - 1) & mask]
   ```

   where `lower_n` excludes the `delay` samples written before the switch.
   The PHY is fed one continuous receiver state across both segments, so
   frames can cross the bank boundary.

**Single-block ownership and two-block ping-pong live decimation.** The owner
bits work on whole 128 KiB blocks (bit 0 = `0x3fc80000`, bit 1 = `0x3fca0000`,
bit 2 = `0x3fcc0000`), and the CPU loses access to the entire owned block, not
just the 64 KiB half being written. While the engine owns a block, CPU reads
anywhere in that block return a repeating garbage pattern and writes are lost
(verified with controlled bank markers for owner values 0, 2, 8, and 0xa).

However, because block 1 (`0x3fca0000..0x3fcc0000`) and block 2
(`0x3fcc0000..0x3fcd8000` reserved) are distinct 128 KiB blocks, the CPU **can**
live-decimate the inactive block while the dump engine fills the active block
(see the alternating capture section below).

Measured two-bank result (160 MHz CPU, 16 MS/s):

- `ZBCAP2` returns `total=32384` input samples (~2.024 ms), with `delay=1`
  in steady state and `k=1617` for the fixed wait loop. The first capture after
  boot or a channel retune can show a larger delay (observed 11–17 samples);
  following captures settle to `delay=1`.
- Average adjacent-sample squared difference at the corrected join is
  `join/avg ≈ 0.99` over 500 captures, confirming sample continuity. The
  per-capture ratio is a single-sample statistic with high variance; its mean
  over many captures is the meaningful check. If the join were off by one
  sample, the ratio would be much larger.
- Real channel-11 frames have been decoded with `fcs=ok` across the join
  (for example `start=3836 end=6140`, where the 4 MS/s stream boundary is at
  sample 4096).

### 6.0 ms alternating decimated capture (`ZBALTCAP` / `ZBTXRX`)

`zb_alt_capture_impl()` exploits this two-block separation across 6 phases of
`ZB_ALT_D = 16,000` raw 16 MS/s samples (~1.0 ms/phase):

- Odd phases: the RF dump engine owns **block 1** (`owner_base | 2 | 8`) and
  writes 16 MS/s IQ into block 1 upper (`0x3fcb0000`). Simultaneously, the CPU
  owns **block 2**, reads the previous even phase from block 2 lower
  (`0x3fcc0000`), boxcar-decimates 4x to 4 MS/s, and stores the 16 KiB output
  slot in block 2 upper (`0x3fcd0000` or `0x3fcd4000`).
- Even phases: the RF dump engine owns **block 2** (`owner_base | 4`) and
  writes 16 MS/s IQ into block 2 lower (`0x3fcc0000`). Simultaneously, the CPU
  owns **block 1**, reads the previous odd phase from block 1 upper
  (`0x3fcb0000`), boxcar-decimates 4x to 4 MS/s, and stores the 16 KiB output
  slot in block 1 lower (`0x3fca0000`, `0x3fca4000`, `0x3fca8000`, or
  `0x3fcac000`).
- Sentinel bands (`ZB_ALT_MARK_PRE=128`, `ZB_ALT_MARK_POST=384`) around each
  phase switch measure the exact switch delay (`d2..d6`), carrying partial
  4-sample groups across boundaries so the 6 output slots form one contiguous
  **~6.0 ms** stream (~24,000 samples at 4 MS/s, `ovf=0`, `dec_cyc ~125k` per
  segment vs `160k` cycles per 1.0 ms phase).

A 6.0 ms window easily fits a parent MAC ACK plus a maximum-length 127-byte
Zigbee PSDU (~4.26 ms) in a single energy-triggered capture. Over-the-air tests
on channel 21 confirmed 5/5 decode on ACK + 90-byte frame pairs with `ZBALTCAP`
vs 2/5 with the 3.55 ms `ZBTRIG` ring. `ZBTXRX` wraps a Data Request TX
followed directly by energy-gated `ZBALTCAP` loops (`ed2` precheck skips quiet
triggers without full PHY decode) to pull queued indirect Transport Key frames
on the joiner itself.

### Timing and duty cycle

Current four-bank measurements (52,663 input samples): decimation
`dec_cyc≈418k` cycles ≈2.6 ms and PHY `phy_cyc≈538k` cycles ≈3.36 ms at
160 MHz, giving ~9.6 ms per `ZBSNIFF` capture+decode cycle (~34% capture
duty). The two-bank numbers below are from the earlier version and remain
comparable.

Per two-bank cycle on the C3 (frame decode state reset per capture; positions
are relative to the capture):

| Stage | Time / cycles |
| --- | --- |
| Sentinel fill + upper fill wait + lower capture | ~2.15 ms |
| Decimation to 4 MS/s (`dec_cyc`, 32,384 inputs) | ~256k cycles ≈ 1.60 ms (~7.9 cycles/input) |
| zsdr PHY (`phy_cyc`, 8,096 4MS/s samples) | ~328k cycles ≈ 2.05 ms (~40.5 cycles/sample) |
| Total per `ZBSNIFF` capture (firmware loop) | ~6.15 ms |

`ZBSNIFF 0` therefore yields ~160 captures/s, i.e. ~33% RF capture duty cycle
over a channel. Stock host-driven snapshots were ~2.1%. The PHY and decimator
together cost ~3.65 ms per 2.024 ms of RF data, so true gapless real-time RX
would need roughly a 1.8x faster decode or a fast preamble/energy prefilter.
For sniffing, the duty-cycled ring loop is the practical Path 1 mode.

## On-chip decode details

`firmware/main/zb_onchip.c`:

- Unpacks raw dump words: I = bits 0..9, Q = bits 10..19, negated to undo
  ESP-SDR's `(I, -Q)` convention, scaled to roughly +/-2048.
- Boxcar-decimates 16 MS/s to 4 MS/s in blocks of 1024 output samples. For the
  ring segments it rotates over the cyclic 16,384-word ring and handles the
  wrap per 4-sample group.
- Runs the vendored zsdr PHY (`third_party/zsdr/ieee154_phy.c`) with one
  receiver state per capture. `pos`/`n_total` are reset per capture so frame
  `start`/`end` positions are relative to that 2.024 ms window.
- Tracks `frames_good/bad`, PHY preamble/SFD/PSDU/drop counters and
  `dec_cycles`/`phy_cycles` in `ZBSTAT`.

`firmware/main/zb_mac.h` parses the 802.15.4 MAC header from the PSDU
(including FCS): frame type, sequence number, PAN ID compression, short or
extended destination/source addresses, and MAC command identifiers. `ZBFRAME`
lines include `type=`, `seq=`, `pan=`, `dst=`, `src=`, `ackreq=`, `pending=`,
`sec=`, `span=`, `plen=`, plus `cmd=data-request` (etc.) for MAC commands.

`firmware/main/zb_nwk.h` parses the Zigbee NWK header inside MAC data frames:
frame type/version, destination/source NWK addresses, radius/sequence, optional
extended addresses, multicast/source-route fields, security and end-device
flags, and NWK command names. Together with `firmware/main/zb_ccm.c`,
`firmware/main/zb_sec.c`, and `firmware/main/zb_join.c`, the firmware decrypts
NWK-secured and APS-secured frames on chip when keys are loaded via `ZBKEY`
(default `ZigBeeAlliance09` link key, `ZBKEY NWK`, `ZBKEY LINK`, `ZBKEY TC`),
printing `dec=1`/`apsdec=1` and parsed Transport Key / ZDO / APS command fields.
`zb_onchip_decode_header()` runs an early streaming decode over short 128-sample
blocks (aborting early if no PHR appears within ~1120 samples) so `ZBACK` /
`ZBTXZBACK` can validate the MAC header and schedule a real-time ACK before the
incoming frame even finishes over the air.

## Real hardware results

Channel 11 (2405 MHz), custom firmware, earlier two-bank capture:

```text
ZBFRAME fcs=ok len=5 lqi=230 start=2308 end=3716 type=ack seq=155 plen=0
  psdu=02009be29f
ZBFRAME fcs=ok len=12 lqi=205 start=4821 end=7125 type=cmd seq=93 ackreq=1
  pan=0x8db8 dst=0x78ff src=0x663c plen=1 psdu=63885db88dff783c66044316
ZBFRAME fcs=ok len=12 lqi=155 start=3836 end=6140 type=cmd seq=112 ackreq=1
  pan=0x8db8 dst=0x75b0 src=0xa81f plen=1 psdu=638870b88db0751fa804da86
```

The last frame crosses the upper/lower bank join at output sample 4096 and
still passes FCS. A 30-second channel-11 capture with `ZBCAP2` saw 4,258
captures and 19 frames (ACKs and 12-byte MAC command frames from PAN
`0x8db8`). A 90-second channel-11 sniff saw 105 frames in 14,257 captures and
caught the network's longer traffic as well:

```text
ZBFRAME fcs=ok len=5 lqi=255 start=6202 end=7610 type=ack seq=206 plen=0
  psdu=0200ceca9a
ZBFRAME fcs=ok len=12 lqi=205 start=3274 end=5578 type=cmd cmd=data-request
  seq=117 ackreq=1 pan=0x8db8 dst=0xa48a src=0x28ca plen=1
  psdu=638875b88d8aa4ca28047f57
ZBFRAME fcs=ok len=51 lqi=205 start=704 end=8000 type=data seq=239
  pan=0x8db8 dst=0xffff src=0x7008 plen=40 nwk=cmd nver=2
  ndst=0xfffc nsrc=0x0000 nrad=29 nseq=181 nsec=1
  nsrcieee=7cc6b6fffec9df69
  psdu=4188efb88dffff08700912fcff00001db569dfc9feffb6c67c28a9e64b00f6ae4cfeffc082f0009966086380da7ba36efd4624
ZBFRAME fcs=ok len=53 lqi=205 start=301 end=7853 type=data seq=84
  ackreq=1 pan=0x8db8 dst=0x0000 src=0x75b0 plen=42 nwk=data nver=2
  ndst=0x0000 nsrc=0x75b0 nrad=30 nseq=22 ndisc=1 nsec=1
  psdu=618854b88d0000b07548020000b0751e162854ec550000720bfeff45fdf0003af8226a66e368ce79aa851007e294888f39f1d744d9
```

The last two are typical Zigbee PRO traffic: NWK-secured payloads with only
the NWK header (and extended source / auxiliary security header) in cleartext.
Channel activity was sparse on the other 15 channels in a short sweep; channel
11 carries the network in this environment.

## Path 2 transmit (working)

The C3 can radiate IEEE 802.15.4 frames from the same SDR front end:

- The DAC replay engine is held on one register (`count=1`, hold bit 19, RUN
  bit 31) while the CPU writes each sample to `0x3fcb0000` on a cycle-timed
  schedule. This is the SP8ESA/ESP32-DATV held-word method. TX is keyed with
  `rom_force_txon(1)` after the DATV-exact RX setup, and the source waveform
  lives in the upper bank above word 0 so CPU reads do not alias the held DAC
  word.
- `ZBTX FRAME <hex> [freq] [amp] [mode] [delay_us]` modulates the PSDU with
  the zsdr PHY at 4 MS/s (40 CPU cycles/sample at 160 MHz), waits 50 us for
  RF/PA settling, transmits, then immediately re-enables RX and captures
  1.024 ms to catch the ACK.
- **Frequency matters:** Zigbee channel 11 is **2405 MHz**. 2462 MHz is the
  Wi-Fi channel-11 centre, 57 MHz away. An earlier series of TX tests used
  2462 MHz and saw no ACKs; retransmitting the same frames on 2405 MHz got a
  matching stock ACK for every fresh sequence number (18/18) in all tested
  TX/RX mode combinations. `tools/zigbee_active.py` maps Zigbee channel
  numbers to frequencies to avoid this mistake.
- MAC beacon requests sent on 2405 MHz receive stock Zigbee PRO beacons.
  The on-chip parser reports the superframe bits (`permit`, `pcoord`) and
  beacon payload (`prof=2 ver=2`, router/end-device capacity, device depth,
  extended PAN `140f5c3661f3353f`, update ID).
- `ZBTX BURST <hex> [freq] [amp] [mode] [delay_us] [count] [gap_us] [jitter_us]`
  modulates once and keys/unkeys `count` copies with microsecond gaps plus LCG
  jitter; mode bit 4096 skips the per-copy CCA. This makes 64-256 copy bursts
  cheap enough to phase-randomize against a duty-cycled receiver.
- **Real-time MAC ACK (`ZBACK` / `ZBTXZBACK`) and AGC/RSSI blanking:**
  - `zback_listen()` polls the PHY RSSI status register (`0x6001c06c`),
    captures a short header snapshot (`nwords = 6144` for 27-byte ext-dst
    association responses, `8192` for short-dst frames), runs
    `zb_onchip_decode_header()`, synthesizes a 5-byte MAC ACK from a
    precomputed 16-nibble symbol template in reserved fourth-bank SRAM
    (`0x3fcd6000`, 4.2 KB, `mod_cyc ~3.7k-5.1k` ≈ 23-32 us), and keys the DAC
    at `frame_end + 196 us` (matching IEEE 802.15.4 `aTurnaroundTime` = 192 us
    plus a +4 us calibration offset for stock EFR32/Ember Imm-ACK timing;
    measured `late=0`, `ackoff_cyc ~90k-92k` across 27-90 byte frames).
  - `ZBTXZBACK` transmits a single PSDU and enters `zback_listen()` inside the
    same firmware command (no host/USB round trip). Immediately after TX it
    asserts `force_txrx_off(1)` across a **680 us** post-TX skip (covering TX
    ringdown and the parent's immediate MAC ACK at ~192..544 us) before
    releasing `force_txrx_off(0)` + `fast_rx_restore()`, and also asserts
    `force_txrx_off(1)` for **80 us** after every transmitted ACK. Without this
    hardware blanking, TX ringdown or a strong parent ACK latches the PHY
    AGC/RSSI register high for 10-25 ms and blinds subsequent triggers.
  - `ZBTXZBACK` `flags`: bit 0 relaxes extended-destination MAC command
    matching to PAN-only (needed for Association Responses before our short
    address is assigned), bit 1 enables `ultra_ext_cmd` fast header matching,
    and bit 2 exits `zback_listen` immediately after the first transmitted ACK
    (default `--ack-flags-ext 7` during association, `0` after association).
  - `ZBRX OFF` / `ZBRX ON` expose the same `force_txrx_off(1/0)` +
    `fast_rx_restore()` blanking to the sniffer board. `SnifferThread` in
    `tools/zigbee_active.py` pauses the sniffer with `ZBRX OFF` across the
    joiner's TX and resumes on `ZBTXZBACK TX` by writing
    `ZBRX ON\nZBALTCAP 0 <thr> <batch_ms>\n` in a single pipelined USB write,
    waking clean with a 6.0 ms capture window.

### Live stock Zigbee 3.0 join proof

With `/dev/ttyACM0` running the joiner (`ZBTXZBACK` + `ZBTXRX`) and
`/dev/ttyACM1` running the sniffer (`--sniff-mode alt`, `ZBALTCAP`), the pure
ESP32-C3 stack completed a full Zigbee 3.0 R21+ join on a live production
network on channel 11 (2405 MHz, PAN `0x8db8`, extended PAN
`140f5c3661f3353f`) through a stock router (`0x75b0`, ext `f0fd45fffe0b7200`)
to the stock Trust Center coordinator (`0x0000`, ext `7cc6b6fffec9df69`):

1. **MAC Association:** Association Request -> Data Request poll -> 27-byte
   Association Response (`status=success`, assigned `short_addr=0x2a6c`), ACKed
   in real time by `ZBTXZBACK` (`late=0`, `ackoff_cyc=90352`).
2. **Network Transport Key:** Data Request poll via `ZBTXRX` captured the
   queued 73-byte Transport Key (`tkeytype=1`, `apsdec=1`, decrypted under
   `ZigBeeAlliance09`) on poll round 0; the follow-up `ZBTXZBACK` poll ACKed
   the retransmitted 73-byte key in real time (`late=0`, `ackoff_cyc=91140`)
   and loaded `ZBKEY NWK OK` and `ZBKEY TC OK`.
3. **Device Announce & ZDO Node Descriptor:** NWK-secured end-device Device
   Announce (`mac_dst=0x75b0`, `nwk_dst=0xfffd`, `aps_fc=0x08`,
   `capability=0x80`) elicited a router-forwarded ZDO Node Descriptor Request
   (`cluster=0x0002`, `tsn=10`, `nsrc=0x0000`, NWK-secured by router `0x75b0`),
   ACKed `late=0` and answered with a Node Descriptor Response (`nwk_dst=0x0000`,
   `mac_cap=0x80`). The stock coordinator accepted the response and advanced to
   ZDO Active Endpoints Request (`cluster=0x0005`).
4. **R21+ Trust Center Link-Key Update:** Joiner sent APS Request Key
   (`nwk_dst=0x0000`, key type `0x04`); parent delivered the 90-byte unique TC
   Link Key (`tkeytype=4`, `len=90`), ACKed in real time by `ZBTXZBACK`
   (`late=0`, `ackoff_cyc=90774`) and decoded cleanly by `--sniff-mode alt`
   (`ZBALTCAP`, `start=0 end=12190`). Joiner sent APS Verify Key (`HMAC-MMO`
   over the new link key) and received the stock Trust Center's Confirm Key
   (`status=0`, `type=4`, `ok=True`, `ZBKEY LINK OK`, `confirmed=1`), exiting
   with `join: complete`.

Local two-board regression testing uses `tools/zigbee_coord.py --strict-ack
--frame-log` on `/dev/ttyACM1` and `tools/zigbee_active.py join --ack
--sniff-log --ack-tx-repeat 16` on `/dev/ttyACM0` on quiet channel 21
(2455 MHz); every strict-ACK exchange (Association Response, Node Descriptor
Request, 90-byte TC Link Key, Confirm Key) passes on attempt 1 with
`complete=1`.

### 2.4 GHz Zigbee 4.0 (Core R23.2 + BDB 3.1 + ZCL 8) & Z3 fallback

Both the C firmware (`zb_mac.h`, `zb_nwk.h`, `zb_sec.h/.c`, `zb_join.h`,
`zb_onchip.c`) and the host transceiver/Trust Center tools (`tools/zigbee_crypto.py`,
`tools/zigbee_active.py`, `tools/zigbee_coord.py`) implement 2.4 GHz Zigbee 4.0
while maintaining automatic wire-level fallback for Zigbee 3.0 (R21/R22)
networks (`--zigbee-version auto|3.0|4.0`, default `auto`; sub-GHz "Suzi" is
out of scope on 2.4 GHz ESP32-C3 hardware):

1. **Beacon Appendix & NWK Commissioning (`0x0e`/`0x0f`):** Beacons parse and
   emit R23 Beacon Appendix TLVs (Encapsulation TLV 70 containing Global TLV 65
   Device Capability Extension, `nwkProtocolVersion=2`). With `--beacon-probe`
   or `--zigbee-version 4.0`, the joiner sends NWK Commissioning Request
   (`0x0e`) carrying Joiner Encapsulation TLV 72 (Global TLV 71 Supported Key
   Negotiation Methods + TLV 65) and accepts NWK Commissioning Response
   (`0x0f`), falling back automatically to MAC Association (`0x01`/`0x04`/`0x02`)
   when joining a Zigbee 3.0 coordinator.
2. **Pre-NWK-Key Curve25519 SPEKE DLK & APS Relay (`0x11`/`0x12`):** Following
   Core R23.2 §4.6.3.7.7 and BDB 3.1 §9.4/§9.8, pre-network-key DLK frames are
   carried inside unencrypted NWK + APS Relay Downstream/Upstream (`0x11`/`0x12`,
   Local TLV 0 `[eui64(8 LE) || inner_aps]`). Curve25519 (RFC 7748 X25519 +
   SPEKE over Curve25519 with SHA-256 generator derivation) runs over
   `Security_Start_Key_Update` (`0x0045`/`0x8045`) and
   `Security_Start_Key_Negotiation` (`0x0040`/`0x8040`), followed by
   unencrypted `Verify Key (0x0F)`, DLK-APS-encrypted `Confirm Key (0x10)`, and
   DLK-APS-encrypted `Transport Key (0x05)`. Install-code keys (CRC-16/X-25 +
   AES-MMO-128, `--install-code`) and passphrases (`--passphrase`) are enforced
   by default per BDB 3.1 §5.6.4, with optional `--allow-anon-dlk`
   (`ZigBeeAlliance18`, `secret=0xFF`).
3. **R23 Node Descriptor, APS Fragmentation & Security ZDO Interview:** In R23
   mode, `Node_Desc_rsp` advertises `stack_compliance_revision=23`
   (`server_mask=0x2E00`), `Fragmentation Supported` (`byte 0 bit 5`), Local
   TLV 0 (Selected Key Negotiation Method), and Global TLV 71 (while replying
   with a strict 13-byte classic descriptor when joining a Z3 peer in `auto`
   mode). Post-join R23 security interview completes `Retrieve_Authentication_Token`
   (`0x0041`/`0x8041`), `Security_Challenge` (`0x0047`/`0x8047`) with 64-bit
   CCM* APS Frame Counter Challenge MIC (`apsverfc=1` in APS Extended Security
   Control bit 6), `Get_Authentication_Level` (`0x0042`/`0x8042`), and
   `Security_Get_Configuration` (`0x0044`/`0x8044`).
4. **ZDO Discovery & ZCL 8 Endpoint 1:** `Active_EP_req/rsp` (`0x0005`/`0x8005`)
   and `Simple_Desc_req/rsp` (`0x0004`/`0x8004`) expose HA On/Off Light
   (`0x0104` / `0x0100`) on endpoint 1 with Basic (`0x0000`, `ZCLVersion=8`),
   Identify (`0x0003`), and On/Off (`0x0006`) server clusters. Passing
   `--rx-mode alt` to `tools/zigbee_coord.py` uses energy-triggered 6.0 ms
   `ZBALTCAP` captures so 82-98 byte R23 SPEKE/Challenge responses decode
   reliably over live two-board RF (`JOIN_RC=0 COORD_RC=0` verified on channel
   21 for `--zigbee-version 4.0`, `auto --beacon-probe` -> 4.0, and
   `auto --beacon-probe` -> 3.0 fallback).

## Host path

`host/zbdecode.c` and `host/zbdecode_main.c` remain the reference decoder for
saved stock ESP-SDR captures:

- CAP16 (signed 8-bit I, -Q) and CAP20 (packed 20-bit I, -Q), raw or with a
  `DATA <samples> <crc32> <us>` header; DATA CRC32 is verified.
- `(I, -Q)` inversion, scaling, 127-tap windowed-sinc FIR and integer
  decimation to 4 MS/s.
- zsdr PHY decode and MAC field printing in `FRAME` lines.

Tests (`make test`):

- `tests/test_zbdecode.c`: synthetic 16 MS/s CAP16/CAP20 captures with
  CFO/DC/AWGN, DATA CRC32 rejection, max 127-byte PSDU.
- `tests/test_zb_mac.c`: ACK, short-address compressed-PAN data, extended
  address uncompressed PAN, MAC command IDs, beacon and truncated MHR cases.
- `tests/test_zb_nwk.c`: NWK data/command frames, NWK/APS header fields,
  optional extended address/multicast/source-route fields, security flag,
  group-addressed APS data, APS commands and truncated headers.
- `tests/test_zb_ccm.c`, `tests/test_zb_sec.c`, `tests/test_zb_join.c`:
  AES-128, CCM*, Zigbee MMO/keyed-hash/key-transport derivation, NWK/APS
  decryption (including Ember vectors), and join-state parsing.
- `tests/test_zigbee_crypto.py`: Python AES/CCM*/MMO/NWK/APS crypto parity,
  install-code CRC-16/X-25 + MMO derivation, RFC 7748 X25519 + Curve25519 SPEKE
  DLK, APS Challenge MIC-64, Verified Frame Counter, APS Relay, R23 TLV codecs,
  and ZCL 8 helpers.
- `tests/test_zigbee4_flow.py`: end-to-end two-process PTY bridge tests covering
  Zigbee 4.0 NWK Commissioning + APS-relayed SPEKE DLK + ZCL 8 + Security ZDO
  interview, `--beacon-probe` auto-detection, Zigbee 3.0 backward-compatibility
  fallback, and `--rx-mode alt` packet-loss/retry recovery.
- `tests/test_capture_tool.py`, `tests/test_sniff_tool.py`,
  `tests/test_active_tool.py`, `tests/test_coord_tool.py`: PTY mock tests of
  capture, on-chip sniffer, joiner (including `--ack`, router-hop `nwk_dst`
  separation, `tc_ext` fallback, `post_poll_burst`, BDB 3.1 DLK policy, and
  `SnifferThread` `alt`/`ZBALTCAP` pause/pipelined resume/stop), and local Trust
  Center tools.
- `tests/test_snzb02.py`: unit and two-PTY mock integration tests for
  `tools/zigbee_snzb02.py` covering ZDO `Power_Desc_rsp` / `Bind_rsp`, APS
  unicast ACKs, ZCL `Read Attributes` / `Configure Reporting` /
  `Report Attributes`, static CR2450 battery & psychrometric curves, and
  persisted session resume.

## Commands

On the custom C3 firmware:

- `ZBALTCAP [show_bad] [thr] [ms]` — energy-triggered 6-phase alternating
  decimated capture (~6.0 ms / ~24,000 4 MS/s samples, fits a MAC ACK plus a
  127-byte PSDU); emits `ZBFRAME` lines and a `ZBALTCAP` summary (or
  `ERR no_trigger` on timeout or serial-byte interrupt).
- `ZBTXRX <hex> <freq> <amp> <delay_us> <ms> <thr> [min_len] [show_bad] [ed2]`
  — transmit one PSDU and immediately run energy-gated `ZBALTCAP` loops in
  firmware to capture queued indirect frames (e.g. Network Transport Key)
  without a host/USB round trip.
- `ZBSNIFF <captures> [rate_hz] [show_bad] [min_rssi]` — repeat four-bank
  capture and decode; `captures=0` stops when any serial byte arrives; emits
  `ZBFRAME` lines and a final `ZBSTAT`. `min_rssi` skips decoding capture
  windows whose peak RSSI was below the threshold.
- `ZBSNIFFC` / `ZBCAPC` — experimental compact (~2.55 ms) high-duty ring
  capture and its diagnostic summary.
- `ZBTRIG <ms> [thr] [show_bad]` — energy-triggered four-bank capture (~3.55 ms
  window starting at the trigger) with a `ZBTRIG RDY` readiness line, emitted
  `ZBFRAME` lines and a final `ZBTRIG` summary.
- `ZBACK <ms> <freq> <pan> <ext> <short> <amp> [thr] [flags] [nwords]` —
  real-time MAC ACK listener. Polls PHY RSSI, snapshots just the header,
  decodes it early, and transmits a synthesized 5-byte ACK timed for `196 us`
  after the predicted frame end (~190 us measured turnaround, `late=0`),
  holding `force_txrx_off(1)` for 80 us post-ACK before `fast_rx_restore()`.
  `flags`: bit 0 = PAN-only ext-dst MAC command match, bit 1 = `ultra_ext_cmd`,
  bit 2 = exit after first ACK.
- `ZBTXZBACK <hex> <freq> <amp> <delay_us> <ms> <pan> <ext> <short> <thr> [flags] [nwords]`
  — transmit one PSDU, hold `force_txrx_off(1)` across a 680 us post-TX skip,
  emit `ZBTXZBACK TX`, and enter `zback_listen` in the same firmware command.
- `ZBRX OFF` / `ZBRX ON` — gate the RF front end via `force_txrx_off(1/0)` +
  `fast_rx_restore()` for sniffer pause/resume blanking.
- `ZBKEY CLEAR` / `ZBKEY LINK <hex>` / `ZBKEY NWK <hex>` / `ZBKEY TC <hex>` —
  load Zigbee link key, network key, and Trust Center extended address for
  on-chip NWK/APS decryption.
- `ZBCAP2 [rate_hz] [show_bad]` — one four-bank capture with summary including
  `delay`/`delay2`/`delay3`, segment lengths, `dec_cyc`, `phy_cyc`.
- `ZBTX FRAME <hex> [freq] [amp] [mode] [delay_us] [sniff]` and
  `ZBTX BURST <hex> [freq] [amp] [mode] [delay_us] [count] [gap_us] [jitter_us]`
  — held-word DAC frame transmit and firmware-side burst transmit.
- `ZBED <ms> [thr]` — poll PHY RSSI/CCA status registers while in RX mode.
- `ZBSCAN <snapshots> [rate_hz] [show_bad]` — snapshot-mode scan using
  `0x3fcb0000`; `0` stops on serial input.
- `ZBRAW <rate_hz>` — stream one raw 10-bit snapshot for host diagnostics.
- `ZBSTAT?` — print cumulative counters/cycles since the last decode reset.
- Experimental probe commands under `-DRING_PROBE=ON`/`-DSAMPLE_RATE_PROBE=ON`:
  `RINGPROBE`, `RINGBANK`, `DUMPPROBE`, `BANKPROBE`, `NRXSET`, `LOWRATE`,
  `CPUFREQ`, `ADCCLOCK`, `ADCRW`, `HEAP?`.

Host tools:

- `tools/zigbee_sniff.py --port /dev/ttyACM0 --channels 11-26 --dwell 6`
  (on-chip decode; `--max-frames`, `--log`, `--show-bad`).
- `tools/esp_sdr_capture.py` + `build/zbdecode` (stock CAP16/CAP20 host path).
- `tools/zigbee_scan.py` (host-decoded saved-capture scanner).
- `tools/zigbee_active.py` (active MAC/Zigbee 3.0 & 4.0 joiner; `--ack` +
  `--sniff-port` defaults to `--sniff-mode alt` 6.0 ms `ZBALTCAP`) and
  `tools/zigbee_coord.py` (two-board test Trust Center coordinator).
- `tools/zigbee_snzb02.py` (SONOFF `SNZB-02` temperature, humidity, and battery
  sensor emulator for Zigbee2MQTT & Home Assistant with persisted session
  resume).
- `tools/zigbee_crypto.py` (pure-Python AES-128, CCM*, AES-MMO, Curve25519
  SPEKE DLK, R23 TLV, ZDO, APS ACK, and ZCL 8 codecs).

## Limits / next steps

1. **Single-board simultaneous ACK + full-frame RX:** live stock joins
   currently pair two C3 boards — the joiner runs `ZBTXZBACK` (early
   header-only snapshot + real-time MAC ACK) and `ZBTXRX` (queued key pull),
   while the sniffer runs `ZBALTCAP` (6.0 ms full-frame capture) to decode
   payloads up to 90-127 bytes. Combining `ZBALTCAP` bank ping-ponging with
   inline header decode and timed ACK TX would collapse the stock joiner to a
   single C3 board.
2. **Continuous gapless RX:** un-gated periodic `ZBSNIFF` cycles spend ~6 ms
   decoding per ~3.29 ms capture (~34% duty); energy-triggered `ZBALTCAP` /
   `ZBTRIG` and `ZBSNIFF ... [min_rssi]` handle sparse Zigbee traffic well,
   while true gapless streaming on a busy channel would need faster PHY
   `hunt_pairs` processing.
3. **Broader ZCL device profiles & OTA:** ZDO `Active_EP_rsp` (`0x8005`),
   `Simple_Desc_rsp` (`0x8004`), `Power_Desc_rsp` (`0x8003`), `Bind_rsp` /
   `Unbind_rsp` (`0x8021`/`0x8022`), APS unicast ACKs, Zigbee 4.0 Security ZDO
   (`0x0040..0x0047`), ZCL `Configure Reporting` / `Report Attributes`, and
   endpoint-1 On/Off Light + SONOFF `SNZB-02` environmental/battery clusters
   are implemented. Remaining application-layer extensions include groups/scenes,
   multi-endpoint router profiles, and Zigbee OTA (`0x0019`) upgrade; sub-GHz
   ("Suzi") is out of scope on 2.4 GHz ESP32-C3 hardware.
