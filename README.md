<p align="center">
  <img src="assets/icon.svg" alt="Streamstitch icon" width="160">
</p>

<h1 align="center">Streamstitch</h1>

<p align="center">
  Inspect, repair, and pack MPEG-TS / MP4 streams at the byte level.<br>
  Python · TypeScript · Rust
</p>

<p align="center">
  <a href="https://github.com/vitroyfix/streamstitch/actions/workflows/ci.yml"><img src="https://github.com/vitroyfix/streamstitch/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
</p>

---

Streamstitch is a small toolkit for working on MPEG-TS and MP4 streams one packet (or one frame) at a time. The Python scripts are the reference implementation (standard library only). The TypeScript package `@streamstitch/stream-utils` and the Rust crate `stream-core` (with `inspect-rust`, `repair-rust`, and `encode-rust` CLIs) are ports that must match Python byte for byte.

## Why this exists

MP4 stores a duration for every frame. When the DTS in an MPEG-TS stream jumps forward, a normal remux turns the gap into one very long frame, so the picture freezes while the audio keeps playing. Streamstitch finds those jumps, removes them, and remuxes with stream copy (no re-encoding).

## Features

### Inspect & Audit (StreamLens)

- `inspect/python/diag_pts.py` — walk an MPEG-TS file and report per-PID PES PTS/DTS steps and PCR samples; flag steps above 45000 ticks (0.5 s at 90 kHz). Optional `--json`.
- `inspect/python/diag_out.py` — parse an MP4 `moov`/`stts` tree and report per-sample durations, modal duration, and outliers. Optional `--json` and `--ffprobe`.
- `inspect/python/audit_stream.py` — forensic container integrity auditor and CI contract gate for MPEG-TS and MP4. Classifies PIDs via PAT/PMT, flags cadence-relative splices, continuity gaps (estimated dropped packets), PCR jumps/drift, A/V skew drift, and MP4 `stts` outliers. Supports `--strict`, `--max-jumps`, `--max-continuity-errors`, `--max-av-skew-drift-ms`, `--max-stts-outliers`, and `--json` (exit `0` on pass, `1` on violation).

### Chaos Fault Injection (StreamChaos)

- `chaos/python/inject_fault.py` — deterministic MPEG-TS fault injector for testing encoders, remuxers, and repair logic. Injects forward/backward timestamp jumps (`--jump`), natural 33-bit rollovers (`--rollover`), dropped packets (`--drop-packets`), continuity counter corruption (`--corrupt-cc`), stripped PCR flags (`--drop-pcr`), and single-PID A/V skew (`--av-skew`). Byte-identical across Python, TypeScript, and Rust.

### Repair

- `repair/python/tsfix.py` — remove large PTS/DTS/PCR jumps from an MPEG-TS file in place (same packet count).
- `repair/python/fix_video.py` — run `tsfix`, then remux to MP4 with ffmpeg stream copy (`-c copy -bsf:a aac_adtstoasc -avoid_negative_ts make_zero -movflags +faststart`).

### Pack / unpack (PNG carrier v1, PixelVault v3 & Invisible Frame Stego)

A **PNG carrier** is an MP4 or PNG whose video frames hold MPEG-TS segments directly in 8-bit RGB pixels.

- `encode/python/pack_png_ts.py pack` / `unpack` — v1 `TIKTIKPX` carrier: gzip each MPEG-TS segment into 8-bit RGB PNG frames and assemble/extract a lossless PNG-codec MP4.
- `encode-rust vault-pack` / `vault-unpack` — **PixelVault v3 (`TIKTIKV3`)**: pure-Rust **GF(256) Reed-Solomon RS(255, 223)** with cross-block interleaving (corrects up to 16 corrupted bytes per block — survives contiguous pixel scribbles) and triple-replicated RS headers (survives obliterated top-left headers), plus **PBKDF2-HMAC-SHA256 + ChaCha20 + HMAC-SHA256** with random 96-bit salt and plaintext-downgrade protection. *(Note: PixelVault's pure-Rust cipher/KDF is a self-contained zero-dependency educational/demo implementation, not a formally audited cryptographic library.)*
- `encode-rust stego-hide` / `stego-read` — **Invisible Frame Steganography (`STEG0002`)**: hides encrypted, HMAC-authenticated text messages or provenance metadata in the 1-bit RGB LSB plane (`max channel delta = 1`, invisible to the human eye), with `×255` pixel-diff visualization in Streamstitch Studio.

### TypeScript

Package `@streamstitch/stream-utils` (Node 22.6+, no runtime dependencies) exports:

- `fixTimestamps` / `TsFixer` — MPEG-TS jump repair (batch and constant-memory streaming, Python-compatible)
- `injectFaults` — deterministic MPEG-TS fault injector (StreamChaos)
- `auditMpegTs` / `evaluateAuditPolicy` — forensic container auditor and CI assertion gate (StreamLens)
- `decodePng` — 8-bit RGB PNG decode (IDAT concat, bounded inflate, filters 0–4)
- `pngToSegment` / `extractSegmentFromPixels` — PNG carrier → MPEG-TS segment (with payload and inflated-size caps)

### Streamstitch Studio (Web Workbench)

Zero-bundler, local-first browser studio (`web/`) powered directly by `stream_wasm.wasm`:

- **Side-by-side timing oscilloscope:** the original and the repaired video each have their own live 90 kHz PTS/DTS/PCR graph, and either side can be switched off. Each playhead follows its own video, so it stops on the spike while the original is frozen and keeps moving on the repaired side. Hovering inspects the same packet on both; zoom, pan, click-to-seek and fault buttons act on both
- **Stream Autopsy SHA-256 Proof:** hashes every video & audio elementary-stream frame payload before vs. after repair to cryptographically verify `N/N` frames are 100% bit-identical (zero re-encoding — only timestamp headers rewritten)
- Side-by-side **Before vs. After** MP4 playback remuxed entirely client-side in WebAssembly (no FFmpeg, no uploads; supports `edts`/`elst` A/V lip-sync and `avc3` mid-stream SPS/PPS switching)
- Multi-segment `.ts` drag-and-drop stitcher, live StreamChaos fault buttons, StreamLens forensic table + JSON report export
- **PixelVault v3 FEC**: packs the first seconds of the open video into one picture, lets you draw on or wipe parts of it, then plays the video recovered from the damaged picture
- **Frame Stego** (`STEG0002`): pick any moment of the open video, hide a message in that full-resolution frame, read it back, and inspect the `×255` diff
- Opens `.ts` recordings and pixel-packed `.mp4` / `.png` files (`TIKTIKPX` v1 carriers) directly

To make the Studio start with your own footage, copy an MPEG-TS clip to `fixtures/out/real.ts` (git-ignored; 10-20 MB keeps it quick). Without it, the Studio opens empty. The colour-bar **Test Patterns** are generated by `make fixtures`.

Run locally after `make fixtures`:

```sh
make web
# → open http://127.0.0.1:8080
```

### Live Repair (in the Studio)

Open the Studio's **Live Repair** tab and paste an HLS link, or open an `.m3u8` file that contains one:

- The Studio server runs the Stadium Box, so the stream is repaired while it plays.
- It plays in any modern browser, including Firefox, through the bundled [hls.js](https://github.com/video-dev/hls.js) player (Apache-2.0, `web/vendor/`).
- A live oscilloscope moves with the video: on the left every frame's timing as it arrives, on the right after repair. A time jump is a red spike on the left and a green "corrected" mark at the same moment on the right. Either side and each of video, audio and PCR can be switched off.
- **Play without repair** plays the unrepaired stream on the left. After a 64 s jump its picture freezes while the right side keeps moving.
- A second graph compares the video clock as it arrives and after repair.
- Two buttons break the stream on purpose (a 64 s time jump, a 40 s network cut) so the repair can be seen.
- One button opens the last 20 s, unrepaired, in the Inspector, PixelVault and Frame Stego tabs.

### Live HLS Edge Proxy

Self-healing HTTP/1.1 HLS proxy in Python (`proxy/python/hls_proxy.py`) and zero-dependency Rust (`proxy-rust`) built on the constant-memory streaming `TsFixer`:

- Maintains a per-channel `TsFixer` with a bounded 64-segment healed cache and `#EXT-X-MEDIA-SEQUENCE` out-of-order guard so retries, concurrent viewers, and stale/evicted requests never corrupt live channel fixer state
- Enforces upstream connect/read timeouts (10 s) and a 64 MiB response cap; per-channel locking prevents cross-channel contention
- Optional `--strip-discontinuity` removes `#EXT-X-DISCONTINUITY` tags from proxied `.m3u8` playlists
- Exposes `/healthz` (JSON channel telemetry), `/metrics` (Prometheus exposition format), `POST /reset` (requires `X-Streamstitch-Reset: 1`), and per-segment `X-Streamstitch-*` response headers

```sh
./target/debug/proxy-rust --origin http://127.0.0.1:9000 --listen 127.0.0.1:8090 --strip-discontinuity
```

### Stadium Box

`box/python/stadium_box.py` keeps a live HLS stream on air over a bad network:

- Pulls the stream ahead of time, retries, and resumes broken downloads where they stopped.
- Repairs timestamps with `TsFixer` and republishes on a steady clock, a few seconds behind live (`--delay`).
- Fills short holes in the sound with silence, because some browsers stop at them.
- Shows a "signal lost" card in the stream's own size and sound format when nothing arrives in time, so players keep playing.
- Drops to a lower quality when the network slows, if the source offers one.
- Keeps the last minutes in memory (`--buffer`) for instant replay as MP4 or MPEG-TS, starting on a keyframe.
- Serves a crew page with the stream state, buffer, replay buttons and an event log.

### Rust

- `crates/stream-core` — pure Rust TS/PES/PCR parsing, `tsfix` / `TsFixer`, `chaos`, `audit`, PNG carrier v1, PixelVault v3 (SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, ChaCha20, Reed-Solomon FEC, RGB LSB stego), Stream Autopsy SHA-256 proof, and zero-FFmpeg H.264/AAC → fast-start MP4 remuxer (`avc1`/`avc3`, `edts`/`elst`)
- CLIs (built with `cargo build --workspace`): `inspect-rust` (`--audit` + `--strict`), `repair-rust` (`--mp4`, `--remux-only`), `encode-rust` (`pack`/`unpack`, `vault-pack`/`vault-unpack`, `stego-hide`/`stego-read`), `chaos-rust`, `proxy-rust`
- `crates/stream-wasm` — thin `wasm-bindgen` + raw C-ABI wrapper verified on `wasm32-unknown-unknown` (`make wasm`)

`repair-rust` matches Python `tsfix` byte for byte on the clean, 0.6 s, and 64 s fixtures. Rust decodes Python PNG carrier frames byte for byte, and Python unpacks Rust-packed PNG carriers.

## Install

```sh
git clone https://github.com/vitroyfix/streamstitch.git
cd streamstitch
```

Requirements:

- Python 3.10+
- `ffmpeg` and `ffprobe` on `PATH`
- Node.js 22.6+ (for `packages/stream-utils`)
- A stable Rust toolchain (required for `make test`)

Nothing in this repository is published to PyPI, npm, or crates.io yet, so everything here runs from the clone.

## Quick start

```sh
# Synthetic MPEG-TS with known timestamp damage → fixtures/out/
make fixtures

# Builds and tests Python, TypeScript, and Rust
make test
```

Example `make fixtures` result:

```text
Generating synthetic MPEG-TS fixtures into .../fixtures/out
  clean.ts      — continuous timeline (~3 s)
  jump_64s.ts   — one forward DTS/PTS jump of ~64 s after ~1.5 s
  jump_0p6s.ts  — one forward jump of ~0.6 s (just above the 0.5 s threshold)
```

## Usage

### Inspect a damaged MPEG-TS timeline

```sh
python3 inspect/python/diag_pts.py fixtures/out/jump_0p6s.ts
```

```text
MPEG-TS timeline (clock=90000 Hz, jump > 45000 ticks)

PES PID 256 (76 samples)
     idx          PTS          DTS         step   jump
     ...
     266       135290            -         3600
     274       187200            -        51910    YES
     ...
Total jumps flagged: 3
```

JSON form:

```sh
python3 inspect/python/diag_pts.py --json fixtures/out/jump_0p6s.ts
```

### Repair timestamps, then check the MP4

```sh
python3 repair/python/tsfix.py fixtures/out/jump_0p6s.ts fixtures/out/jump_0p6s.fixed.ts
python3 inspect/python/diag_pts.py fixtures/out/jump_0p6s.fixed.ts
# → Total jumps flagged: 0

python3 repair/python/fix_video.py fixtures/out/jump_0p6s.ts fixtures/out/jump_0p6s.fixed.mp4
python3 inspect/python/diag_out.py fixtures/out/jump_0p6s.fixed.mp4
```

```text
Track 1: timescale=90000, samples=76, modal_duration=3600, outliers=0
Track 2: timescale=44100, samples=132, modal_duration=1024, outliers=1
```

The Track 2 outlier is a single ~7 ms audio frame (1354 vs 1024 samples) at the splice. That is expected: the shared offset keeps audio and video in sync, and the two synthetic halves were encoded separately.

A plain remux of the same damaged input keeps the long frame:

```sh
ffmpeg -y -f mpegts -i fixtures/out/jump_0p6s.ts -c copy -bsf:a aac_adtstoasc \
  -avoid_negative_ts make_zero -movflags +faststart fixtures/out/jump_0p6s.plain.mp4
python3 inspect/python/diag_out.py fixtures/out/jump_0p6s.plain.mp4
```

```text
Track 1: timescale=90000, samples=76, modal_duration=3600, outliers=1
      37        51910       0.576778      YES
```

### Pack / unpack PNG carrier MP4s

```sh
python3 encode/python/pack_png_ts.py pack -o fixtures/out/carrier.mp4 \
  fixtures/out/jump_64s.ts fixtures/out/clean.ts

python3 encode/python/pack_png_ts.py unpack -o fixtures/out/unpacked \
  fixtures/out/carrier.mp4
# → fixtures/out/unpacked/segment_000000.ts
# → fixtures/out/unpacked/segment_000001.ts  (byte-identical to the inputs)
```

`pack` options: `-o/--output`, `--width`, `--height`, `--filter {0,1,2,3,4}`, `--fps` (default 1).  
`unpack` options: `-o/--output` (a `.ts` file for one segment, or a directory for many).

### Web Studio (StreamDoctor)

Zero-bundler, local-first browser studio (`web/`) powered directly by `stream_wasm.wasm`:

- Interactive 90 kHz PTS/DTS/PCR step oscilloscope (original and repaired side by side + linked hover packet inspector)
- Side-by-side **Before vs. After** MP4 playback remuxed entirely client-side in WebAssembly (no FFmpeg, no uploads)
- Multi-segment `.ts` drag-and-drop stitcher, live StreamChaos fault buttons, StreamLens forensic table + JSON export
- **PixelVault v3** pack, damage and recover lab, and **Frame Stego** message lab, both working on the open video

Run locally after `make fixtures`:

```sh
make web
# → open http://127.0.0.1:8080
```

### Live HLS Edge Proxy

Self-healing HTTP/1.1 HLS proxy in Python (`proxy/python/hls_proxy.py`) and zero-dependency Rust (`proxy-rust`) built on the constant-memory streaming `TsFixer`:

- Maintains a per-channel `TsFixer` across `.ts` segments so discontinuities inside a segment or across segment boundaries are healed transparently at wire speed
- Optional `--strip-discontinuity` removes `#EXT-X-DISCONTINUITY` tags from proxied `.m3u8` playlists
- Exposes `/healthz` (JSON channel telemetry), `/metrics` (Prometheus exposition format), `POST /reset`, and per-segment `X-Streamstitch-*` response headers

```sh
./target/debug/proxy-rust --origin http://127.0.0.1:9000 --listen 127.0.0.1:8090 --strip-discontinuity
```

### Stadium Box

```bash
python3 box/python/stadium_box.py --origin https://example.com/live/index.m3u8 --delay 10
# Crew page:       http://127.0.0.1:8095/
# Viewers' stream: http://127.0.0.1:8095/live/index.m3u8
# Last 20 s:       http://127.0.0.1:8095/replay.mp4?seconds=20
# 10 s, ending 30 s ago: http://127.0.0.1:8095/replay.mp4?seconds=10&ago=30
```

It has no login, so it listens on this computer only. Use `--host` to open it to a network you trust. It needs an unencrypted HLS source with H.264 video in MPEG-TS segments; the card and replay also expect AAC sound or none. Sound sent as a separate track is not carried. If a source's segments do not start on a keyframe, the picture can break up for a moment after a quality change or a lost piece.

### Rust CLIs

After `cargo build --workspace`:

```sh
./target/debug/inspect-rust fixtures/out/jump_0p6s.ts
# Print PTS/DTS/PCR timeline events from an MPEG-TS file.

./target/debug/repair-rust fixtures/out/jump_0p6s.ts fixtures/out/jump_0p6s.rust.ts
# Remove large PTS/DTS/PCR jumps using the Streamstitch tsfix algorithm.

./target/debug/encode-rust pack [--width N] fixtures/out/clean.ts fixtures/out/clean.png
./target/debug/encode-rust unpack fixtures/out/clean.png fixtures/out/clean.from_png.ts
```

### Cross-language fixtures

```sh
python3 tests/make_cross_fixtures.py -o fixtures/out/cross
```

Writes deterministic synthetic `.ts` / `.png` inputs and Python reference outputs for TypeScript and Rust byte-identical checks.

## How `tsfix` works

MPEG-TS timestamps are 33-bit values at 90 kHz. MP4 stores a duration for every sample; a sudden DTS jump of 0.6 s (or 64 s) becomes one frozen frame of that length after a remux.

`tsfix` walks the file in 188-byte packets and, at each PES start, reads **DTS** (or **PTS** when there is no DTS). It keeps one **shared offset** across all PIDs, plus a per-PID previous corrected timestamp and a per-PID window of the last **8** positive normal steps. That PID’s **typical step** is the **median** of its window (or the median of other PIDs’ medians if it has no samples yet; or 0 on a full cold start).

A signed step on PID X is a jump only if it is **greater than `typical[X] + 45000`** (0.5 s above that PID’s own cadence) or **less than `-45000`** (large backward). On a cold start—no samples on any PID—only a large backward step counts as a jump; the first forward step establishes typical. When a jump is detected, `(unsigned_step − typical)` is added to the shared offset. The offset is then subtracted from every **PTS**, **DTS**, and **PCR base**, wrapping modulo **2³³**. PES timestamps in a packet are rewritten before PCR so both see the updated offset; packet count is unchanged and PTS/DTS prefix nibbles are preserved.

Only PES with a video (`0xE0`–`0xEF`), MPEG audio (`0xC0`–`0xDF`), or PMT-declared AC-3/E-AC-3 (`0xBD`) stream id take part in jump detection and update typical steps. Other timestamped PES, such as subtitles or metadata on `0xBD` or `0xFD`, never move the offset, but they still have it subtracted, so they stay aligned with the audio and video across a splice. Both batch (`fix_timestamps` / `fixTimestamps`) and constant-memory streaming (`TsFixer`, buffering at most 187 bytes across chunks) entrypoints share the exact same packet state machine and track per-PID continuity-counter discontinuities.

A fixed absolute 45000-tick threshold is wrong for real HLS audio: streams such as Apple’s public bipbop test carry about 0.5 s of AAC per PES, so normal audio steps sit near 45000 ticks and would be misread as jumps. That would shift audio against video even on undamaged segments; comparing against each PID’s own typical (plus 45000) keeps those cadences intact while still catching true splices.

Some encoders go further and send audio in blocks of about 0.7 s, so a long step alone does not prove damage. A forward step past the threshold is still accepted when the **other tracks moved by the same amount** (within 0.25 s, or up to 0.5 s ahead of them before the PID has history). Ad breaks get the same treatment: a **new PID** that starts more than 15 s away from the output clock is moved to follow it, and a PID that was **away for more than 5 s** keeps its own clock if it returns within 1 s of where the output has got to. PIDs that return together share one offset. New-PID checks are skipped when a PAT lists several programs, because their clocks are unrelated.

The auditors use the same rule. They also report `av_desync` when audio and video end more than 3 s further apart than they started.

### Worked example

At 25 fps the normal video step is 3600 ticks (median of the last 8 normal steps). Suppose the last good PTS on the video PID is `135290`, and the next PES jumps to `187200`:

| Quantity | Value |
|----------|------:|
| Raw step | `187200 − 135290 = 51910` |
| Typical step | `3600` |
| Jump test | `51910 > 3600 + 45000` (= 48600) → jump |
| Offset increase | `51910 − 3600 = 48310` |
| Corrected PTS | `(187200 − 48310) mod 2³³ = 138890` |
| Restored step | `138890 − 135290 = 3600` |

Audio on another PID sees the same shared offset at the splice, so A/V stay aligned without borrowing the wrong cadence for the restored delta.

### Tested on real streams

Checked against raw segments from Apple’s public bipbop HLS stream: undamaged segments are left byte-identical; a joined clip with a ~379 s gap is repaired to a continuous 40 s timeline with the end audio–video offset unchanged (−0.135 s). Python, TypeScript, and Rust outputs are byte-identical.

## Important: ffmpeg 8 and large jumps

ffmpeg 8’s MPEG-TS demuxer applies a discontinuity threshold on the order of ~10 s. A **plain remux** of `jump_64s.ts` therefore silently heals the ~64 s gap, so the freeze never appears in the MP4. Measured on this tree:

| Input | Remux flags | Notable `diag_out` sample |
|-------|-------------|---------------------------|
| `jump_0p6s.ts` | plain (`-c copy` …) | duration `51910` ticks (~0.577 s) |
| `jump_64s.ts` | plain | large gap healed (no ~64 s frame) |
| `jump_64s.ts` | add `-copyts` | duration `5757910` ticks (~63.98 s) |

Tests and demos that need to *show* a long frame on a 64 s fixture must remux with `-copyts`. The ~0.6 s fixture (`jump_0p6s.ts`) stays below ffmpeg’s heal threshold, so a plain remux still shows the damage — that is what `fix_video` / `diag_out` checks use for the “before” case. After `tsfix`, `fix_video`’s normal remux (no `-copyts`) is correct because the jump is already gone.

## PNG carrier format

Each PNG carrier frame’s pixel data (8-bit RGB, non-interlaced) contains:

| Bytes | Content |
|------:|---------|
| 8 | Magic `TIKTIKPX` |
| 4 | Payload length, big-endian |
| n | Gzip blob holding one MPEG-TS segment (`mtime=0` for determinism) |
| … | Zero padding to the end of the frame |

All frames in one PNG carrier share the same width/height (sized for the largest segment). Frames are decoded exactly: IDAT chunks are concatenated, inflated with zlib, and unfiltered (types 0–4) by our own code — never via browser canvas, which can alter pixel values under colour management.

## Testing

```sh
make fixtures          # regenerate fixtures/out/
make test              # builds and tests Python, TypeScript, and Rust
python3 -m unittest discover -s tests -v
npm test --prefix packages/stream-utils
cargo test --workspace
```

`make test` builds the Rust workspace first, then runs the Python unittest suite, TypeScript tests, and `cargo test --workspace`. Cross-language checks (`tests/test_cross.py` + `tests/make_cross_fixtures.py`) compare TypeScript and Rust against the Python reference outputs byte for byte. The tests check each fix by measuring the output files (timeline tables, `stts` durations, round-trip bytes), not by reasoning about the input alone.

## Repository layout

```text
inspect/            timeline, MP4 diagnostics, StreamLens audit (python/, rust/)
repair/             timestamp repair and remux        (python/, rust/)
encode/             PNG carrier packing               (python/, rust/)
chaos/              StreamChaos fault injector        (python/, rust/)
proxy/              Self-healing live HLS edge proxy  (python/, rust/)
box/                Stadium box: bad-network recovery and instant replay  (python/, web/)
web/                StreamDoctor Web Studio           (HTML/CSS/JS + raw WASM bridge)
packages/
  stream-utils/     @streamstitch/stream-utils (Node 22.6+, no runtime deps)
crates/
  stream-core/      pure Rust core (TS/PES/PCR, tsfix, chaos, audit, PNG carrier, MP4 remuxer)
  stream-wasm/      WebAssembly bindings (verified on wasm32-unknown-unknown)
tests/              round-trip and cross-language tests
fixtures/           synthetic stream generator (fixtures/out/ is never committed)
notes/              debugging log and format notes
.github/workflows/  CI
```

## Known limitations

- When a time jump falls in the middle of a picture, a PCR (master clock) value sent before the next picture can keep the old error. Browsers and ffmpeg ignore it; a hardware receiver may not.

- `tsfix` keeps one shared offset across all PIDs. A jump detected on one PID shifts every PID by the same amount.
- On a cold start (no samples yet on any PID), only a large backward step counts as a jump. The first forward step sets the typical step.
- The v1 `TIKTIKPX` PNG carrier has no encryption or FEC; use PixelVault v2 (`TIKTIKV2` via `encode-rust vault-pack` or the Web Studio) for Reed-Solomon error correction and ChaCha20 + HMAC-SHA256 authentication.
- RGB LSB frame steganography (`STEG0001`) is lossless-only; lossy video/image recompression (JPEG/H.264) overwrites least significant bits.
- `fix_video.py` and `pack_png_ts.py pack` / `unpack` call `ffmpeg`, so it must be on `PATH` (pure-Rust `repair-rust --mp4` requires no FFmpeg for H.264 + AAC streams).
- Audio carried on stream id `0xBD` (AC-3/E-AC-3) requires a single-packet PAT/PMT declaring it (ATSC `0x81`/`0x87` or DVB `0x06` with AC-3/E-AC-3 descriptors); a raw `0xBD` stream without PAT/PMT is treated as non-media.

## Roadmap

Each item is ticked only once it runs and its tests pass.

**Test data**
- [x] `fixtures/make_test_stream.sh`: synthetic MPEG-TS with known timestamp damage

**Python (reference implementation)**
- [x] `inspect/python/diag_pts.py`: PTS/DTS/PCR timeline report for MPEG-TS
- [x] `inspect/python/diag_out.py`: per-frame duration report for output MP4
- [x] `repair/python/tsfix.py`: timestamp jump repair
- [x] `repair/python/fix_video.py`: repair plus remux to MP4
- [x] `encode/python/pack_png_ts.py`: pack and unpack the PNG carrier
- [x] `tests/test_roundtrip.py`: encode → decode gives byte-identical output

**TypeScript**
- [x] `packages/stream-utils`: PNG carrier decoder and `tsfix` port
- [x] `tests/make_cross_fixtures.py`: shared fixtures so TypeScript output matches Python byte for byte

**Rust**
- [x] `crates/stream-core`: core parsing, repair, chaos, audit, and pure-Rust H.264/AAC → MP4 remuxer
- [x] `crates/stream-wasm`: WebAssembly bindings (verified on `wasm32-unknown-unknown`)
- [x] `inspect/rust`, `repair/rust`, `encode/rust`, `chaos/rust`: CLI ports

**Tooling**
- [x] `Makefile`: `make test` runs every suite
- [x] `.github/workflows/ci.yml`: CI for all three languages

**Hardening**
- [x] tsfix: only video/audio stream ids (plus PMT-declared AC-3/E-AC-3 on `0xBD`) detect jumps; every PID carrying PTS/DTS still receives the shared offset
- [x] PNG carrier unpack: cap inflated size and declared payload length in Python, TypeScript and Rust
- [x] Rust PNG decoder: checked arithmetic on header-derived sizes; validate compression and filter bytes
- [x] Test: natural 33-bit rollover on a healthy stream, in all three languages
- [x] Streaming `TsFixer` state machine + continuity-counter tracking in Python, TypeScript and Rust

**Chaos & Forensics (Phase 2)**
- [x] StreamChaos fault injector (`chaos/python/inject_fault.py`, `chaos-rust`, TS `injectFaults`) — byte-identical across all three languages
- [x] StreamLens forensic auditor & CI contract gate (`inspect/python/audit_stream.py`, `inspect-rust --audit`, TS `auditMpegTs` / `evaluateAuditPolicy`)

**Web Studio (Phase 4)**
- [x] StreamDoctor browser oscilloscope, side-by-side WASM MP4 repair deck, chaos lab, forensic audit view, and PNG carrier verifier (`web/`, `make web`)
- [x] End-to-end `stream_wasm.wasm` execution & parity test (`tests/test_wasm.py`)

**Live Edge Proxy (Phase 5)**
- [x] Self-healing live HLS HTTP edge proxy (`proxy/python/hls_proxy.py`, `proxy-rust`) with per-channel streaming `TsFixer`, `/healthz` JSON, and `/metrics` Prometheus telemetry (`tests/test_proxy.py`)

**PixelVault & Frame Steganography (Phase 6)**
- [x] Pure-Rust SHA-256, HMAC-SHA256, ChaCha20, GF(256) Reed-Solomon RS(255, 223) with cross-block interleaving, `TIKTIKV2` resilient PNG carrier, and `STEG0001` invisible RGB LSB steganography (`crates/stream-core/src/vault.rs`)
- [x] `encode-rust` `vault-pack`/`vault-unpack`/`stego-hide`/`stego-read` CLIs, WASM exports, interactive Web Studio "Corrupt & Recover" + "Invisible Message in Frame" labs, and end-to-end tests (`tests/test_vault.py`)

**Stadium Box (Phase 7)**
- [x] Bad-network recovery, signal-lost card, instant replay and crew page in Python (`box/python/stadium_box.py`, `tests/test_stadium_box.py`)
- [x] Live Repair tab in the Studio (`web/live.js`, `web/live_api.py`, `tests/test_live_api.py`)
- [x] Live two-sided oscilloscope (`web/live-scope.js`, `box/python/live_trace.py`, `tests/live_scope.test.mjs`)
- [ ] Rust port
- [ ] Direct camera input (SRT/RTMP), without an HLS source in between

## Contributing

The full rules are in [CONTRIBUTING.md](CONTRIBUTING.md). The short version:

- Python: standard library only. Every script is an `argparse` CLI with no hardcoded paths.
- TypeScript: `strict` mode, no runtime dependencies.
- Rust: `stream-core` stays pure; `stream-wasm` only wraps it.
- Do not commit media files (`.mp4`, `.png`, recordings) or anything in `fixtures/out/`. Use synthetic fixtures only.
- Record every non-trivial bug in `notes/debugging-log.md`.

## License

[MIT](LICENSE)
