# Debugging log

## fixtures / make_test_stream.sh

### setpts offset must include first-segment duration

Naive approach: encode part A (~1.5 s), encode part B with `setpts=PTS+JUMP/TB`, then `cat` the two `.ts` files.

That does **not** produce a forward jump of `JUMP` seconds:

- Both segments start near the same mux timeline origin (with `-muxdelay 0`, ~0.02 s).
- Part A ends near `DUR_A`.
- Part B with `+JUMP` starts near `JUMP`.
- If `JUMP` is 0.6 s, part B starts *before* part A ended → backward / no detectable forward gap.
- If `JUMP` is 64 s, the observed gap is about `64 - DUR_A` (~62.5 s), not ~64 s.

**Fix:** offset part B by `DUR_A + JUMP` so the DTS/PTS step from the end of A to the start of B is approximately `JUMP`. Verified with ffprobe packet `dts_time` diffs (~63.98 s and ~0.58 s for JUMP=64 and JUMP=0.6).

## repair (tsfix / fix_video)

### Shared typical_step broke A/V cadence after a splice

**Symptom:** With interleaved video (3600-tick) and audio (1920-tick) PES timestamps and a single shared `typical_step`, a 64 s jump on video was corrected using the last *audio* step as the typical step. Post-fix video steps became 1920 instead of 3600.

**Cause:** Jump handling does `offset += step - typical_step`. A global typical step is whatever stream last had a normal delta, so the restored delta after a jump equals that foreign cadence.

**Fix:** Keep **one shared offset** (as the README requires) but store **per-PID** previous corrected timestamps and per-PID typical steps (`typical_step[pid]`). On a jump on PID X, add `(step - typical_step[X])`; if X has no sample yet, fall back to another PID's typical (median) or 0. Detecting the jump in the already-corrected domain also prevents a second PID at the same splice from adding the excess twice. Preserve the original 4-bit PTS/DTS prefix nibble on rewrite.

### Sparse subtitle PID (0xBD) was treated as a stream of splices

**Symptom:** A healthy stream (25 fps video on 0xE0 plus subtitle cues on 0xBD at 0, 2, 4, …, 16 and 26 s) came out of `tsfix` changed. The cues were pulled to one frame after each other (0.0, 0.04, 0.08, … s) and `repair-rust` reported `jumps=18` on a stream with no damage. Python, TypeScript and Rust outputs were byte-identical, so the cross-language tests could not catch it.

**Cause:** Every PES carrying a PTS/DTS took part in jump detection. The subtitle PID never collected its own normal steps (each 2 s gap counted as a jump, and jumps are not recorded as normal steps), so it was always judged against the video's 3600-tick typical step. Each gap moved the shared offset; the next video frame then looked like a backward jump and moved it back.

**Measured:** new fixtures `ts_sparse_healthy` and `ts_sparse_jump` (0.6 s splice at 1.5 s on all PIDs) in `tests/make_cross_fixtures.py`. Before the fix, `TestSparseTrack` failed in all three languages (healthy output != input; cue 1 shifted 230400 ticks instead of 54000).

**Fix:** Only video (0xE0-0xEF) and audio (0xC0-0xDF) PES detect jumps and update typical steps. Every timestamped PES and every PCR still has the shared offset subtracted. SHA-256 of `tsfix` output for `clean.ts`, `jump_0p6s.ts`, `jump_64s.ts` and both cross jump inputs is unchanged in all three languages, and the sparse fixtures now pass (healthy unchanged; cues keep their spacing and shift with the video).

### ffmpeg 8 silently heals jumps ≳10 s on plain remux

**Symptom:** A 64 s TS jump remuxed with the README command (no `-copyts`) produced no long MP4 frame, so `fix_video` looked like a no-op success.

**Cause:** ffmpeg 8's mpegts demuxer applies `dts_delta_threshold` (~10 s) and corrects large discontinuities during demux unless timestamps are preserved with `-copyts`.

**Verification that actually proves the fix** (fixtures copied to `/tmp` from `fixtures/fixtures/out/`):
1. **~0.6 s jump** (`jump_0p6s.ts`): plain remux keeps a long packet (~51910 ticks); after `fix_video` every video packet duration is exactly **3600** ticks (25 fps).
2. **64 s jump** (`jump_64s.ts`): remux **with `-copyts`** shows the freeze (~5757910 ticks); `fix_video` (README remux, unchanged) yields all **3600**-tick packets.

### Absolute 45000-tick jump threshold wrecked real AAC PES

**Symptom:** On Apple bipbop HLS `seg0.ts` (undamaged), audio PES steps are ~17k–67k ticks (~0.2–0.75 s of AAC per PES). The old rule `step > 45000` treated normal audio as jumps and pulled the last audio PTS from **19.84 s → 13.90 s** (~6 s early vs video).

**Fix:** Per-PID relative rule — `typical[pid]` is the **median of the last 8 positive normal steps**. Jump iff **`signed_step > typical + 45000`** (forward splice) or **`signed_step < -45000`** (large backward). One-sided forward tolerance keeps AAC PES cadence (~17k–67k, including drops from ~67k→17k) from looking like jumps; requiring a large backward avoids treating small cross-PID splice residuals as a second offset update. Before this PID has samples, use other PIDs' median typicals; on a cold start only a large backward step is a jump. Shared offset / mod 2³³ / prefix / PES-before-PCR unchanged.

## encode (pack_png_ts)

### gzip header mtime made pack output non-deterministic

`gzip.compress(segment, compresslevel=9)` embeds the current Unix time in the gzip header (bytes 4–7). Packing the same MPEG-TS segment twice therefore produced different PNG/IDAT bytes, which would break byte-identical cross-language checks against TypeScript/Rust ports.

Fix: pass `mtime=0` so the gzip header is stable. Added `test_pack_is_byte_deterministic` to assert identical PNG bytes (and decoded frame pixels) across two packs of the same segment for every filter type.

### Unequal per-segment frame sizes broke multi-segment MP4 unpack

Packing two real segments (`jump_64s.ts` then `clean.ts`) and unpacking failed with `ValueError: bad carrier magic: b'SHJSIMTQ'`. Each segment chose its own auto width/height from its gzip payload size. ffmpeg then scaled later frames to the first frame's geometry when muxing the PNG sequence into MP4, corrupting the carrier pixels.

Fix: compute one shared width/height from the largest segment payload (`shared_frame_dimensions`) and encode every frame at that size with zero padding. Mux with `-fps_mode passthrough` / `-vsync passthrough` so frames are not dropped, duplicated, or scaled. Added `test_mp4_different_size_segments_roundtrip` covering 2+ unequal synthetic segments through a full MP4 round trip.

## typescript (packages/stream-utils)

### JS bitwise shifts truncate 33-bit PTS/PCR

**Symptom / risk:** MPEG-TS PTS and PCR base are 33-bit. In JavaScript, `<<` / `>>` go through ToInt32, so `1 << 33 === 2` and assembling a PTS with `<< 29` can lose the high bit or sign-corrupt the value.

**Fix:** Use `PTS_MOD = 0x2_0000_0000` (not `1 << 33`) and build/split 33-bit fields with multiplication and `Math.floor` division. Also normalize with a positive `mod33` helper because JS `%` keeps the sign of the dividend.

### Shared typical_step broke A/V cadence (matched Python fix)

**Symptom:** Interleaved video (3600-tick) and audio (1920-tick) with one global `typicalStep` made a video jump restore a 1920-tick step instead of 3600.

**Fix:** Keep one shared offset; store typical step and previous corrected timestamp per PID (same as `repair/python/tsfix.py`).

## rust

- **tsfix not byte-identical to Python:** Early Rust port used a single global typical step, applied PCR before PES in the same packet, hard-coded PTS/DTS prefix nibbles (0b0010/0b0011/0b0001), and skipped updating typical when `step == 0`. The Python reference keeps per-PID typical (last normal step ≤ 45000), falls back to `sorted(other_typicals)[len/2]` or 0, uses `offset = (offset + step - typ) % 2^33`, never updates typical on a jump, preserves original PTS/DTS prefix nibbles, and rewrites PES before PCR. Aligning with that made `cmp` against `repair/python/tsfix.py` pass on `clean.ts`, `jump_0p6s.ts`, and `jump_64s.ts`.
- **png test compile break:** `png.rs` unit test referenced a removed `crc32` binding (`let _ = crc32`), which caused `error[E0425]` under `cargo test --workspace`. Removed the dead line.
- **PNG carrier decode of Python frames:** Stored-block-only inflate could not read Python's Huffman zlib/gzip. Decode path now uses `miniz_oxide` inflate; encode still writes stored blocks (Python unpack accepts them).

## python

### `@dataclass` broke dynamic loading via `spec_from_file_location` on Python 3.14

**Symptom:** Adding `@dataclass` to `TsFixStats` in `repair/python/tsfix.py` caused `test_tsfix.py` (which loads `tsfix.py` with `importlib.util.spec_from_file_location` without registering `sys.modules["tsfix"]`) to fail at import time with `AttributeError: 'NoneType' object has no attribute '__dict__'` inside `dataclasses._is_type`.

**Cause:** Under `from __future__ import annotations`, Python 3.14's `dataclasses` looks up `sys.modules.get(cls.__module__).__dict__` to evaluate stringified annotations (`KW_ONLY` check). Callers like `fix_video.py` and `test_tsfix.py` call `exec_module` without inserting the module into `sys.modules`.

**Fix:** Implemented `TsFixStats` as a plain `__slots__` class with explicit `__init__`, `__eq__`, and `__repr__`, avoiding `dataclasses` entirely. Verified by running `make test` (all 35 Python tests pass).

## Peer-review hardening (multi-language)

### Single-PID audio splice ping-ponged shared offset in `tsfix`

**Symptom:** When only audio jumped by +1 s (while video kept normal cadence), a single shared `offset` caused video and audio to repeatedly treat each other's offset changes as alternating ±1 s jumps (79–99 spurious jumps), corrupting video PCR-only packets along the way. Interleave lag (~200 ms between video and audio crossing the same splice) also triggered spurious jumps.

**Fix:** Track a per-PID `applied[pid]` offset alongside the shared `offset`, plus the first video PID (`video_pid`). Each detecting PID tests jumps against its own `applied[pid]`. On a jump, try `shared` first: if the step under `shared` is normal, adopt `shared` as a follower (not counted as a new jump); otherwise compute `own = (own + step - typical) % 2^33` and update both `applied[pid]` and `shared`. PCR uses `applied[pid]`, falling back to `applied[video_pid]`, then `shared`. Ported byte-identically to Python, TypeScript, and Rust with new cross-language fixtures (`ts_audio_only_splice`, `ts_interleave_lag`, `ts_audio_then_synced`).

### Pure-Rust MP4 remuxer: A/V lip-sync, mid-stream SPS/PPS, HEVC errors, straddling ADTS

- **A/V lip-sync:** Independent per-track timestamp rebasing erased any initial A/V offset. Fixed by computing the common presentation origin and emitting an ISO BMFF `edts`/`elst` edit list when video and audio start times differ (or when B-frame initial CTS > 0), verified with `ffprobe` on a 0.5 s audio-delayed fixture.
- **Mid-stream SPS/PPS changes:** Stripping subsequent SPS/PPS NALs broke spliced streams that change resolution (e.g., 320×240 → 640×360). Fixed by detecting any SPS/PPS change, switching the sample entry box to `avc3`, and retaining SPS/PPS NALs in-band; verified with `ffmpeg -v error -i out.mp4 -f null -`.
- **Unsupported codecs:** PMT-declared non-H.264/AAC tracks (e.g., HEVC `0x24`) previously fell through and reported a misleading `MissingVideoConfig`. Now returns `RemuxError::UnsupportedCodec`.
- **Deterministic PIDs & straddling ADTS:** Switched PID maps to `BTreeMap`, added a cross-PES ADTS carry buffer, and guarded the `mp4a` 16.16 fixed-point `samplerate` field against shift overflow above 65,535 Hz.

### HLS edge proxy replay, out-of-order, and timeout hardening

**Symptom:** Repeating `seg0, seg1, seg0, seg1` (second viewer or client retry) or requesting segments out of playlist order re-fed stale timestamps into the channel's stateful `TsFixer`, corrupting live offsets.

**Fix:** Added per-channel locks, a bounded 64-segment healed cache (`X-Streamstitch-Cache: HIT|MISS|BYPASS-OOO`), `#EXT-X-MEDIA-SEQUENCE` tracking from `.m3u8` playlists, and a seen-paths ring so repeated, evicted, or out-of-order segments never mutate the live `TsFixer` (falling back to cached bytes or stateless single-segment repair). Added 10 s upstream timeouts, a 64 MiB cap, and `X-Streamstitch-Reset: 1` enforcement on `POST /reset` in both Rust and Python proxies.

### PixelVault v3 (`TIKTIKV3`) / Stego (`STEG0002`) crypto, RS header redundancy & PBKDF2 midstate

**Fixes:** Replaced deterministic prefix-hash salt with random 96-bit salt (OS `/dev/urandom` in CLI, `crypto.getRandomValues` in WASM) plus full-payload fallback (never hashing the passphrase), upgraded KDF to PBKDF2-HMAC-SHA256 (600,000 iterations native default / 100,000 WASM) using precomputed inner/outer SHA-256 midstates for zero-allocation iteration, rejected plaintext downgrade when a passphrase is provided, triple-replicated the 96-byte RS header (start/middle/end) with O(width) geometry-validated fallback, and fixed 32-bit `wasm32` `usize` overflow in `extract_lsb_bytes`.

### `tsfix` damaged healthy streams with long audio blocks

**Symptom:** Public HLS test streams broke. On one healthy stream audio ended 17 s before video after repair, and the audit still said `clean`. On a real ad break, 20 reported jumps became 66.

**Cause:** Some encoders put about 0.7 s of audio in each PES. A PID with no history was judged by the video's 40 ms step, so its first audio step looked like a splice. A step judged as a jump is never learned, so every later block was "repaired" as well. Ads also arrive on new PIDs, which were never checked against anything. The audit only looked at steps, so sliding audio was invisible to it.

**Fix:** A `Timeline` class, shared by the repairer and the auditor, accepts a long forward step when the other tracks advanced equally, and places new and returning PIDs against the output clock. The audit reports `av_desync`. The proxies now pass encrypted segments through untouched (ciphertext packets that happened to start with `0x47` could have been edited) and keep `#EXT-X-DISCONTINUITY` when a playlist has a key. Regression tests in `tests/test_real_world_cadence.py` rebuild these patterns from synthetic packets.

### Studio graph marked healthy audio as faults

**Symptom:** On a stream with 0.68 s audio blocks, the oscilloscope drew a red dot on every audio point, although the audit reported no jump there.

**Cause:** The graph used its own fixed 500 ms limit instead of the audit's findings.

**Fix:** Dots, badges and the tooltip alert now come from the matching audit (original or repaired), keyed by track and packet. The threshold line moves above the longest normal block when that block exceeds 500 ms.

### Studio playhead slid through freezes

**Symptom:** While the original video was frozen on one frame, the line on the oscilloscope kept moving past the fault.

**Cause:** The line was placed at `currentTime / duration` of the packet range, which assumes every packet lasts equally long. A 64 s jump sits in one packet.

**Fix:** Each side builds a clock from its own video DTS values (`buildClock`), mapping playback time to the packet of the frame on screen. The original's line now waits on the spike for the length of the freeze.

### Stadium box: card sound overlapped the live sound

**Symptom:** Every join with the "signal lost" card made the audio timestamps step back by 3 to 8 ms.

**Cause:** AAC blocks last 21.3 ms, so one second of card held slightly more than one second of sound. A first fix that dropped audio PES units did nothing: ffmpeg had packed all 48 blocks into 4 units.

**Fix:** The card's silence starts 45 ms late and ends 45 ms early.

### Stadium box: slow to lower the quality

**Symptom:** When the network fell below the stream's bitrate, the box took about 20 s to choose the lower quality and showed 10 s of card.

**Cause:** The speed estimate was a plain moving average, so one very fast download outweighed many slow ones.

**Fix:** A slower measurement replaces the estimate at once; a faster one only moves it part of the way. Building the card also moved to a background thread, because it delayed downloads at startup.

### Stadium box: browsers stopped playing after a few seconds

**Symptom:** Chromium's built-in HLS player paused or failed, at random, on a stream that ffmpeg played without errors. With six players running at once, all six stopped.

**Cause:** Two faults. The output playlist listed about 5.6 s, less than the three target durations HLS requires, so a player that fell slightly behind lost pieces for good. And lost pieces left holes of about 0.13 s in the sound, which that player does not step over.

**Fix:** The playlist lists 30 s. `SilenceFiller` closes holes in AAC sound of up to 2 s with silent blocks and leaves healthy sound byte-identical. The crew page restarts its preview if it is stuck at a hole.

**Lesson:** The first version of the filler wrote PTS marker bits `0` instead of `2`. ffmpeg accepted it and every browser player failed. ffmpeg decoding cleanly does not prove that a stream is valid.

### Stadium box: quality flipped back and forth

**Symptom:** On a real live channel the quality changed 7 times in about 4 minutes, although the network was always fast enough.

**Cause:** One limit, 0.7 of the measured speed, decided both steps. The speed kept crossing it.

**Fix:** Stepping up still needs that spare room, but stepping down happens only when the stream needs more than 0.95 of the speed. A buffer that is at least three quarters full rides out a dip, unless the speed falls below half of what the stream needs. After a step down the box waits 30 s before it steps up.

### Stadium box: an old playlist looked like a restart

**Symptom:** On a real live channel the box reported that the feed had restarted and jumped back a few segments.

**Cause:** Large channels answer from many servers. One returned a playlist a few segments old, and any step back counted as a restart.

**Fix:** A step back counts as a restart only when it is more than 10 segments, or lasts longer than 4 target durations.

### Stadium box: the picture vanished on a slow network

**Symptom:** On one source the output had no video for 24 s, although segments kept arriving.

**Cause:** The source's lowest quality was sound only, and the box treated it like any other quality.

**Fix:** Sound-only choices are ignored when the source also offers video.

### Stadium box: no live picture in Firefox

**Symptom:** The crew page showed a note instead of the live video.

**Cause:** The page relied on the browser's own HLS player. Firefox has none, and only Chromium had been tested.

**Fix:** Both the crew page and the Studio play through the bundled hls.js, and fall back to the browser's own player where hls.js cannot run.

### Live oscilloscope: one jump looked like two

**Symptom:** On one real channel a single 64 s jump drew two red marks about 2 s apart.

**Cause:** That channel sends its sound about 2 s apart from the matching picture. A jump happens at one place in the file, so it lands on different moments of the sound and of the picture. Marks were grouped only when they were within 1.5 s.

**Fix:** Steps with the same correction on different tracks, up to 5 s apart, are one jump, and the mark sits on the video. Two jumps on the same track always stay two.

### Live oscilloscope: a slow computer looked like a broken stream

**Symptom:** The unrepaired side said "frozen" during normal play when the computer was overloaded.

**Cause:** The text only measured how long the picture had stood still.

**Fix:** A freeze is reported only when it starts close to a jump or an outage.

**Note:** Firefox keeps reporting a picture that stays on screen as new, so the check compares picture times and does not count reports.

### Live tab: the picture stopped although the stream was healthy

**Symptom:** In one Firefox run on a busy computer both live videos stopped at the same moment and stayed stopped, while new pieces kept arriving.

**Cause:** Not proven. The published pieces were continuous and decoded cleanly. A second run showed the browser's decoder falling behind with 5.7 s of video still loaded, and did not stop for good.

**Fix:** The repaired player starts itself again when it has stood still for 10 s (`rescue` in `web/live-player.js`). The unrepaired side does not, so that it shows what an ordinary player does.
