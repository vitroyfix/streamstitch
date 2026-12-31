/**
 * Streamstitch stream-utils: PNG carrier decoder and MPEG-TS timestamp repair.
 * Zero runtime deps. Works on Node 22.6+ and in browsers (DecompressionStream).
 */

const TS_PACKET_SIZE = 188;
const TS_NULL_PID = 0x1fff;
/** 2^33 — must NOT use `1 << 33` in JS (shifts are mod 32). */
const PTS_MOD = 0x2_0000_0000;
const JUMP_THRESHOLD = 45_000; // 0.5 s at 90 kHz
/** Recent positive steps kept per PID; typical = median of this window. */
const RECENT_STEPS = 8;

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAGIC = new TextEncoder().encode("TIKTIKPX");
const HEADER_SIZE = 12; // magic (8) + length (4)
const BPP = 3; // 8-bit RGB

/** Default safety caps for untrusted PNG carriers (64 MiB). */
const MAX_DECODED_IMAGE_BYTES = 64 * 1024 * 1024;
const MAX_CARRIER_PAYLOAD_BYTES = 64 * 1024 * 1024;
const MAX_SEGMENT_BYTES = 64 * 1024 * 1024;

export interface DecodeLimits {
  maxImageBytes?: number;
  maxPayloadBytes?: number;
  maxSegmentBytes?: number;
}

/** Stream IDs whose PES header has no PTS/DTS fields (ISO 13818-1). */
const NO_PTS_DTS_STREAM_IDS = new Set([
  0xbc, 0xbe, 0xbf, 0xf0, 0xf1, 0xf2, 0xf8, 0xff,
]);
/**
 * Only these PES stream IDs (plus PMT-declared AC-3/E-AC-3 on 0xBD) drive jump
 * detection (ISO 13818-1 Table 2-22). Other timestamped PES (e.g. subtitles on
 * 0xBD, metadata on 0xFD) still receive the offset.
 */
const VIDEO_STREAM_ID_MIN = 0xe0;
const VIDEO_STREAM_ID_MAX = 0xef;
const AUDIO_STREAM_ID_MIN = 0xc0;
const AUDIO_STREAM_ID_MAX = 0xdf;
const PRIVATE_STREAM_1 = 0xbd;

const PMT_STREAM_TYPE_PRIVATE_DATA = 0x06;
const PMT_STREAM_TYPE_AC3 = 0x81;
const PMT_STREAM_TYPE_EAC3 = 0x87;
const DESC_REGISTRATION = 0x05;
const DESC_DVB_AC3 = 0x6a;
const DESC_DVB_EAC3 = 0x7a;
const REG_AC3 = new TextEncoder().encode("AC-3");
const REG_EAC3 = new TextEncoder().encode("EAC3");

export interface TsFixStats {
  packets: number;
  pesTimestamps: number;
  jumps: number;
  finalOffset: number;
  pcrsAdjusted: number;
  continuityErrors: number;
}

/** True for MPEG video (0xE0-0xEF), MPEG audio (0xC0-0xDF), or PMT-declared AC-3/E-AC-3 on 0xBD. */
function detectsJumps(
  streamId: number,
  pid = -1,
  audioPrivatePids?: Set<number>,
): boolean {
  if (streamId >= VIDEO_STREAM_ID_MIN && streamId <= VIDEO_STREAM_ID_MAX) {
    return true;
  }
  if (streamId >= AUDIO_STREAM_ID_MIN && streamId <= AUDIO_STREAM_ID_MAX) {
    return true;
  }
  return (
    streamId === PRIVATE_STREAM_1 &&
    audioPrivatePids !== undefined &&
    audioPrivatePids.has(pid)
  );
}

function descriptorsIndicateAc3(
  buf: Uint8Array,
  start: number,
  end: number,
): boolean {
  let pos = start;
  while (pos + 2 <= end) {
    const tag = buf[pos]!;
    const dlen = buf[pos + 1]!;
    if (pos + 2 + dlen > end) break;
    if (tag === DESC_DVB_AC3 || tag === DESC_DVB_EAC3) return true;
    if (tag === DESC_REGISTRATION && dlen >= 4) {
      if (bytesEqual(buf, REG_AC3, pos + 2) || bytesEqual(buf, REG_EAC3, pos + 2)) {
        return true;
      }
    }
    pos += 2 + dlen;
  }
  return false;
}

function parsePatSection(
  buf: Uint8Array,
  payload: number,
  limit: number,
  pmtPids: Set<number>,
): void {
  if (payload >= limit) return;
  const pointer = buf[payload]!;
  const sec = payload + 1 + pointer;
  if (sec + 3 > limit) return;
  if (buf[sec] !== 0x00 || (buf[sec + 1]! & 0x80) === 0) return;
  const secLen = ((buf[sec + 1]! & 0x0f) << 8) | buf[sec + 2]!;
  const secEnd = sec + 3 + secLen;
  if (secLen < 9 || secEnd > limit) return;
  const bodyEnd = secEnd - 4;
  let pos = sec + 8;
  while (pos + 4 <= bodyEnd) {
    const programNum = (buf[pos]! << 8) | buf[pos + 1]!;
    const progPid = ((buf[pos + 2]! & 0x1f) << 8) | buf[pos + 3]!;
    if (programNum !== 0) pmtPids.add(progPid);
    pos += 4;
  }
}

function parsePmtSection(
  buf: Uint8Array,
  payload: number,
  limit: number,
  audioPrivatePids: Set<number>,
): void {
  if (payload >= limit) return;
  const pointer = buf[payload]!;
  const sec = payload + 1 + pointer;
  if (sec + 3 > limit) return;
  if (buf[sec] !== 0x02 || (buf[sec + 1]! & 0x80) === 0) return;
  const secLen = ((buf[sec + 1]! & 0x0f) << 8) | buf[sec + 2]!;
  const secEnd = sec + 3 + secLen;
  if (secLen < 13 || secEnd > limit) return;
  const bodyEnd = secEnd - 4;
  if (sec + 12 > bodyEnd) return;
  const progInfoLen = ((buf[sec + 10]! & 0x0f) << 8) | buf[sec + 11]!;
  let pos = sec + 12 + progInfoLen;
  while (pos + 5 <= bodyEnd) {
    const streamType = buf[pos]!;
    const elemPid = ((buf[pos + 1]! & 0x1f) << 8) | buf[pos + 2]!;
    const esInfoLen = ((buf[pos + 3]! & 0x0f) << 8) | buf[pos + 4]!;
    const descStart = pos + 5;
    const descEnd = descStart + esInfoLen;
    if (descEnd > bodyEnd) break;
    const isAc3 =
      streamType === PMT_STREAM_TYPE_AC3 ||
      streamType === PMT_STREAM_TYPE_EAC3 ||
      (streamType === PMT_STREAM_TYPE_PRIVATE_DATA &&
        descriptorsIndicateAc3(buf, descStart, descEnd));
    if (isAc3) {
      audioPrivatePids.add(elemPid);
    } else {
      audioPrivatePids.delete(elemPid);
    }
    pos = descEnd;
  }
}

// ---------------------------------------------------------------------------
// CRC-32 (PNG / ISO 3309), pure JS — no Node zlib dependency
// ---------------------------------------------------------------------------

const CRC_TABLE: Uint32Array = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(data: Uint8Array, start = 0, end: number = data.length): number {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) {
    c = CRC_TABLE[(c ^ data[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

// ---------------------------------------------------------------------------
// Byte helpers — arithmetic for values that can exceed 31 bits
// ---------------------------------------------------------------------------

function readU32BE(buf: Uint8Array, off: number): number {
  return (
    buf[off]! * 0x1000000 +
    buf[off + 1]! * 0x10000 +
    buf[off + 2]! * 0x100 +
    buf[off + 3]!
  );
}

function writeU32BE(buf: Uint8Array, off: number, value: number): void {
  buf[off] = (value / 0x1000000) & 0xff;
  buf[off + 1] = (value / 0x10000) & 0xff;
  buf[off + 2] = (value / 0x100) & 0xff;
  buf[off + 3] = value & 0xff;
}

/** Positive modulo into [0, PTS_MOD). JS `%` is signed. */
function mod33(n: number): number {
  const r = n % PTS_MOD;
  return r < 0 ? r + PTS_MOD : r;
}

function bytesEqual(a: Uint8Array, b: Uint8Array, aOff = 0): boolean {
  if (a.length - aOff < b.length) return false;
  for (let i = 0; i < b.length; i++) {
    if (a[aOff + i] !== b[i]) return false;
  }
  return true;
}

async function decompress(
  data: Uint8Array,
  format: CompressionFormat,
  maxBytes: number,
): Promise<Uint8Array> {
  if (maxBytes < 0) {
    throw new Error("maxBytes must be non-negative");
  }
  const ds = new DecompressionStream(format);
  const stream = new Blob([data]).stream().pipeThrough(ds);
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`decompressed data exceeds limit (${maxBytes} bytes)`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const chunk of chunks) {
    out.set(chunk, off);
    off += chunk.byteLength;
  }
  return out;
}

// ---------------------------------------------------------------------------
// PNG unfilter (types 0–4)
// ---------------------------------------------------------------------------

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function unfilterRow(
  filterType: number,
  filt: Uint8Array,
  prev: Uint8Array,
  bpp: number = BPP,
): Uint8Array {
  const n = filt.length;
  const out = new Uint8Array(n);
  if (filterType === 0) {
    out.set(filt);
  } else if (filterType === 1) {
    // Sub
    for (let i = 0; i < n; i++) {
      const left = i >= bpp ? out[i - bpp]! : 0;
      out[i] = (filt[i]! + left) & 0xff;
    }
  } else if (filterType === 2) {
    // Up
    for (let i = 0; i < n; i++) {
      const up = prev.length > 0 ? prev[i]! : 0;
      out[i] = (filt[i]! + up) & 0xff;
    }
  } else if (filterType === 3) {
    // Average
    for (let i = 0; i < n; i++) {
      const left = i >= bpp ? out[i - bpp]! : 0;
      const up = prev.length > 0 ? prev[i]! : 0;
      out[i] = (filt[i]! + Math.floor((left + up) / 2)) & 0xff;
    }
  } else if (filterType === 4) {
    // Paeth
    for (let i = 0; i < n; i++) {
      const left = i >= bpp ? out[i - bpp]! : 0;
      const up = prev.length > 0 ? prev[i]! : 0;
      const upLeft = prev.length > 0 && i >= bpp ? prev[i - bpp]! : 0;
      out[i] = (filt[i]! + paethPredictor(left, up, upLeft)) & 0xff;
    }
  } else {
    throw new Error(`unsupported PNG filter type: ${filterType}`);
  }
  return out;
}

/**
 * Decode an 8-bit RGB non-interlaced PNG into raw pixels.
 * Concatenates all IDAT chunks, inflates via DecompressionStream("deflate")
 * with an upper size bound, and unfilters types 0–4.
 */
export async function decodePng(
  data: Uint8Array,
  limits: Pick<DecodeLimits, "maxImageBytes"> = {},
): Promise<{ rgb: Uint8Array; width: number; height: number }> {
  const maxImageBytes = limits.maxImageBytes ?? MAX_DECODED_IMAGE_BYTES;
  if (!bytesEqual(data, PNG_SIGNATURE)) {
    throw new Error("missing PNG signature");
  }
  let pos = PNG_SIGNATURE.length;
  let width = -1;
  let height = -1;
  const idatParts: Uint8Array[] = [];
  let idatTotal = 0;

  while (pos + 12 <= data.length) {
    const length = readU32BE(data, pos);
    pos += 4;
    const typeStart = pos;
    const chunkType = data.subarray(pos, pos + 4);
    pos += 4;
    if (pos + length + 4 > data.length) {
      throw new Error("truncated PNG chunk");
    }
    const chunkData = data.subarray(pos, pos + length);
    pos += length;
    const crcExpected = readU32BE(data, pos);
    pos += 4;
    const crcActual = crc32(data, typeStart, typeStart + 4 + length);
    if (crcActual !== crcExpected) {
      throw new Error(`bad CRC for ${String.fromCharCode(...chunkType)}`);
    }

    const type = String.fromCharCode(
      chunkType[0]!,
      chunkType[1]!,
      chunkType[2]!,
      chunkType[3]!,
    );
    if (type === "IHDR") {
      if (length !== 13) throw new Error("invalid IHDR length");
      width = readU32BE(chunkData, 0);
      height = readU32BE(chunkData, 4);
      if (width === 0 || height === 0) {
        throw new Error("PNG width and height must be positive");
      }
      const bitDepth = chunkData[8]!;
      const colorType = chunkData[9]!;
      const compression = chunkData[10]!;
      const filtr = chunkData[11]!;
      const interlace = chunkData[12]!;
      if (
        bitDepth !== 8 ||
        colorType !== 2 ||
        compression !== 0 ||
        filtr !== 0 ||
        interlace !== 0
      ) {
        throw new Error(
          "only 8-bit RGB non-interlaced PNGs with standard filter/compression are supported",
        );
      }
    } else if (type === "IDAT") {
      idatParts.push(chunkData);
      idatTotal += chunkData.length;
    } else if (type === "IEND") {
      break;
    }
  }

  if (width < 0 || height < 0) throw new Error("PNG missing IHDR");
  if (idatTotal === 0) throw new Error("PNG missing IDAT");

  const stride = width * BPP;
  const expected = height * (1 + stride);
  if (!Number.isSafeInteger(expected) || expected > maxImageBytes) {
    throw new Error(
      `PNG image size ${expected} exceeds limit (${maxImageBytes} bytes)`,
    );
  }

  const idat = new Uint8Array(idatTotal);
  let o = 0;
  for (const part of idatParts) {
    idat.set(part, o);
    o += part.length;
  }

  const raw = await decompress(idat, "deflate", expected);
  if (raw.length !== expected) {
    throw new Error(`inflated size ${raw.length} != expected ${expected}`);
  }

  const rgb = new Uint8Array(height * stride);
  let prev = new Uint8Array(0);
  let offset = 0;
  for (let y = 0; y < height; y++) {
    const filterType = raw[offset]!;
    offset += 1;
    const filt = raw.subarray(offset, offset + stride);
    offset += stride;
    const row = unfilterRow(filterType, filt, prev);
    rgb.set(row, y * stride);
    prev = row;
  }
  return { rgb, width, height };
}

/**
 * Pull the gzipped MPEG-TS segment out of RGB frame pixels (TIKTIKPX carrier).
 */
export async function extractSegmentFromPixels(
  rgb: Uint8Array,
  limits: Pick<DecodeLimits, "maxPayloadBytes" | "maxSegmentBytes"> = {},
): Promise<Uint8Array> {
  const maxPayloadBytes = limits.maxPayloadBytes ?? MAX_CARRIER_PAYLOAD_BYTES;
  const maxSegmentBytes = limits.maxSegmentBytes ?? MAX_SEGMENT_BYTES;
  if (rgb.length < HEADER_SIZE) {
    throw new Error("frame too small for carrier header");
  }
  if (!bytesEqual(rgb, MAGIC)) {
    throw new Error(
      `bad carrier magic: ${String.fromCharCode(...rgb.subarray(0, 8))}`,
    );
  }
  const length = readU32BE(rgb, 8);
  if (length > maxPayloadBytes) {
    throw new Error(
      `declared payload length ${length} exceeds limit (${maxPayloadBytes} bytes)`,
    );
  }
  const end = HEADER_SIZE + length;
  if (end > rgb.length) {
    throw new Error(`payload length ${length} exceeds frame size ${rgb.length}`);
  }
  return decompress(rgb.subarray(HEADER_SIZE, end), "gzip", maxSegmentBytes);
}

/** Decode a carrier PNG frame and return the embedded MPEG-TS segment bytes. */
export async function pngToSegment(
  pngData: Uint8Array,
  limits: DecodeLimits = {},
): Promise<Uint8Array> {
  const { rgb } = await decodePng(pngData, limits);
  return extractSegmentFromPixels(rgb, limits);
}

// ---------------------------------------------------------------------------
// MPEG-TS timestamp repair (tsfix)
// ---------------------------------------------------------------------------

function readPts(buf: Uint8Array, off: number): number {
  const b0 = buf[off]!;
  const b1 = buf[off + 1]!;
  const b2 = buf[off + 2]!;
  const b3 = buf[off + 3]!;
  const b4 = buf[off + 4]!;
  // Arithmetic — `<< 29` would truncate through ToInt32.
  return (
    (b0 & 0x0e) * 0x20000000 +
    b1 * 0x400000 +
    (b2 & 0xfe) * 0x4000 +
    b3 * 0x80 +
    ((b4 & 0xfe) >> 1)
  );
}

function writePts(buf: Uint8Array, off: number, ts: number, prefix: number): void {
  ts = mod33(ts);
  // High 3 bits of 33-bit ts live in byte0; use division, not >> 30 on a float path.
  const hi = Math.floor(ts / 0x40000000); // bits 32..30
  const mid = Math.floor(ts / 0x400000) % 0x100; // bits 29..22
  const lo15 = Math.floor(ts / 0x8000) % 0x80; // bits 21..15
  const mid7 = Math.floor(ts / 0x80) % 0x100; // bits 14..7
  const lo7 = ts % 0x80; // bits 6..0
  buf[off] = ((prefix & 0xf) << 4) | ((hi & 0x7) << 1) | 0x01;
  buf[off + 1] = mid & 0xff;
  buf[off + 2] = ((lo15 & 0x7f) << 1) | 0x01;
  buf[off + 3] = mid7 & 0xff;
  buf[off + 4] = ((lo7 & 0x7f) << 1) | 0x01;
}

function readPcrBase(buf: Uint8Array, off: number): number {
  return (
    buf[off]! * 0x2000000 +
    buf[off + 1]! * 0x20000 +
    buf[off + 2]! * 0x200 +
    buf[off + 3]! * 2 +
    (buf[off + 4]! >> 7)
  );
}

function writePcrBase(buf: Uint8Array, off: number, pcrBase: number): void {
  pcrBase = mod33(pcrBase);
  const reserved = (buf[off + 4]! >> 1) & 0x3f;
  const extHi = buf[off + 4]! & 0x01;
  buf[off] = Math.floor(pcrBase / 0x2000000) & 0xff;
  buf[off + 1] = Math.floor(pcrBase / 0x20000) & 0xff;
  buf[off + 2] = Math.floor(pcrBase / 0x200) & 0xff;
  buf[off + 3] = Math.floor(pcrBase / 2) & 0xff;
  buf[off + 4] = ((pcrBase & 0x01) << 7) | (reserved << 1) | extHi;
}

function payloadOffset(buf: Uint8Array, base: number): number | null {
  const afc = (buf[base + 3]! >> 4) & 0x03;
  if (afc === 0 || afc === 2) return null;
  if (afc === 1) return base + 4;
  const adaptLen = buf[base + 4]!;
  return base + 5 + adaptLen;
}

function pcrOffset(buf: Uint8Array, base: number): number | null {
  const afc = (buf[base + 3]! >> 4) & 0x03;
  if (afc !== 2 && afc !== 3) return null;
  const adaptLen = buf[base + 4]!;
  // Need flags byte + 6 PCR bytes (adaptation_field_length >= 7).
  if (adaptLen < 7) return null;
  const flags = buf[base + 5]!;
  if ((flags & 0x10) === 0) return null;
  return base + 6;
}

interface PesTimestamps {
  pts: number | null;
  dts: number | null;
  ptsOff: number | null;
  dtsOff: number | null;
  timeline: number;
}

function parsePesTimestamps(
  buf: Uint8Array,
  pesOff: number,
  limit: number,
): PesTimestamps | null {
  if (pesOff + 9 > limit) return null;
  if (buf[pesOff] !== 0x00 || buf[pesOff + 1] !== 0x00 || buf[pesOff + 2] !== 0x01) {
    return null;
  }
  const streamId = buf[pesOff + 3]!;
  if (NO_PTS_DTS_STREAM_IDS.has(streamId)) return null;
  const flags = buf[pesOff + 7]!;
  const ptsDtsFlags = (flags >> 6) & 0x03;
  const hdrLen = buf[pesOff + 8]!;
  const dataStart = pesOff + 9;
  if (dataStart + hdrLen > limit) return null;

  let pts: number | null = null;
  let dts: number | null = null;
  let ptsOff: number | null = null;
  let dtsOff: number | null = null;

  if (ptsDtsFlags === 0x02) {
    if (hdrLen < 5) return null;
    ptsOff = dataStart;
    pts = readPts(buf, ptsOff);
  } else if (ptsDtsFlags === 0x03) {
    if (hdrLen < 10) return null;
    ptsOff = dataStart;
    dtsOff = dataStart + 5;
    pts = readPts(buf, ptsOff);
    dts = readPts(buf, dtsOff);
  } else {
    return null;
  }

  const timeline = dts !== null ? dts : pts;
  if (timeline === null) return null;
  return { pts, dts, ptsOff, dtsOff, timeline };
}

/** Median = sorted(values)[floor(len/2)] (matches Python reference). */
function median(values: number[]): number {
  const ordered = [...values].sort((a, b) => a - b);
  return ordered[Math.floor(ordered.length / 2)]!;
}

/**
 * Median of pid's recent normal steps; else median of other PIDs' medians;
 * else 0.
 */
function typicalFor(
  pid: number,
  recentSteps: Map<number, number[]>,
): number {
  const samples = recentSteps.get(pid);
  if (samples !== undefined && samples.length > 0) {
    return median(samples);
  }
  const others: number[] = [];
  for (const v of recentSteps.values()) {
    if (v.length > 0) others.push(median(v));
  }
  if (others.length === 0) return 0;
  return median(others);
}

/** Signed step on the 33-bit timeline in (-2^32, 2^32]. */
function signedDelta(prev: number, curr: number): number {
  const raw = mod33(curr - prev);
  if (raw > PTS_MOD / 2) return raw - PTS_MOD;
  return raw;
}

/**
 * Jump iff signed_step > typical + JUMP_THRESHOLD (forward splice) or
 * signed_step < -JUMP_THRESHOLD (large backward). Before this PID has
 * samples, compare against other PIDs' medians; on a cold start only a
 * large backward step is a jump.
 */
function isJump(
  stepSigned: number,
  pid: number,
  recentSteps: Map<number, number[]>,
): boolean {
  const samples = recentSteps.get(pid);
  if (samples !== undefined && samples.length > 0) {
    const typ = median(samples);
    return stepSigned > typ + JUMP_THRESHOLD || stepSigned < -JUMP_THRESHOLD;
  }
  const others: number[] = [];
  for (const v of recentSteps.values()) {
    if (v.length > 0) others.push(median(v));
  }
  if (others.length > 0) {
    const typ = median(others);
    return stepSigned > typ + JUMP_THRESHOLD || stepSigned < -JUMP_THRESHOLD;
  }
  return stepSigned < -JUMP_THRESHOLD;
}

function pushRecent(recentSteps: Map<number, number[]>, pid: number, step: number): void {
  let bucket = recentSteps.get(pid);
  if (bucket === undefined) {
    bucket = [];
    recentSteps.set(pid, bucket);
  }
  bucket.push(step);
  if (bucket.length > RECENT_STEPS) bucket.shift();
}

/**
 * Constant-memory streaming MPEG-TS timestamp repairer.
 *
 * Accepts arbitrary byte chunks via `push()`, buffers at most 187 trailing
 * bytes across calls, tracks PAT/PMT AC-3 audio PIDs and continuity counters,
 * and returns any trailing non-aligned bytes on `flush()`.
 */
export class TsFixer {
  private offset = 0;
  private readonly applied = new Map<number, number>();
  private videoPid: number | null = null;
  private readonly recentSteps = new Map<number, number[]>();
  private readonly prevOut = new Map<number, number>();
  private readonly pmtPids = new Set<number>();
  private readonly audioPrivatePids = new Set<number>();
  private readonly prevCc = new Map<number, number>();
  private carry = new Uint8Array(0);
  private stats: TsFixStats = {
    packets: 0,
    pesTimestamps: 0,
    jumps: 0,
    finalOffset: 0,
    pcrsAdjusted: 0,
    continuityErrors: 0,
  };

  getStats(): TsFixStats {
    return { ...this.stats };
  }

  private trackContinuity(buf: Uint8Array, base: number, pid: number): void {
    if (pid === TS_NULL_PID) return;
    const afc = (buf[base + 3]! >> 4) & 0x03;
    const cc = buf[base + 3]! & 0x0f;
    let discontinuity = false;
    if (afc === 2 || afc === 3) {
      const adaptLen = buf[base + 4]!;
      if (adaptLen >= 1 && (buf[base + 5]! & 0x80) !== 0) {
        discontinuity = true;
      }
    }
    if (afc !== 1 && afc !== 3) {
      if (discontinuity) this.prevCc.delete(pid);
      return;
    }
    const prev = this.prevCc.get(pid);
    if (prev !== undefined && !discontinuity) {
      if (cc !== prev && cc !== ((prev + 1) & 0x0f)) {
        this.stats.continuityErrors += 1;
      }
    }
    this.prevCc.set(pid, cc);
  }

  private processPacket(buf: Uint8Array, base: number): void {
    this.stats.packets += 1;
    if (buf[base] !== 0x47) return;

    const pid = ((buf[base + 1]! & 0x1f) << 8) | buf[base + 2]!;
    const pusi = (buf[base + 1]! >> 6) & 0x01;
    const packetEnd = base + TS_PACKET_SIZE;

    this.trackContinuity(buf, base, pid);

    // PES before PCR so a jump packet's PCR already sees the new offset.
    if (pusi) {
      const payload = payloadOffset(buf, base);
      if (payload !== null && payload < packetEnd) {
        if (pid === 0x0000) {
          parsePatSection(buf, payload, packetEnd, this.pmtPids);
        } else if (this.pmtPids.has(pid)) {
          parsePmtSection(buf, payload, packetEnd, this.audioPrivatePids);
        } else {
          const parsed = parsePesTimestamps(buf, payload, packetEnd);
          if (parsed !== null) {
            const { pts, dts, ptsOff, dtsOff, timeline } = parsed;
            this.stats.pesTimestamps += 1;
            const streamId = buf[payload + 3]!;
            let own =
              (this.videoPid !== null ? this.applied.get(this.videoPid) : undefined) ??
              this.offset;
            if (detectsJumps(streamId, pid, this.audioPrivatePids)) {
              if (
                this.videoPid === null &&
                streamId >= VIDEO_STREAM_ID_MIN &&
                streamId <= VIDEO_STREAM_ID_MAX
              ) {
                this.videoPid = pid;
              }
              own = this.applied.get(pid) ?? this.offset;
              const prev = this.prevOut.get(pid);
              if (prev !== undefined) {
                const corrected = mod33(timeline - own);
                const step = mod33(corrected - prev);
                const stepSigned = signedDelta(prev, corrected);
                if (isJump(stepSigned, pid, this.recentSteps)) {
                  const sharedStep = signedDelta(prev, mod33(timeline - this.offset));
                  if (!isJump(sharedStep, pid, this.recentSteps)) {
                    own = this.offset;
                  } else {
                    const typ = typicalFor(pid, this.recentSteps);
                    own = mod33(own + step - typ);
                    this.offset = own;
                    this.stats.jumps += 1;
                  }
                } else if (stepSigned > 0) {
                  pushRecent(this.recentSteps, pid, stepSigned);
                }
              }
              this.applied.set(pid, own);
              this.prevOut.set(pid, mod33(timeline - own));
            }

            if (pts !== null && ptsOff !== null) {
              writePts(buf, ptsOff, mod33(pts - own), (buf[ptsOff]! >> 4) & 0xf);
            }
            if (dts !== null && dtsOff !== null) {
              writePts(buf, dtsOff, mod33(dts - own), (buf[dtsOff]! >> 4) & 0xf);
            }
          }
        }
      }
    }

    const pOff = pcrOffset(buf, base);
    if (pOff !== null && pOff + 6 <= packetEnd) {
      const pcrBase = readPcrBase(buf, pOff);
      const pcrApply =
        this.applied.get(pid) ??
        (this.videoPid !== null ? this.applied.get(this.videoPid) : undefined) ??
        this.offset;
      writePcrBase(buf, pOff, mod33(pcrBase - pcrApply));
      this.stats.pcrsAdjusted += 1;
    }

    this.stats.finalOffset = this.offset;
  }

  /** Feed an arbitrary byte chunk and return repaired complete packets. */
  push(chunk: Uint8Array): Uint8Array {
    if (chunk.length === 0) return new Uint8Array(0);
    let buf: Uint8Array;
    if (this.carry.length > 0) {
      buf = new Uint8Array(this.carry.length + chunk.length);
      buf.set(this.carry, 0);
      buf.set(chunk, this.carry.length);
      this.carry = new Uint8Array(0);
    } else {
      buf = new Uint8Array(chunk);
    }

    const complete = buf.length - (buf.length % TS_PACKET_SIZE);
    for (let base = 0; base < complete; base += TS_PACKET_SIZE) {
      this.processPacket(buf, base);
    }

    if (complete < buf.length) {
      this.carry = buf.slice(complete);
    }
    return complete === buf.length ? buf : buf.subarray(0, complete);
  }

  /** Return any buffered trailing (<188 B) bytes untouched and clear carry. */
  flush(): Uint8Array {
    if (this.carry.length === 0) return new Uint8Array(0);
    const out = this.carry;
    this.carry = new Uint8Array(0);
    return out;
  }
}

/**
 * Remove large timestamp jumps from an MPEG-TS byte string.
 *
 * Walks 188-byte packets. At each PES start, reads DTS (or PTS if no DTS).
 * Maintains one shared offset across PIDs. Per PID, typical is the median of
 * the last few positive normal steps. A step on PID X is a jump only if
 * step > typical[X] + 45000 or step < -45000 (with fallback before samples
 * exist); then (unsigned_step - typical) is added to the shared offset.
 * Video (0xE0-0xEF), MPEG audio (0xC0-0xDF), and PMT-declared AC-3/E-AC-3
 * audio (0xBD) PES drive jump detection. Subtracts the offset from every PTS,
 * DTS, and PCR base, modulo 2^33. PES is processed before PCR in the same
 * packet. PTS/DTS prefix nibbles are preserved.
 */
export function fixTimestamps(data: Uint8Array): Uint8Array {
  if (data.length < TS_PACKET_SIZE) {
    return new Uint8Array(data);
  }
  const fixer = new TsFixer();
  const head = fixer.push(data);
  const tail = fixer.flush();
  if (tail.length === 0) return head;
  const out = new Uint8Array(head.length + tail.length);
  out.set(head, 0);
  out.set(tail, head.length);
  return out;
}

// ---------------------------------------------------------------------------
// StreamChaos: deterministic MPEG-TS fault injector
// ---------------------------------------------------------------------------

export type ChaosFault =
  | { kind: "jump"; atPacket: number; deltaTicks: number; pid?: number }
  | { kind: "rollover"; atPacket: number; leadTicks: number }
  | { kind: "drop_packets"; atPacket: number; count: number; pid?: number }
  | { kind: "corrupt_continuity"; atPacket: number; delta: number; pid?: number }
  | { kind: "drop_pcr"; atPacket: number; count: number; pid?: number }
  | { kind: "av_skew"; atPacket: number; pid: number; deltaTicks: number };

function shiftPacketTimestamps(buf: Uint8Array, base: number, deltaTicks: number): void {
  const packetEnd = base + TS_PACKET_SIZE;
  const pusi = (buf[base + 1]! >> 6) & 0x01;
  if (pusi) {
    const payload = payloadOffset(buf, base);
    if (payload !== null && payload < packetEnd) {
      const parsed = parsePesTimestamps(buf, payload, packetEnd);
      if (parsed !== null) {
        if (parsed.pts !== null && parsed.ptsOff !== null) {
          writePts(
            buf,
            parsed.ptsOff,
            mod33(parsed.pts + deltaTicks),
            (buf[parsed.ptsOff]! >> 4) & 0xf,
          );
        }
        if (parsed.dts !== null && parsed.dtsOff !== null) {
          writePts(
            buf,
            parsed.dtsOff,
            mod33(parsed.dts + deltaTicks),
            (buf[parsed.dtsOff]! >> 4) & 0xf,
          );
        }
      }
    }
  }
  const pOff = pcrOffset(buf, base);
  if (pOff !== null && pOff + 6 <= packetEnd) {
    const pcrBase = readPcrBase(buf, pOff);
    writePcrBase(buf, pOff, mod33(pcrBase + deltaTicks));
  }
}

function applyJump(
  buf: Uint8Array,
  atPacket: number,
  deltaTicks: number,
  pidFilter?: number,
): void {
  const nPackets = Math.floor(buf.length / TS_PACKET_SIZE);
  for (let idx = Math.max(0, atPacket); idx < nPackets; idx++) {
    const base = idx * TS_PACKET_SIZE;
    if (buf[base] !== 0x47) continue;
    const pid = ((buf[base + 1]! & 0x1f) << 8) | buf[base + 2]!;
    if (pidFilter !== undefined && pid !== pidFilter) continue;
    shiftPacketTimestamps(buf, base, deltaTicks);
  }
}

/** Apply a sequence of deterministic MPEG-TS faults in order. */
export function injectFaults(data: Uint8Array, faults: ChaosFault[]): Uint8Array {
  let buf = new Uint8Array(data);
  for (const fault of faults) {
    if (fault.kind === "jump") {
      applyJump(buf, fault.atPacket, fault.deltaTicks, fault.pid);
    } else if (fault.kind === "av_skew") {
      applyJump(buf, fault.atPacket, fault.deltaTicks, fault.pid);
    } else if (fault.kind === "rollover") {
      const nPackets = Math.floor(buf.length / TS_PACKET_SIZE);
      let anchor: number | null = null;
      for (let idx = Math.max(0, fault.atPacket); idx < nPackets; idx++) {
        const base = idx * TS_PACKET_SIZE;
        if (buf[base] !== 0x47) continue;
        if (((buf[base + 1]! >> 6) & 0x01) === 0) continue;
        const payload = payloadOffset(buf, base);
        if (payload === null || payload >= base + TS_PACKET_SIZE) continue;
        const parsed = parsePesTimestamps(buf, payload, base + TS_PACKET_SIZE);
        if (parsed !== null) {
          anchor = parsed.timeline;
          break;
        }
      }
      if (anchor !== null) {
        const target = mod33(PTS_MOD - mod33(fault.leadTicks));
        const shift = mod33(target - anchor);
        applyJump(buf, 0, shift);
      }
    } else if (fault.kind === "drop_packets") {
      if (fault.count <= 0) continue;
      const nPackets = Math.floor(buf.length / TS_PACKET_SIZE);
      const kept: Uint8Array[] = [];
      let dropped = 0;
      for (let idx = 0; idx < nPackets; idx++) {
        const base = idx * TS_PACKET_SIZE;
        const pkt = buf.subarray(base, base + TS_PACKET_SIZE);
        if (idx >= fault.atPacket && dropped < fault.count && pkt[0] === 0x47) {
          const pid = ((pkt[1]! & 0x1f) << 8) | pkt[2]!;
          if (fault.pid === undefined || pid === fault.pid) {
            dropped += 1;
            continue;
          }
        }
        kept.push(pkt);
      }
      const tail = buf.subarray(nPackets * TS_PACKET_SIZE);
      const out = new Uint8Array(kept.length * TS_PACKET_SIZE + tail.length);
      for (let i = 0; i < kept.length; i++) {
        out.set(kept[i]!, i * TS_PACKET_SIZE);
      }
      out.set(tail, kept.length * TS_PACKET_SIZE);
      buf = out;
    } else if (fault.kind === "corrupt_continuity") {
      const nPackets = Math.floor(buf.length / TS_PACKET_SIZE);
      for (let idx = Math.max(0, fault.atPacket); idx < nPackets; idx++) {
        const base = idx * TS_PACKET_SIZE;
        if (buf[base] !== 0x47) continue;
        const pid = ((buf[base + 1]! & 0x1f) << 8) | buf[base + 2]!;
        if (fault.pid !== undefined && pid !== fault.pid) continue;
        const cc = buf[base + 3]! & 0x0f;
        const nextCc = (((cc + fault.delta) % 16) + 16) % 16;
        buf[base + 3] = (buf[base + 3]! & 0xf0) | nextCc;
      }
    } else if (fault.kind === "drop_pcr") {
      if (fault.count <= 0) continue;
      const nPackets = Math.floor(buf.length / TS_PACKET_SIZE);
      let cleared = 0;
      for (let idx = Math.max(0, fault.atPacket); idx < nPackets; idx++) {
        if (cleared >= fault.count) break;
        const base = idx * TS_PACKET_SIZE;
        if (buf[base] !== 0x47) continue;
        const pid = ((buf[base + 1]! & 0x1f) << 8) | buf[base + 2]!;
        if (fault.pid !== undefined && pid !== fault.pid) continue;
        if (pcrOffset(buf, base) !== null) {
          buf[base + 5] = buf[base + 5]! & ~0x10;
          cleared += 1;
        }
      }
    }
  }
  return buf;
}

// ---------------------------------------------------------------------------
// StreamLens: forensic MPEG-TS container auditor & CI contract gate
// ---------------------------------------------------------------------------

export type PidRole =
  | "video"
  | "audio"
  | "audio_ac3"
  | "subtitle_or_private"
  | "psi"
  | "null"
  | "other";

export interface PidAudit {
  pid: number;
  role: PidRole;
  packets: number;
  pesSamples: number;
  pcrSamples: number;
  typicalStepTicks: number | null;
  jumps: number;
  pcrJumps: number;
  continuityErrors: number;
  estimatedDroppedPackets: number;
}

export interface AuditFinding {
  kind: "forward_jump" | "backward_jump" | "pcr_jump" | "continuity_gap" | "invalid_sync";
  packetIndex: number;
  pid: number;
  deltaTicks?: number;
  missingSec?: number;
  expectedCc?: number;
  actualCc?: number;
  estimatedDropped?: number;
}

export interface AuditReport {
  packets: number;
  clockHz: number;
  pids: PidAudit[];
  jumpCount: number;
  pcrJumpCount: number;
  continuityErrorCount: number;
  estimatedDroppedPackets: number;
  initialAvSkewMs: number | null;
  finalAvSkewMs: number | null;
  maxAvSkewMs: number | null;
  avSkewDriftMs: number | null;
  maxPcrDriftMs: number | null;
  findings: AuditFinding[];
  verdict: "clean" | "anomalies_detected" | "invalid_stream";
}

export interface AuditPolicy {
  maxJumps?: number;
  maxPcrJumps?: number;
  maxContinuityErrors?: number;
  maxAvSkewMs?: number;
  maxAvSkewDriftMs?: number;
  maxPcrDriftMs?: number;
}

function classifyRole(streamId: number, pid: number, ac3Pids: Set<number>): PidRole {
  if (streamId >= VIDEO_STREAM_ID_MIN && streamId <= VIDEO_STREAM_ID_MAX) return "video";
  if (streamId >= AUDIO_STREAM_ID_MIN && streamId <= AUDIO_STREAM_ID_MAX) return "audio";
  if (streamId === PRIVATE_STREAM_1 && ac3Pids.has(pid)) return "audio_ac3";
  return "subtitle_or_private";
}

/** Run a forensic container audit on an MPEG-TS buffer. */
export function auditMpegTs(data: Uint8Array): AuditReport {
  const nPackets = Math.floor(data.length / TS_PACKET_SIZE);
  const pidMap = new Map<number, PidAudit>();
  const recentSteps = new Map<number, number[]>();
  const prevTs = new Map<number, number>();
  const prevPcr = new Map<number, number>();
  const prevCc = new Map<number, number>();
  const pmtPids = new Set<number>();
  const ac3Pids = new Set<number>();
  const findings: AuditFinding[] = [];

  let lastPcrGlobal: number | null = null;
  let maxPcrDriftTicks: number | null = null;
  let primaryVideoPid: number | null = null;
  let primaryAudioPid: number | null = null;
  let lastVideoTs: number | null = null;
  let lastAudioTs: number | null = null;
  let initialAvSkewMs: number | null = null;
  let finalAvSkewMs: number | null = null;
  let maxAvSkewMs: number | null = null;

  let validSyncPackets = 0;
  let badSyncPackets = 0;

  for (let idx = 0; idx < nPackets; idx++) {
    const base = idx * TS_PACKET_SIZE;
    if (data[base] !== 0x47) {
      badSyncPackets += 1;
      if (badSyncPackets <= 8) {
        findings.push({ kind: "invalid_sync", packetIndex: idx, pid: 0 });
      }
      continue;
    }
    validSyncPackets += 1;
    const pid = ((data[base + 1]! & 0x1f) << 8) | data[base + 2]!;
    const pusi = (data[base + 1]! >> 6) & 0x01;
    const afc = (data[base + 3]! >> 4) & 0x03;
    const cc = data[base + 3]! & 0x0f;
    const packetEnd = base + TS_PACKET_SIZE;

    let entry = pidMap.get(pid);
    if (entry === undefined) {
      entry = {
        pid,
        role: pid === TS_NULL_PID ? "null" : pid === 0x0000 ? "psi" : "other",
        packets: 0,
        pesSamples: 0,
        pcrSamples: 0,
        typicalStepTicks: null,
        jumps: 0,
        pcrJumps: 0,
        continuityErrors: 0,
        estimatedDroppedPackets: 0,
      };
      pidMap.set(pid, entry);
    }
    entry.packets += 1;

    const discontinuity =
      (afc === 2 || afc === 3) && data[base + 4]! >= 1 && (data[base + 5]! & 0x80) !== 0;
    if (pid !== TS_NULL_PID) {
      if (afc === 1 || afc === 3) {
        const prev = prevCc.get(pid);
        if (prev !== undefined && !discontinuity && cc !== prev && cc !== ((prev + 1) & 0x0f)) {
          const expectedCc = (prev + 1) & 0x0f;
          const dropped = (cc - expectedCc) & 0x0f;
          entry.continuityErrors += 1;
          entry.estimatedDroppedPackets += dropped;
          findings.push({
            kind: "continuity_gap",
            packetIndex: idx,
            pid,
            expectedCc,
            actualCc: cc,
            estimatedDropped: dropped,
          });
        }
        prevCc.set(pid, cc);
      } else if (discontinuity) {
        prevCc.delete(pid);
      }
    }

    const pOff = pcrOffset(data, base);
    if (pOff !== null && pOff + 6 <= packetEnd) {
      const pcrBase = readPcrBase(data, pOff);
      entry.pcrSamples += 1;
      const prev = prevPcr.get(pid);
      if (prev !== undefined) {
        const delta = signedDelta(prev, pcrBase);
        if (!discontinuity && Math.abs(delta) > JUMP_THRESHOLD) {
          entry.pcrJumps += 1;
          findings.push({
            kind: "pcr_jump",
            packetIndex: idx,
            pid,
            deltaTicks: delta,
            missingSec: delta / 90_000,
          });
        }
      }
      prevPcr.set(pid, pcrBase);
      lastPcrGlobal = pcrBase;
    }

    if (pusi) {
      const payload = payloadOffset(data, base);
      if (payload !== null && payload < packetEnd) {
        if (pid === 0x0000) {
          parsePatSection(data, payload, packetEnd, pmtPids);
        } else if (pmtPids.has(pid)) {
          entry.role = "psi";
          parsePmtSection(data, payload, packetEnd, ac3Pids);
        } else {
          const parsed = parsePesTimestamps(data, payload, packetEnd);
          if (parsed !== null) {
            const role = classifyRole(data[payload + 3]!, pid, ac3Pids);
            entry.role = role;
            entry.pesSamples += 1;

            if (lastPcrGlobal !== null) {
              const drift = Math.abs(signedDelta(lastPcrGlobal, parsed.timeline));
              if (maxPcrDriftTicks === null || drift > maxPcrDriftTicks) {
                maxPcrDriftTicks = drift;
              }
            }

            if (role === "video" || role === "audio" || role === "audio_ac3") {
              const prev = prevTs.get(pid);
              if (prev !== undefined) {
                const stepSigned = signedDelta(prev, parsed.timeline);
                const samples = recentSteps.get(pid);
                let typOpt: number | null = null;
                if (samples !== undefined && samples.length > 0) {
                  typOpt = median(samples);
                } else {
                  const others: number[] = [];
                  for (const v of recentSteps.values()) {
                    if (v.length > 0) others.push(median(v));
                  }
                  if (others.length > 0) typOpt = median(others);
                }
                const jumped =
                  typOpt !== null
                    ? stepSigned > typOpt + JUMP_THRESHOLD || stepSigned < -JUMP_THRESHOLD
                    : stepSigned < -JUMP_THRESHOLD;
                if (jumped) {
                  entry.jumps += 1;
                  const excess = stepSigned - (typOpt ?? 0);
                  findings.push({
                    kind: stepSigned > 0 ? "forward_jump" : "backward_jump",
                    packetIndex: idx,
                    pid,
                    deltaTicks: stepSigned,
                    missingSec: excess / 90_000,
                  });
                } else if (stepSigned > 0) {
                  pushRecent(recentSteps, pid, stepSigned);
                }
              }
              prevTs.set(pid, parsed.timeline);

              if (role === "video") {
                if (primaryVideoPid === null) primaryVideoPid = pid;
                if (pid === primaryVideoPid) lastVideoTs = parsed.timeline;
              } else {
                if (primaryAudioPid === null) primaryAudioPid = pid;
                if (pid === primaryAudioPid) lastAudioTs = parsed.timeline;
              }

              if (lastVideoTs !== null && lastAudioTs !== null) {
                const skewMs = signedDelta(lastVideoTs, lastAudioTs) / 90.0;
                if (initialAvSkewMs === null) initialAvSkewMs = skewMs;
                finalAvSkewMs = skewMs;
                const absMs = Math.abs(skewMs);
                if (maxAvSkewMs === null || absMs > maxAvSkewMs) maxAvSkewMs = absMs;
              }
            }
          }
        }
      }
    }
  }

  const pids = [...pidMap.values()].sort((a, b) => a.pid - b.pid);
  let jumpCount = 0;
  let pcrJumpCount = 0;
  let continuityErrorCount = 0;
  let estimatedDroppedPackets = 0;
  for (const p of pids) {
    const samples = recentSteps.get(p.pid);
    if (samples !== undefined && samples.length > 0) {
      p.typicalStepTicks = median(samples);
    }
    jumpCount += p.jumps;
    pcrJumpCount += p.pcrJumps;
    continuityErrorCount += p.continuityErrors;
    estimatedDroppedPackets += p.estimatedDroppedPackets;
  }

  const avSkewDriftMs =
    initialAvSkewMs !== null && finalAvSkewMs !== null
      ? Math.abs(finalAvSkewMs - initialAvSkewMs)
      : null;
  const maxPcrDriftMs = maxPcrDriftTicks !== null ? maxPcrDriftTicks / 90.0 : null;
  const verdict =
    validSyncPackets === 0 || badSyncPackets > 0
      ? "invalid_stream"
      : jumpCount === 0 && pcrJumpCount === 0 && continuityErrorCount === 0
        ? "clean"
        : "anomalies_detected";

  return {
    packets: nPackets,
    clockHz: 90_000,
    pids,
    jumpCount,
    pcrJumpCount,
    continuityErrorCount,
    estimatedDroppedPackets,
    initialAvSkewMs,
    finalAvSkewMs,
    maxAvSkewMs,
    avSkewDriftMs,
    maxPcrDriftMs,
    findings,
    verdict,
  };
}

/** Evaluate an AuditReport against CI contract assertions; returns violation strings. */
export function evaluateAuditPolicy(
  report: AuditReport,
  policy: AuditPolicy,
): string[] {
  const violations: string[] = [];
  if (report.verdict === "invalid_stream") {
    violations.push("invalid_stream: no valid 0x47 MPEG-TS packets or bad sync bytes");
  }
  if (policy.maxJumps !== undefined && report.jumpCount > policy.maxJumps) {
    violations.push(`jumpCount ${report.jumpCount} > maxJumps ${policy.maxJumps}`);
  }
  if (policy.maxPcrJumps !== undefined && report.pcrJumpCount > policy.maxPcrJumps) {
    violations.push(`pcrJumpCount ${report.pcrJumpCount} > maxPcrJumps ${policy.maxPcrJumps}`);
  }
  if (
    policy.maxContinuityErrors !== undefined &&
    report.continuityErrorCount > policy.maxContinuityErrors
  ) {
    violations.push(
      `continuityErrorCount ${report.continuityErrorCount} > maxContinuityErrors ${policy.maxContinuityErrors}`,
    );
  }
  if (
    policy.maxAvSkewMs !== undefined &&
    report.maxAvSkewMs !== null &&
    report.maxAvSkewMs > policy.maxAvSkewMs
  ) {
    violations.push(`maxAvSkewMs ${report.maxAvSkewMs.toFixed(3)} > ${policy.maxAvSkewMs.toFixed(3)}`);
  }
  if (
    policy.maxAvSkewDriftMs !== undefined &&
    report.avSkewDriftMs !== null &&
    report.avSkewDriftMs > policy.maxAvSkewDriftMs
  ) {
    violations.push(
      `avSkewDriftMs ${report.avSkewDriftMs.toFixed(3)} > ${policy.maxAvSkewDriftMs.toFixed(3)}`,
    );
  }
  if (
    policy.maxPcrDriftMs !== undefined &&
    report.maxPcrDriftMs !== null &&
    report.maxPcrDriftMs > policy.maxPcrDriftMs
  ) {
    violations.push(
      `maxPcrDriftMs ${report.maxPcrDriftMs.toFixed(3)} > ${policy.maxPcrDriftMs.toFixed(3)}`,
    );
  }
  return violations;
}

export {
  TS_PACKET_SIZE,
  PTS_MOD,
  JUMP_THRESHOLD,
  MAGIC,
  HEADER_SIZE,
  BPP,
  PNG_SIGNATURE,
  MAX_DECODED_IMAGE_BYTES,
  MAX_CARRIER_PAYLOAD_BYTES,
  MAX_SEGMENT_BYTES,
  writeU32BE,
  readU32BE,
  mod33,
  crc32,
};
