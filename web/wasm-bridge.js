/**
 * Zero-dependency WebAssembly bridge for `stream_wasm.wasm`.
 * Works identically in browsers (WebAssembly.instantiateStreaming) and Node.js.
 */

const textDecoder = new TextDecoder("utf-8");
const textEncoder = new TextEncoder();

function buildDummyWbindgenImports(wasmModule) {
  const imports = {};
  for (const imp of WebAssembly.Module.imports(wasmModule)) {
    if (!imports[imp.module]) imports[imp.module] = {};
    if (imp.kind === "function") {
      imports[imp.module][imp.name] = () => 0;
    }
  }
  return imports;
}

/**
 * Instantiate `stream_wasm.wasm` from either a URL string or a Uint8Array / ArrayBuffer.
 */
export async function loadStreamstitchWasm(source = "/wasm/stream_wasm.wasm") {
  let bytes;
  if (typeof source === "string") {
    const resp = await fetch(source);
    if (!resp.ok) {
      throw new Error(`Failed to fetch ${source}: HTTP ${resp.status}`);
    }
    bytes = new Uint8Array(await resp.arrayBuffer());
  } else if (source instanceof Uint8Array) {
    bytes = source;
  } else {
    bytes = new Uint8Array(source);
  }

  const module = await WebAssembly.compile(bytes);
  const instance = await WebAssembly.instantiate(module, buildDummyWbindgenImports(module));
  const ex = instance.exports;

  function callWithBytes(fn, inputBytes, ...extraArgs) {
    const data = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
    const ptr = ex.wasm_alloc(data.length);
    try {
      new Uint8Array(ex.memory.buffer, ptr, data.length).set(data);
      const rc = fn(ptr, data.length, ...extraArgs);
      if (rc !== 0) {
        const errPtr = ex.wasm_error_ptr();
        const errLen = ex.wasm_error_len();
        const msg = textDecoder.decode(new Uint8Array(ex.memory.buffer, errPtr, errLen));
        throw new Error(msg || `WASM call failed with code ${rc}`);
      }
      const resPtr = ex.wasm_result_ptr();
      const resLen = ex.wasm_result_len();
      return new Uint8Array(ex.memory.buffer, resPtr, resLen).slice();
    } finally {
      ex.wasm_free(ptr, data.length);
    }
  }

  function readMetaJson() {
    const ptr = ex.wasm_meta_ptr();
    const len = ex.wasm_meta_len();
    return JSON.parse(textDecoder.decode(new Uint8Array(ex.memory.buffer, ptr, len)));
  }

  function callWithBuffers(fn, buffers, ...extraArgs) {
    const allocs = buffers.map((buf) => {
      const data = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
      const ptr = ex.wasm_alloc(data.length);
      if (data.length > 0) {
        new Uint8Array(ex.memory.buffer, ptr, data.length).set(data);
      }
      return { ptr, len: data.length };
    });
    try {
      const flatArgs = [];
      for (const a of allocs) {
        flatArgs.push(a.ptr, a.len);
      }
      const rc = fn(...flatArgs, ...extraArgs);
      if (rc !== 0) {
        const errPtr = ex.wasm_error_ptr();
        const errLen = ex.wasm_error_len();
        const msg = textDecoder.decode(new Uint8Array(ex.memory.buffer, errPtr, errLen));
        throw new Error(msg || `WASM call failed with code ${rc}`);
      }
      const resPtr = ex.wasm_result_ptr();
      const resLen = ex.wasm_result_len();
      return new Uint8Array(ex.memory.buffer, resPtr, resLen).slice();
    } finally {
      for (const a of allocs) {
        ex.wasm_free(a.ptr, a.len);
      }
    }
  }

  return {
    wasmBytes: bytes.byteLength,

    tsFix(tsBytes) {
      return callWithBytes(ex.wasm_ts_fix, tsBytes);
    },

    tsRemuxMp4(tsBytes) {
      return callWithBytes(ex.wasm_ts_remux_mp4, tsBytes);
    },

    tsRepairToMp4(tsBytes) {
      return callWithBytes(ex.wasm_ts_repair_to_mp4, tsBytes);
    },

    tsAudit(tsBytes) {
      const jsonBytes = callWithBytes(ex.wasm_ts_audit_json, tsBytes);
      return JSON.parse(textDecoder.decode(jsonBytes));
    },

    tsAutopsy(beforeTsBytes, afterTsBytes) {
      const jsonBytes = callWithBuffers(ex.wasm_ts_autopsy_json, [beforeTsBytes, afterTsBytes]);
      return JSON.parse(textDecoder.decode(jsonBytes));
    },

    tsTimeline(tsBytes) {
      const jsonBytes = callWithBytes(ex.wasm_ts_timeline_json, tsBytes);
      return JSON.parse(textDecoder.decode(jsonBytes));
    },

    tsChaosJump(tsBytes, atPacket, deltaTicks) {
      return callWithBytes(ex.wasm_ts_chaos_jump, tsBytes, atPacket >>> 0, Number(deltaTicks));
    },

    tsChaosDropPackets(tsBytes, atPacket, count) {
      return callWithBytes(ex.wasm_ts_chaos_drop_packets, tsBytes, atPacket >>> 0, count >>> 0);
    },

    pngPack(tsBytes, width = 320) {
      return callWithBytes(ex.wasm_png_pack, tsBytes, width >>> 0);
    },

    pngUnpack(pngBytes) {
      return callWithBytes(ex.wasm_png_unpack, pngBytes);
    },

    pngEncodeRgb(rgbBytes, width, height) {
      return callWithBytes(ex.wasm_png_encode_rgb, rgbBytes, width >>> 0, height >>> 0);
    },

    pngDecodeRgb(pngBytes) {
      const pixels = callWithBytes(ex.wasm_png_decode_rgb, pngBytes);
      const { width, height } = readMetaJson();
      return { pixels, width, height };
    },

    vaultPack(dataBytes, passphrase = "", width = 240) {
      let salt = new Uint8Array(0);
      if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
        salt = new Uint8Array(12);
        globalThis.crypto.getRandomValues(salt);
      }
      return callWithBuffers(
        ex.wasm_vault_pack,
        [dataBytes, textEncoder.encode(passphrase), salt],
        width >>> 0,
      );
    },

    vaultUnpack(pngBytes, passphrase = "") {
      const payload = callWithBuffers(ex.wasm_vault_unpack, [
        pngBytes,
        textEncoder.encode(passphrase),
      ]);
      const meta = readMetaJson();
      return {
        payload,
        bytesCorrected: meta.bytes_corrected,
        encrypted: meta.encrypted,
        sha256: meta.sha256,
      };
    },

    stegoEmbed(coverPngBytes, message, passphrase = "") {
      let salt = new Uint8Array(0);
      if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
        salt = new Uint8Array(12);
        globalThis.crypto.getRandomValues(salt);
      }
      return callWithBuffers(ex.wasm_stego_embed, [
        coverPngBytes,
        textEncoder.encode(message),
        textEncoder.encode(passphrase),
        salt,
      ]);
    },

    stegoExtract(stegoPngBytes, passphrase = "") {
      const jsonBytes = callWithBuffers(ex.wasm_stego_extract, [
        stegoPngBytes,
        textEncoder.encode(passphrase),
      ]);
      return JSON.parse(textDecoder.decode(jsonBytes));
    },

    stegoDiff(origPngBytes, stegoPngBytes) {
      return callWithBuffers(ex.wasm_stego_diff, [origPngBytes, stegoPngBytes]);
    },
  };
}
