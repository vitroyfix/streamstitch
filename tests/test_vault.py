#!/usr/bin/env python3
"""Integration tests for PixelVault v2 (Reed-Solomon + ChaCha20) and invisible LSB stego (CLI + WASM)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENCODE_RUST = ROOT / "target" / "debug" / "encode-rust"
WASM_PATH = ROOT / "target" / "wasm32-unknown-unknown" / "release" / "stream_wasm.wasm"
BRIDGE_PATH = ROOT / "web" / "wasm-bridge.js"


class TestPixelVaultAndStego(unittest.TestCase):
    @unittest.skipUnless(ENCODE_RUST.is_file(), "encode-rust not built")
    def test_encode_rust_vault_and_stego_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="streamstitch_vault_cli_") as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "seg.ts"
            payload = bytes((i * 31 + 17) & 0xFF for i in range(188 * 12))
            src.write_bytes(payload)

            vault_png = tmp_dir / "vault.png"
            out_ts = tmp_dir / "out.ts"

            p1 = subprocess.run(
                [
                    str(ENCODE_RUST),
                    "vault-pack",
                    "--width",
                    "160",
                    "--passphrase",
                    "pitch-demo-2026",
                    "--kdf-iters",
                    "10000",
                    str(src),
                    str(vault_png),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)

            # Wrong passphrase must fail
            p_bad = subprocess.run(
                [
                    str(ENCODE_RUST),
                    "vault-unpack",
                    "--passphrase",
                    "wrong-pass",
                    str(vault_png),
                    str(out_ts),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)

            # Correct passphrase recovers byte-identical payload
            p2 = subprocess.run(
                [
                    str(ENCODE_RUST),
                    "vault-unpack",
                    "--passphrase",
                    "pitch-demo-2026",
                    str(vault_png),
                    str(out_ts),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertEqual(out_ts.read_bytes(), payload)

            # Invisible LSB stego hide -> read using vault_png as cover image
            stego_png = tmp_dir / "stego.png"
            secret = "Hidden provenance: Streamstitch Phase 6 verified!"
            p3 = subprocess.run(
                [
                    str(ENCODE_RUST),
                    "stego-hide",
                    "--message",
                    secret,
                    "--passphrase",
                    "stego-key",
                    "--kdf-iters",
                    "10000",
                    str(vault_png),
                    str(stego_png),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p3.returncode, 0, p3.stderr)

            p4 = subprocess.run(
                [
                    str(ENCODE_RUST),
                    "stego-read",
                    "--passphrase",
                    "stego-key",
                    str(stego_png),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p4.returncode, 0, p4.stderr)
            self.assertEqual(p4.stdout.strip(), secret)

    @unittest.skipUnless(
        shutil.which("node") and WASM_PATH.is_file(),
        "node or compiled stream_wasm.wasm missing",
    )
    def test_wasm_pixelvault_scribble_recovery_and_invisible_stego(self) -> None:
        with tempfile.TemporaryDirectory(prefix="streamstitch_vault_wasm_") as tmp:
            tmp_dir = Path(tmp)
            runner = tmp_dir / "vault_wasm.mjs"
            out_json = tmp_dir / "out.json"

            runner.write_text(
                textwrap.dedent(
                    f"""\
                    import {{ readFileSync, writeFileSync }} from "node:fs";
                    import {{ loadStreamstitchWasm }} from "{BRIDGE_PATH.resolve().as_uri()}";

                    const wasm = await loadStreamstitchWasm(
                      new Uint8Array(readFileSync("{WASM_PATH.resolve().as_posix()}"))
                    );

                    // 1. PixelVault v3: pack -> obliterate top-left header + 90 body bytes -> RS recover!
                    const orig = Uint8Array.from({{ length: 188 * 16 }}, (_, i) => (i * 19 + 5) & 0xff);
                    const vPng = wasm.vaultPack(orig, "rs-secret", 160);
                    const vPng2 = wasm.vaultPack(orig, "rs-secret", 160);
                    let distinctSaltCiphertexts = vPng.length !== vPng2.length;
                    if (!distinctSaltCiphertexts) {{
                      for (let i = 0; i < vPng.length; i++) {{
                        if (vPng[i] !== vPng2[i]) {{ distinctSaltCiphertexts = true; break; }}
                      }}
                    }}
                    const dec = wasm.pngDecodeRgb(vPng);
                    // Obliterate the first header copy completely + scribble across body
                    for (let i = 0; i < 96; i++) dec.pixels[i] ^= 0xff;
                    const mid = Math.floor(dec.pixels.length / 3);
                    for (let i = 0; i < 90; i++) dec.pixels[mid + i] ^= 0xff;
                    const damagedPng = wasm.pngEncodeRgb(dec.pixels, dec.width, dec.height);

                    let wrongPassRejected = false;
                    try {{
                      wasm.vaultUnpack(damagedPng, "nope");
                    }} catch {{
                      wrongPassRejected = true;
                    }}

                    // Plaintext downgrade must be rejected when passphrase is supplied
                    const plainVault = wasm.vaultPack(orig, "", 160);
                    let downgradeRejected = false;
                    try {{
                      wasm.vaultUnpack(plainVault, "expected-secret");
                    }} catch {{
                      downgradeRejected = true;
                    }}

                    const recovered = wasm.vaultUnpack(damagedPng, "rs-secret");
                    let vaultExact = recovered.payload.length === orig.length;
                    if (vaultExact) {{
                      for (let i = 0; i < orig.length; i++) {{
                        if (recovered.payload[i] !== orig[i]) {{ vaultExact = false; break; }}
                      }}
                    }}

                    // 2. Invisible RGB LSB steganography + amplified diff
                    const coverRgb = new Uint8Array(64 * 64 * 3);
                    for (let i = 0; i < coverRgb.length; i++) coverRgb[i] = (i * 7) & 0xff;
                    const coverPng = wasm.pngEncodeRgb(coverRgb, 64, 64);
                    const secret = "Invisible frame message verified in WebAssembly!";
                    const stegoPng = wasm.stegoEmbed(coverPng, secret, "frame-secret");
                    const stegoRgb = wasm.pngDecodeRgb(stegoPng).pixels;
                    let maxChannelDelta = 0;
                    for (let i = 0; i < coverRgb.length; i++) {{
                      const d = Math.abs(coverRgb[i] - stegoRgb[i]);
                      if (d > maxChannelDelta) maxChannelDelta = d;
                    }}
                    const extracted = wasm.stegoExtract(stegoPng, "frame-secret");
                    const diffPng = wasm.stegoDiff(coverPng, stegoPng);
                    const diffPixels = wasm.pngDecodeRgb(diffPng).pixels;
                    const diffLit = diffPixels.some((v) => v === 255);

                    writeFileSync("{out_json.as_posix()}", JSON.stringify({{
                      distinctSaltCiphertexts,
                      downgradeRejected,
                      wrongPassRejected,
                      vaultExact,
                      bytesCorrected: recovered.bytesCorrected,
                      encrypted: recovered.encrypted,
                      maxChannelDelta,
                      extracted,
                      diffLit,
                    }}));
                    """
                ),
                encoding="utf-8",
            )

            proc = subprocess.run(
                ["node", str(runner)],
                capture_output=True,
                text=True,
                cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(res["distinctSaltCiphertexts"])
            self.assertTrue(res["downgradeRejected"])
            self.assertTrue(res["wrongPassRejected"])
            self.assertTrue(res["vaultExact"])
            self.assertGreaterEqual(res["bytesCorrected"], 90)
            self.assertTrue(res["encrypted"])
            self.assertLessEqual(res["maxChannelDelta"], 1)
            self.assertEqual(
                res["extracted"]["message"],
                "Invisible frame message verified in WebAssembly!",
            )
            self.assertTrue(res["extracted"]["authenticated"])
            self.assertTrue(res["diffLit"])


if __name__ == "__main__":
    unittest.main()
