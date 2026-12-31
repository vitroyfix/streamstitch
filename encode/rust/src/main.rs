//! Pack / unpack MPEG-TS inside PNG carriers (v1 TIKTIKPX & v2 PixelVault
//! Reed-Solomon/encrypted) and hide/extract invisible RGB LSB frame messages.
//!
//! Usage:
//!   encode-rust pack        [--width N] <input.ts> <output.png>
//!   encode-rust unpack      <input.png> <output.ts>
//!   encode-rust vault-pack  [--width N] [--passphrase P] <input.ts> <output.png>
//!   encode-rust vault-unpack [--passphrase P] <input.png> <output.ts>
//!   encode-rust stego-hide  --message M [--passphrase P] <cover.png> <output.png>
//!   encode-rust stego-read  [--passphrase P] <stego.png>

use std::env;
use std::fs;
use std::io::Read;
use std::process::ExitCode;

use stream_core::{
    pack_carrier, pack_vault_v2_with_opts, stego_embed_png_with_opts, stego_extract_png,
    unpack_carrier, unpack_vault_v2, DEFAULT_PBKDF2_ITERS,
};

fn os_random_salt12() -> Option<[u8; 12]> {
    let mut f = fs::File::open("/dev/urandom").ok()?;
    let mut buf = [0u8; 12];
    f.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn usage(prog: &str) {
    eprintln!("Usage:");
    eprintln!("  {prog} pack [--width N] <input.ts> <output.png>");
    eprintln!("  {prog} unpack <input.png> <output.ts>");
    eprintln!("  {prog} vault-pack [--width N] [--passphrase P] <input.ts> <output.png>");
    eprintln!("  {prog} vault-unpack [--passphrase P] <input.png> <output.ts>");
    eprintln!("  {prog} stego-hide --message M [--passphrase P] <cover.png> <output.png>");
    eprintln!("  {prog} stego-read [--passphrase P] <stego.png>");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().cloned().unwrap_or_else(|| "encode-rust".into());
    if args.len() < 2 || args[1] == "-h" || args[1] == "--help" {
        usage(&prog);
        return ExitCode::from(2);
    }

    let cmd = args[1].as_str();
    match cmd {
        "pack" => {
            let mut width: u32 = 320;
            let mut rest: Vec<String> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--width" {
                    i += 1;
                    if i >= args.len() {
                        usage(&prog);
                        return ExitCode::from(2);
                    }
                    match args[i].parse::<u32>() {
                        Ok(w) if w > 0 => width = w,
                        _ => {
                            eprintln!("invalid --width");
                            return ExitCode::from(2);
                        }
                    }
                } else {
                    rest.push(args[i].clone());
                }
                i += 1;
            }
            if rest.len() != 2 {
                usage(&prog);
                return ExitCode::from(2);
            }
            let input = &rest[0];
            let output = &rest[1];
            let ts = match fs::read(input) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error reading {input}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let png = match pack_carrier(&ts, width) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = fs::write(output, &png) {
                eprintln!("error writing {output}: {e}");
                return ExitCode::FAILURE;
            }
            eprintln!(
                "packed in_bytes={} out_bytes={} width={}",
                ts.len(),
                png.len(),
                width
            );
            ExitCode::SUCCESS
        }
        "unpack" => {
            if args.len() != 4 {
                usage(&prog);
                return ExitCode::from(2);
            }
            let input = &args[2];
            let output = &args[3];
            let png = match fs::read(input) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error reading {input}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let ts = match unpack_carrier(&png) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = fs::write(output, &ts) {
                eprintln!("error writing {output}: {e}");
                return ExitCode::FAILURE;
            }
            eprintln!("unpacked in_bytes={} out_bytes={}", png.len(), ts.len());
            ExitCode::SUCCESS
        }
        "vault-pack" => {
            let mut width: u32 = 320;
            let mut passphrase = String::new();
            let mut kdf_iters = DEFAULT_PBKDF2_ITERS;
            let mut rest: Vec<String> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--width" => {
                        i += 1;
                        match args.get(i).and_then(|v| v.parse::<u32>().ok()) {
                            Some(w) if w > 0 => width = w,
                            _ => {
                                eprintln!("invalid --width");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--passphrase" => {
                        i += 1;
                        match args.get(i) {
                            Some(p) => passphrase = p.clone(),
                            None => {
                                eprintln!("missing --passphrase");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    "--kdf-iters" => {
                        i += 1;
                        match args.get(i).and_then(|v| v.parse::<u32>().ok()) {
                            Some(n) if n > 0 => kdf_iters = n,
                            _ => {
                                eprintln!("invalid --kdf-iters");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    _ => rest.push(args[i].clone()),
                }
                i += 1;
            }
            if rest.len() != 2 {
                usage(&prog);
                return ExitCode::from(2);
            }
            let data = match fs::read(&rest[0]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error reading {}: {e}", rest[0]);
                    return ExitCode::FAILURE;
                }
            };
            let salt = os_random_salt12();
            let png = match pack_vault_v2_with_opts(
                &data,
                &passphrase,
                width,
                salt,
                kdf_iters,
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = fs::write(&rest[1], &png) {
                eprintln!("error writing {}: {e}", rest[1]);
                return ExitCode::FAILURE;
            }
            eprintln!(
                "vault-packed in_bytes={} out_bytes={} encrypted={} width={}",
                data.len(),
                png.len(),
                !passphrase.is_empty(),
                width
            );
            ExitCode::SUCCESS
        }
        "vault-unpack" => {
            let mut passphrase = String::new();
            let mut rest: Vec<String> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--passphrase" {
                    i += 1;
                    match args.get(i) {
                        Some(p) => passphrase = p.clone(),
                        None => {
                            eprintln!("missing --passphrase");
                            return ExitCode::from(2);
                        }
                    }
                } else {
                    rest.push(args[i].clone());
                }
                i += 1;
            }
            if rest.len() != 2 {
                usage(&prog);
                return ExitCode::from(2);
            }
            let png = match fs::read(&rest[0]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error reading {}: {e}", rest[0]);
                    return ExitCode::FAILURE;
                }
            };
            let rep = match unpack_vault_v2(&png, &passphrase) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = fs::write(&rest[1], &rep.payload) {
                eprintln!("error writing {}: {e}", rest[1]);
                return ExitCode::FAILURE;
            }
            eprintln!(
                "vault-unpacked out_bytes={} rs_bytes_corrected={} encrypted={} sha256={}",
                rep.payload.len(),
                rep.bytes_corrected,
                rep.encrypted,
                rep.sha256_hex
            );
            ExitCode::SUCCESS
        }
        "stego-hide" => {
            let mut message: Option<String> = None;
            let mut passphrase = String::new();
            let mut kdf_iters = DEFAULT_PBKDF2_ITERS;
            let mut rest: Vec<String> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--message" => {
                        i += 1;
                        message = args.get(i).cloned();
                    }
                    "--passphrase" => {
                        i += 1;
                        passphrase = args.get(i).cloned().unwrap_or_default();
                    }
                    "--kdf-iters" => {
                        i += 1;
                        match args.get(i).and_then(|v| v.parse::<u32>().ok()) {
                            Some(n) if n > 0 => kdf_iters = n,
                            _ => {
                                eprintln!("invalid --kdf-iters");
                                return ExitCode::from(2);
                            }
                        }
                    }
                    _ => rest.push(args[i].clone()),
                }
                i += 1;
            }
            let Some(msg) = message else {
                eprintln!("--message is required");
                return ExitCode::from(2);
            };
            if rest.len() != 2 {
                usage(&prog);
                return ExitCode::from(2);
            }
            let cover = match fs::read(&rest[0]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error reading {}: {e}", rest[0]);
                    return ExitCode::FAILURE;
                }
            };
            let salt = os_random_salt12();
            let out = match stego_embed_png_with_opts(
                &cover,
                &msg,
                &passphrase,
                salt,
                kdf_iters,
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = fs::write(&rest[1], &out) {
                eprintln!("error writing {}: {e}", rest[1]);
                return ExitCode::FAILURE;
            }
            eprintln!(
                "stego-hidden msg_bytes={} out_bytes={} encrypted={}",
                msg.len(),
                out.len(),
                !passphrase.is_empty()
            );
            ExitCode::SUCCESS
        }
        "stego-read" => {
            let mut passphrase = String::new();
            let mut rest: Vec<String> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--passphrase" {
                    i += 1;
                    passphrase = args.get(i).cloned().unwrap_or_default();
                } else {
                    rest.push(args[i].clone());
                }
                i += 1;
            }
            if rest.len() != 1 {
                usage(&prog);
                return ExitCode::from(2);
            }
            let stego = match fs::read(&rest[0]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error reading {}: {e}", rest[0]);
                    return ExitCode::FAILURE;
                }
            };
            let rep = match stego_extract_png(&stego, &passphrase) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            println!("{}", rep.message);
            eprintln!(
                "stego-verified bytes={} capacity={} encrypted={}",
                rep.bytes_hidden, rep.capacity_bytes, rep.encrypted
            );
            ExitCode::SUCCESS
        }
        _ => {
            usage(&prog);
            ExitCode::from(2)
        }
    }
}
