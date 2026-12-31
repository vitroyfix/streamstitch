//! Inject deterministic faults into an MPEG-TS stream (StreamChaos).
//!
//! Usage:
//!   chaos-rust <input.ts> <output.ts> [--jump PKT:TICKS[:PID]] [--rollover PKT:LEAD]
//!              [--drop-packets PKT:COUNT[:PID]] [--corrupt-cc PKT:DELTA[:PID]]
//!              [--drop-pcr PKT:COUNT[:PID]] [--av-skew PKT:TICKS:PID]

use std::env;
use std::fs;
use std::process::ExitCode;

use stream_core::{inject_faults, ChaosFault};

fn usage(prog: &str) {
    eprintln!("Usage: {prog} <input.ts> <output.ts> [fault flags...]");
    eprintln!("  --jump PKT:TICKS[:PID]");
    eprintln!("  --rollover PKT:LEAD_TICKS");
    eprintln!("  --drop-packets PKT:COUNT[:PID]");
    eprintln!("  --corrupt-cc PKT:DELTA[:PID]");
    eprintln!("  --drop-pcr PKT:COUNT[:PID]");
    eprintln!("  --av-skew PKT:TICKS:PID");
}

fn parse_i64(s: &str) -> Result<i64, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| format!("invalid integer: {s}"))
    } else {
        s.parse::<i64>().map_err(|_| format!("invalid integer: {s}"))
    }
}

fn parse_u16(s: &str) -> Result<u16, String> {
    let v = parse_i64(s)?;
    u16::try_from(v).map_err(|_| format!("PID out of range: {s}"))
}

fn parse_usize(s: &str) -> Result<usize, String> {
    let v = parse_i64(s)?;
    usize::try_from(v).map_err(|_| format!("non-negative integer expected: {s}"))
}

fn parse_spec(spec: &str, allow_pid: bool) -> Result<(usize, i64, Option<u16>), String> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.len() {
        2 => Ok((parse_usize(parts[0])?, parse_i64(parts[1])?, None)),
        3 if allow_pid => Ok((
            parse_usize(parts[0])?,
            parse_i64(parts[1])?,
            Some(parse_u16(parts[2])?),
        )),
        _ => Err(format!("invalid fault spec {spec:?}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().cloned().unwrap_or_else(|| "chaos-rust".into());
    if args.len() < 3 || args.iter().any(|a| a == "-h" || a == "--help") {
        usage(&prog);
        return ExitCode::from(2);
    }

    let mut positional: Vec<String> = Vec::new();
    let mut faults: Vec<ChaosFault> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--jump" | "--rollover" | "--drop-packets" | "--corrupt-cc" | "--drop-pcr"
            | "--av-skew" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for {arg}");
                    return ExitCode::from(2);
                }
                let spec = &args[i];
                let res = match arg {
                    "--jump" => parse_spec(spec, true).map(|(at_packet, delta_ticks, pid)| {
                        ChaosFault::Jump {
                            at_packet,
                            delta_ticks,
                            pid,
                        }
                    }),
                    "--rollover" => parse_spec(spec, false).and_then(|(at_packet, lead, _)| {
                        let lead_ticks =
                            u64::try_from(lead).map_err(|_| "lead_ticks must be >= 0".to_string())?;
                        Ok(ChaosFault::Rollover {
                            at_packet,
                            lead_ticks,
                        })
                    }),
                    "--drop-packets" => parse_spec(spec, true).and_then(|(at_packet, cnt, pid)| {
                        let count =
                            usize::try_from(cnt).map_err(|_| "count must be >= 0".to_string())?;
                        Ok(ChaosFault::DropPackets {
                            at_packet,
                            count,
                            pid,
                        })
                    }),
                    "--corrupt-cc" => parse_spec(spec, true).and_then(|(at_packet, d, pid)| {
                        let delta =
                            i8::try_from(d).map_err(|_| "delta out of i8 range".to_string())?;
                        Ok(ChaosFault::CorruptContinuity {
                            at_packet,
                            delta,
                            pid,
                        })
                    }),
                    "--drop-pcr" => parse_spec(spec, true).and_then(|(at_packet, cnt, pid)| {
                        let count =
                            usize::try_from(cnt).map_err(|_| "count must be >= 0".to_string())?;
                        Ok(ChaosFault::DropPcr {
                            at_packet,
                            count,
                            pid,
                        })
                    }),
                    "--av-skew" => parse_spec(spec, true).and_then(|(at_packet, delta_ticks, pid)| {
                        let pid = pid.ok_or_else(|| "--av-skew requires PKT:TICKS:PID".to_string())?;
                        Ok(ChaosFault::AvSkew {
                            at_packet,
                            pid,
                            delta_ticks,
                        })
                    }),
                    _ => unreachable!(),
                };
                match res {
                    Ok(f) => faults.push(f),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            _ if arg.starts_with('-') => {
                eprintln!("unknown option: {arg}");
                usage(&prog);
                return ExitCode::from(2);
            }
            _ => positional.push(args[i].clone()),
        }
        i += 1;
    }

    if positional.len() != 2 {
        usage(&prog);
        return ExitCode::from(2);
    }

    let data = match fs::read(&positional[0]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error reading {}: {e}", positional[0]);
            return ExitCode::FAILURE;
        }
    };
    let out = inject_faults(&data, &faults);
    if let Err(e) = fs::write(&positional[1], &out) {
        eprintln!("error writing {}: {e}", positional[1]);
        return ExitCode::FAILURE;
    }
    eprintln!(
        "in_bytes={} out_bytes={} faults={}",
        data.len(),
        out.len(),
        faults.len()
    );
    ExitCode::SUCCESS
}
