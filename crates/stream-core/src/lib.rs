//! Pure MPEG-TS / PNG-carrier primitives for Streamstitch.
//!
//! No I/O and no external dependencies.

pub mod audit;
pub mod chaos;
pub mod crc32;
pub mod deflate;
pub mod pcr;
pub mod pes;
pub mod png;
pub mod remux;
pub mod ts;
pub mod tsfix;
pub mod vault;

pub use audit::{
    audit_mpegts, evaluate_policy, AuditFinding, AuditPolicy, AuditReport, AuditVerdict,
    FindingKind, PidAudit, PidRole,
};
pub use chaos::{inject_faults, ChaosFault};
pub use remux::{autopsy_repair_proof, remux_ts_to_mp4, repair_and_remux_mp4, AutopsyProof, RemuxError};
pub use vault::{
    hex_encode, hmac_sha256, pack_vault_v2, pack_vault_v2_with_opts, pbkdf2_hmac_sha256_64,
    rs_decode_block, rs_encode_block, sha256, stego_diff_png, stego_embed_png,
    stego_embed_png_with_opts, stego_extract_png, unpack_vault_v2, StegoReport, VaultError,
    VaultReport, DEFAULT_PBKDF2_ITERS, STEGO_MAGIC, VAULT_MAGIC, WASM_PBKDF2_ITERS,
};

pub use deflate::{
    gzip_compress, gzip_decompress, gzip_decompress_with_limit, zlib_compress, zlib_decompress,
    zlib_decompress_with_limit, CodecError, DEFAULT_MAX_INFLATE_BYTES,
};
pub use pcr::{read_pcr, write_pcr, write_pcr_base, Pcr};
pub use pes::{apply_offset as apply_pes_offset, read_pts_dts, PtsDts};
pub use png::{
    decode_png_rgb, decode_png_rgb_with_limit, encode_png_rgb, pack_carrier, unpack_carrier,
    unpack_carrier_with_limits, DecodeLimits, PngError, RgbImage, CARRIER_MAGIC,
    MAX_CARRIER_PAYLOAD_BYTES, MAX_DECODED_IMAGE_BYTES, MAX_SEGMENT_BYTES,
};
pub use ts::{
    continuity_counter, packets, packets_mut, payload, payload_offset, payload_unit_start, pid,
    wrap33, PTS_DTS_MASK, PTS_DTS_MOD, TS_PACKET_SIZE, TS_SYNC,
};
pub use tsfix::{
    fix_timestamps, inspect_timeline, TimelineEvent, TsFixError, TsFixStats, TsFixer,
    JUMP_THRESHOLD,
};
