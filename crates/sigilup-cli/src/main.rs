//! CLI tool for `sigilup`: key generation, streaming signing/verification,
//! self-contained manifest generation, key rotation, and CI pinning guards.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

const DEFAULT_KEY_ENV: &str = "SIGILUP_SIGNING_KEY";
const DEFAULT_PASSWORD_ENV: &str = "SIGILUP_SIGNING_KEY_PASSWORD";

mod commands;
use commands::*;

#[derive(Debug, thiserror::Error)]
pub(crate) enum CliError {
    #[error(transparent)]
    Core(#[from] sigilup::core::Error),
    #[error(transparent)]
    Manifest(#[from] sigilup::manifest::Error),
    #[error(transparent)]
    Stream(#[from] sigilup::stream::StreamError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("semver parse error: {0}")]
    Semver(#[from] semver::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Message(String),
}

pub(crate) type Result<T> = std::result::Result<T, CliError>;

#[derive(Parser)]
#[command(
    name = "sigilup",
    about = "Hybrid Ed25519 + ML-DSA-65 self-update signing, manifest, and guard CLI",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a hybrid Ed25519 + ML-DSA-65 keypair and starter `sigilup-pins.json`.
    Keygen {
        /// Output directory for key files.
        #[arg(long)]
        out_dir: PathBuf,
        /// Base filename prefix.
        #[arg(long, default_value = "sigilup-signing")]
        name: String,
        /// Optional label embedded in public metadata.
        #[arg(long)]
        label: Option<String>,
        /// Mark this key as a root key capable of authorizing key rotations.
        #[arg(long)]
        root: bool,
        /// Optional maximum security epoch this key is valid for.
        #[arg(long)]
        not_after_epoch: Option<u64>,
        /// Password to encrypt `<name>.sk.json`. If omitted, writes unencrypted raw CI seed only when `--unencrypted` is set.
        #[arg(long)]
        password: Option<String>,
        /// Allow writing raw unencrypted `sigilup-sk:v2:` seed file (for CI secret import).
        #[arg(long)]
        unencrypted: bool,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Stream-sign files into unified `<file>.hsig` DSSE envelopes.
    Sign {
        /// Files to sign.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Path to encrypted `.sk.json` or raw `sigilup-sk:v2:` key file / literal string.
        #[arg(long, env = DEFAULT_KEY_ENV)]
        key: String,
        /// Password for encrypted `.sk.json` key.
        #[arg(long, env = DEFAULT_PASSWORD_ENV)]
        password: Option<String>,
    },
    /// Verify detached `<file>.hsig` envelopes in O(1) streaming memory.
    Verify {
        /// Original artifact files (looks for `<file>.hsig`).
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Path to `sigilup-pins.json` pin file.
        #[arg(long)]
        pins: Option<PathBuf>,
        /// Compact `sigilup-pk:v2:...` public key string.
        #[arg(long)]
        pubkey: Option<String>,
        /// Allow signatures missing ML-DSA-65 (transitional mode).
        #[arg(long)]
        allow_missing_pqc: bool,
        /// Minimum number of distinct trusted signatures required (quorum threshold).
        #[arg(long, default_value_t = 1)]
        min_signatures: usize,
    },
    /// Append an additional signature to an existing `.hsig` envelope or `.hsig.json` signed manifest.
    Cosign {
        /// Path to an existing `.hsig` envelope or `.hsig.json` signed manifest.
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Optional output path (defaults to updating `FILE` in place).
        #[arg(long)]
        out_file: Option<PathBuf>,
        /// Signing key (file path or `sigilup-sk:v2:` string).
        #[arg(long, env = DEFAULT_KEY_ENV)]
        key: String,
        /// Password for encrypted `.sk.json` key.
        #[arg(long, env = DEFAULT_PASSWORD_ENV)]
        password: Option<String>,
    },
    /// Build and sign a self-contained v2 update manifest (`latest.hsig.json`).
    Manifest {
        /// SemVer release version (leading `v` is stripped if present).
        #[arg(long)]
        version: String,
        /// Monotonic security epoch (anti-rollback counter).
        #[arg(long)]
        epoch: u64,
        /// Optional manifest validity window in days from now (sets `expiresAt`).
        #[arg(long)]
        expires_in_days: Option<u64>,
        /// Optional minimum installed version permitted to auto-update.
        #[arg(long)]
        min_supported_version: Option<String>,
        /// Input asset map JSON: `{ "linux-x86_64": { "kind": "portable", "path": "...", "url": "...", "fallbackUrls": [...] } }`.
        #[arg(long, required_unless_present = "assets")]
        assets_json: Option<PathBuf>,
        /// Inline asset specification: `<KEY>=<KIND>:<PATH>:<URL>` (repeatable).
        #[arg(
            long = "asset",
            value_name = "KEY=KIND:PATH:URL",
            required_unless_present = "assets_json"
        )]
        assets: Vec<String>,
        /// Release notes string.
        #[arg(long, default_value = "", conflicts_with = "notes_file")]
        notes: String,
        /// Path to release notes file (e.g. `RELEASE_NOTES.md`).
        #[arg(long, conflicts_with = "notes")]
        notes_file: Option<PathBuf>,
        /// Output path for the signed manifest JSON.
        #[arg(long)]
        out_file: PathBuf,
        /// Signing key (file path or `sigilup-sk:v2:` string).
        #[arg(long, env = DEFAULT_KEY_ENV)]
        key: String,
        /// Password for encrypted `.sk.json` key.
        #[arg(long, env = DEFAULT_PASSWORD_ENV)]
        password: Option<String>,
    },
    /// Release guard: verify signing secret matches `sigilup-pins.json` and re-verify artifacts/manifest.
    Guard {
        /// Path to `sigilup-pins.json`.
        #[arg(long)]
        pins: PathBuf,
        /// Optional signed manifest JSON to verify.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Artifact files whose `.hsig` envelopes must verify.
        #[arg(required = false)]
        files: Vec<PathBuf>,
        /// Signing key (file path or `sigilup-sk:v2:` string).
        #[arg(long, env = DEFAULT_KEY_ENV)]
        key: String,
        /// Password for encrypted `.sk.json` key.
        #[arg(long, env = DEFAULT_PASSWORD_ENV)]
        password: Option<String>,
        /// Minimum number of distinct trusted signatures required (quorum threshold).
        #[arg(long, default_value_t = 1)]
        min_signatures: usize,
    },
    /// Issue a root-signed key rotation statement envelope.
    RotateKey {
        /// Rotation epoch (strictly increasing).
        #[arg(long)]
        rotation_epoch: u64,
        /// Root signing key (file path or `sigilup-sk:v2:` string).
        #[arg(long, env = DEFAULT_KEY_ENV)]
        root_key: String,
        /// Password for encrypted root key.
        #[arg(long, env = DEFAULT_PASSWORD_ENV)]
        password: Option<String>,
        /// New public key JSON files (`<name>.pk.json`) to add.
        #[arg(long = "add-pubkey-file")]
        add_pubkey_files: Vec<PathBuf>,
        /// Key IDs (16-char hex) to revoke.
        #[arg(long = "revoke")]
        revoke_ids: Vec<String>,
        /// Output path for signed rotation envelope JSON.
        #[arg(long)]
        out_file: PathBuf,
    },
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen {
            out_dir,
            name,
            label,
            root,
            not_after_epoch,
            password,
            unencrypted,
            force,
        } => cmd_keygen(
            &out_dir,
            &name,
            label,
            root,
            not_after_epoch,
            password,
            unencrypted,
            force,
        ),
        Command::Sign {
            files,
            key,
            password,
        } => cmd_sign(&files, &key, password.as_deref()),
        Command::Verify {
            files,
            pins,
            pubkey,
            allow_missing_pqc,
            min_signatures,
        } => cmd_verify(
            &files,
            pins.as_deref(),
            pubkey.as_deref(),
            allow_missing_pqc,
            min_signatures,
        ),
        Command::Cosign {
            file,
            out_file,
            key,
            password,
        } => cmd_cosign(&file, out_file.as_deref(), &key, password.as_deref()),
        Command::Manifest {
            version,
            epoch,
            expires_in_days,
            min_supported_version,
            assets_json,
            assets,
            notes,
            notes_file,
            out_file,
            key,
            password,
        } => cmd_manifest(
            &version,
            epoch,
            expires_in_days,
            min_supported_version.as_deref(),
            assets_json.as_deref(),
            &assets,
            &notes,
            notes_file.as_deref(),
            &out_file,
            &key,
            password.as_deref(),
        ),
        Command::Guard {
            pins,
            manifest,
            files,
            key,
            password,
            min_signatures,
        } => cmd_guard(
            &pins,
            manifest.as_deref(),
            &files,
            &key,
            password.as_deref(),
            min_signatures,
        ),
        Command::RotateKey {
            rotation_epoch,
            root_key,
            password,
            add_pubkey_files,
            revoke_ids,
            out_file,
        } => cmd_rotate_key(
            rotation_epoch,
            &root_key,
            password.as_deref(),
            &add_pubkey_files,
            &revoke_ids,
            &out_file,
        ),
    }
}
