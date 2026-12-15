use std::path::{Path, PathBuf};

use sigilup_core::{ArtifactHasher, EpochStore, VerifyContext};
use sigilup_manifest::{AvailableUpdate, SignedManifest, UpdateDecision, UpdateEvaluator};

#[cfg(feature = "reqwest")]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const DEFAULT_MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
#[cfg(any(feature = "reqwest", feature = "blocking"))]
const STREAM_BUF_BYTES: usize = 64 * 1024;

/// Errors returned by the update transport (`reqwest` async or `ureq` blocking).
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Manifest evaluation or policy error.
    #[error(transparent)]
    Manifest(#[from] sigilup_manifest::Error),
    /// Core cryptographic or digest error.
    #[error(transparent)]
    Core(#[from] sigilup_core::Error),
    /// Async HTTP transport error (`reqwest`).
    #[cfg(feature = "reqwest")]
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    /// Blocking HTTP transport error (`ureq`).
    #[cfg(feature = "blocking")]
    #[error("http error: {0}")]
    BlockingHttp(#[from] Box<ureq::Error>),
    /// JSON decoding error.
    #[error("json decode error: {0}")]
    Json(#[from] serde_json::Error),
    /// Filesystem I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// Payload exceeded configured maximum byte limit.
    #[error("download exceeded maximum allowed size of {max_bytes} bytes")]
    SizeLimitExceeded {
        /// Configured upper limit.
        max_bytes: u64,
    },
    /// Caller passed an empty list of manifest URLs.
    #[error("no manifest URLs provided")]
    EmptyUrlList,
}

#[cfg(feature = "blocking")]
impl From<ureq::Error> for TransportError {
    fn from(err: ureq::Error) -> Self {
        Self::BlockingHttp(Box::new(err))
    }
}

fn derive_file_name(url: &str) -> &str {
    url.rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("sigilup-update.bin")
}

const fn validate_manifest_len(len: u64, max_bytes: u64) -> Result<(), TransportError> {
    if len > max_bytes {
        return Err(TransportError::SizeLimitExceeded { max_bytes });
    }
    Ok(())
}

fn validate_artifact_content_length(
    len: Option<u64>,
    expected_size: u64,
    max_bytes: u64,
) -> Result<(), TransportError> {
    if let Some(len) = len
        && (len > max_bytes || len != expected_size)
    {
        return Err(if len > max_bytes {
            TransportError::SizeLimitExceeded { max_bytes }
        } else {
            TransportError::Core(sigilup_core::Error::DigestMismatch(
                "content-length differs from signed manifest size",
            ))
        });
    }
    Ok(())
}

fn validate_chunk_bounds(
    next_total: u64,
    expected_size: u64,
    max_bytes: u64,
) -> Result<(), TransportError> {
    if next_total > max_bytes || next_total > expected_size {
        return Err(if next_total > max_bytes {
            TransportError::SizeLimitExceeded { max_bytes }
        } else {
            TransportError::Core(sigilup_core::Error::DigestMismatch(
                "stream exceeded signed manifest size",
            ))
        });
    }
    Ok(())
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
#[derive(serde::Serialize, serde::Deserialize)]
struct PartMetadata {
    size: u64,
    blake3: String,
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
fn part_meta_path(temp_path: &Path) -> PathBuf {
    let mut name = temp_path.as_os_str().to_os_string();
    name.push(".meta");
    PathBuf::from(name)
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
fn parse_content_range_start_and_total(header: &str) -> Option<(u64, Option<u64>)> {
    let trimmed = header.trim();
    let prefix = trimmed.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bytes ") {
        return None;
    }
    let rest = trimmed.get(6..)?.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_str, _end_str) = range_part.split_once('-')?;
    let start = start_str.trim().parse::<u64>().ok()?;
    let total = if total_part.trim() == "*" {
        None
    } else {
        Some(total_part.trim().parse::<u64>().ok()?)
    };
    Some((start, total))
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
fn validate_partial_headers(
    content_range: Option<&str>,
    content_length: Option<u64>,
    resume_offset: u64,
    expected_size: u64,
) -> Result<(), TransportError> {
    if let Some(cr) = content_range {
        let Some((start, total)) = parse_content_range_start_and_total(cr) else {
            return Err(TransportError::Core(sigilup_core::Error::DigestMismatch(
                "invalid content-range header",
            )));
        };
        if start != resume_offset || total.is_some_and(|t| t != expected_size) {
            return Err(TransportError::Core(sigilup_core::Error::DigestMismatch(
                "content-range differs from expected resume offset or size",
            )));
        }
    }
    if let Some(len) = content_length
        && resume_offset.saturating_add(len) != expected_size
    {
        return Err(TransportError::Core(sigilup_core::Error::DigestMismatch(
            "partial content-length differs from remaining signed manifest size",
        )));
    }
    Ok(())
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
const fn should_discard_part(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::Core(_) | TransportError::SizeLimitExceeded { .. }
    )
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
fn resolve_resume_offset_sync(
    temp_path: &Path,
    meta_path: &Path,
    expected_digest: &sigilup_core::ArtifactDigest,
) -> u64 {
    let Ok(meta_bytes) = std::fs::read(meta_path) else {
        let _ = std::fs::remove_file(temp_path);
        return 0;
    };
    let Ok(meta) = serde_json::from_slice::<PartMetadata>(&meta_bytes) else {
        let _ = std::fs::remove_file(temp_path);
        let _ = std::fs::remove_file(meta_path);
        return 0;
    };
    if meta.size != expected_digest.size || meta.blake3 != expected_digest.blake3_hex() {
        let _ = std::fs::remove_file(temp_path);
        let _ = std::fs::remove_file(meta_path);
        return 0;
    }
    match std::fs::metadata(temp_path) {
        Ok(m) if m.is_file() && m.len() > 0 && m.len() <= expected_digest.size => m.len(),
        _ => {
            let _ = std::fs::remove_file(temp_path);
            let _ = std::fs::remove_file(meta_path);
            0
        }
    }
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
fn write_part_metadata_sync(
    meta_path: &Path,
    expected_digest: &sigilup_core::ArtifactDigest,
) -> Result<(), TransportError> {
    let meta = PartMetadata {
        size: expected_digest.size,
        blake3: expected_digest.blake3_hex(),
    };
    let bytes = serde_json::to_vec(&meta)?;
    std::fs::write(meta_path, bytes)?;
    Ok(())
}

#[cfg(any(feature = "reqwest", feature = "blocking"))]
fn verify_complete_part_sync(
    temp_path: &Path,
    expected_digest: &sigilup_core::ArtifactDigest,
) -> bool {
    let Ok(file) = std::fs::File::open(temp_path) else {
        return false;
    };
    let Ok(actual) = crate::stream::hash_reader(file) else {
        return false;
    };
    expected_digest.verify_matches(&actual).is_ok()
}

/// Async updater backed by `reqwest` that performs 1-request manifest checks and
/// single-pass streaming download + verification.
#[cfg(feature = "reqwest")]
pub struct ReqwestUpdater {
    client: reqwest::Client,
    max_manifest_bytes: u64,
    max_artifact_bytes: u64,
}

#[cfg(feature = "reqwest")]
impl ReqwestUpdater {
    /// Wrap an application-configured `reqwest::Client` (preserving caller's proxy, UA, and timeouts).
    #[must_use]
    pub const fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
        }
    }

    /// Override maximum accepted manifest size in bytes (default: 4 MiB).
    #[must_use]
    pub const fn with_max_manifest_bytes(mut self, max_bytes: u64) -> Self {
        self.max_manifest_bytes = max_bytes;
        self
    }

    /// Override maximum accepted artifact size in bytes (default: 512 MiB).
    #[must_use]
    pub const fn with_max_artifact_bytes(mut self, max_bytes: u64) -> Self {
        self.max_artifact_bytes = max_bytes;
        self
    }

    /// Fetch the single self-contained [`SignedManifest`] and evaluate it with `evaluator`.
    pub async fn check_for_update<M, S>(
        &self,
        manifest_url: &str,
        evaluator: &mut UpdateEvaluator,
        epoch_store: &mut S,
        ctx: VerifyContext,
    ) -> Result<UpdateDecision<M>, TransportError>
    where
        M: serde::de::DeserializeOwned + Clone,
        S: EpochStore,
    {
        self.check_for_update_any(&[manifest_url], evaluator, epoch_store, ctx)
            .await
    }

    /// Try `manifest_urls` in order (e.g. primary URL followed by mirror URLs) until one
    /// returns a valid [`SignedManifest`] JSON, then evaluate it fail-closed with `evaluator`.
    pub async fn check_for_update_any<M, S>(
        &self,
        manifest_urls: &[&str],
        evaluator: &mut UpdateEvaluator,
        epoch_store: &mut S,
        ctx: VerifyContext,
    ) -> Result<UpdateDecision<M>, TransportError>
    where
        M: serde::de::DeserializeOwned + Clone,
        S: EpochStore,
    {
        if manifest_urls.is_empty() {
            return Err(TransportError::EmptyUrlList);
        }

        let mut last_err = None;
        for &url in manifest_urls {
            match self.fetch_signed_manifest(url).await {
                Ok(signed) => return Ok(evaluator.evaluate(&signed, epoch_store, ctx)?),
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or(TransportError::EmptyUrlList))
    }

    async fn fetch_signed_manifest(
        &self,
        manifest_url: &str,
    ) -> Result<SignedManifest, TransportError> {
        let resp = self
            .client
            .get(manifest_url)
            .send()
            .await?
            .error_for_status()?;

        if let Some(len) = resp.content_length() {
            validate_manifest_len(len, self.max_manifest_bytes)?;
        }

        let bytes = resp.bytes().await?;
        validate_manifest_len(bytes.len() as u64, self.max_manifest_bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Stream an update artifact to `dest_dir` while computing `BLAKE3 + SHA-512 + size`
    /// in flight (zero re-reading from disk), automatically falling back through
    /// `update.asset.fallback_urls` on failure and deleting the staging file if verification fails.
    ///
    /// Note: if a fallback URL is tried after a partial download, `on_progress` restarts from `0`.
    pub async fn download_and_verify<M, F>(
        &self,
        update: &AvailableUpdate<M>,
        dest_dir: &Path,
        mut on_progress: F,
    ) -> Result<PathBuf, TransportError>
    where
        F: FnMut(u64, Option<u64>),
    {
        let expected_size = update.asset.digest.size;
        if expected_size > self.max_artifact_bytes {
            return Err(TransportError::SizeLimitExceeded {
                max_bytes: self.max_artifact_bytes,
            });
        }

        tokio::fs::create_dir_all(dest_dir).await?;
        let file_name = derive_file_name(&update.asset.url);
        let temp_path = dest_dir.join(format!("{file_name}.part"));
        let meta_path = part_meta_path(&temp_path);
        let final_path = dest_dir.join(file_name);

        let mut last_err = None;
        for url in update.asset.all_urls() {
            let mut resume_offset =
                resolve_resume_offset_sync(&temp_path, &meta_path, &update.asset.digest);
            if resume_offset == expected_size {
                if verify_complete_part_sync(&temp_path, &update.asset.digest) {
                    on_progress(expected_size, Some(expected_size));
                    let _ = tokio::fs::remove_file(&meta_path).await;
                    tokio::fs::rename(&temp_path, &final_path).await?;
                    return Ok(final_path);
                }
                let _ = tokio::fs::remove_file(&temp_path).await;
                let _ = tokio::fs::remove_file(&meta_path).await;
                resume_offset = 0;
            }

            match self
                .try_download_single(
                    url,
                    expected_size,
                    &update.asset.digest,
                    &temp_path,
                    &meta_path,
                    resume_offset,
                    &mut on_progress,
                )
                .await
            {
                Ok(()) => {
                    let _ = tokio::fs::remove_file(&meta_path).await;
                    tokio::fs::rename(&temp_path, &final_path).await?;
                    return Ok(final_path);
                }
                Err(err) => {
                    if should_discard_part(&err) {
                        let _ = tokio::fs::remove_file(&temp_path).await;
                        let _ = tokio::fs::remove_file(&meta_path).await;
                    }
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or(TransportError::EmptyUrlList))
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_download_single<F>(
        &self,
        url: &str,
        expected_size: u64,
        expected_digest: &sigilup_core::ArtifactDigest,
        temp_path: &Path,
        meta_path: &Path,
        resume_offset: u64,
        on_progress: &mut F,
    ) -> Result<(), TransportError>
    where
        F: FnMut(u64, Option<u64>),
    {
        let mut req = self.client.get(url);
        if resume_offset > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={resume_offset}-"));
        }
        let mut resp = req.send().await?.error_for_status()?;
        let status = resp.status();
        let total = resp.content_length();

        let (mut file, mut hasher) =
            if resume_offset > 0 && status == reqwest::StatusCode::PARTIAL_CONTENT {
                let content_range = resp
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok());
                validate_partial_headers(content_range, total, resume_offset, expected_size)?;

                let mut existing = tokio::fs::File::open(temp_path).await?;
                let mut hasher = ArtifactHasher::new();
                let mut buf = vec![0u8; STREAM_BUF_BYTES];
                let mut remaining = resume_offset;
                while remaining > 0 {
                    let to_read = (remaining as usize).min(buf.len());
                    let n = existing.read(&mut buf[..to_read]).await?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                    remaining -= n as u64;
                }
                if hasher.bytes_hashed() != resume_offset {
                    return Err(TransportError::Core(sigilup_core::Error::DigestMismatch(
                        "partial staging file truncated before resume",
                    )));
                }
                drop(existing);
                on_progress(resume_offset, Some(expected_size));

                let file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .append(true)
                    .open(temp_path)
                    .await?;
                (file, hasher)
            } else {
                validate_artifact_content_length(total, expected_size, self.max_artifact_bytes)?;
                write_part_metadata_sync(meta_path, expected_digest)?;
                let file = tokio::fs::File::create(temp_path).await?;
                (file, ArtifactHasher::new())
            };

        while let Some(chunk) = resp.chunk().await? {
            let next_total = hasher.bytes_hashed().saturating_add(chunk.len() as u64);
            validate_chunk_bounds(next_total, expected_size, self.max_artifact_bytes)?;
            file.write_all(&chunk).await?;
            hasher.update(&chunk);
            on_progress(hasher.bytes_hashed(), Some(expected_size));
        }
        file.flush().await?;
        drop(file);

        let actual_digest = hasher.finalize();
        expected_digest.verify_matches(&actual_digest)?;
        Ok(())
    }
}

/// Synchronous blocking updater backed by `ureq` (`rustls`, zero `tokio` dependency) that
/// performs 1-request manifest checks and single-pass streaming download + verification.
#[cfg(feature = "blocking")]
pub struct BlockingUpdater {
    agent: ureq::Agent,
    max_manifest_bytes: u64,
    max_artifact_bytes: u64,
}

#[cfg(feature = "blocking")]
impl Default for BlockingUpdater {
    fn default() -> Self {
        Self::new(ureq::Agent::new_with_defaults())
    }
}

#[cfg(feature = "blocking")]
impl BlockingUpdater {
    /// Wrap a caller-configured `ureq::Agent` (preserving proxy, timeouts, and TLS config).
    #[must_use]
    pub const fn new(agent: ureq::Agent) -> Self {
        Self {
            agent,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
        }
    }

    /// Override maximum accepted manifest size in bytes (default: 4 MiB).
    #[must_use]
    pub const fn with_max_manifest_bytes(mut self, max_bytes: u64) -> Self {
        self.max_manifest_bytes = max_bytes;
        self
    }

    /// Override maximum accepted artifact size in bytes (default: 512 MiB).
    #[must_use]
    pub const fn with_max_artifact_bytes(mut self, max_bytes: u64) -> Self {
        self.max_artifact_bytes = max_bytes;
        self
    }

    /// Fetch the single self-contained [`SignedManifest`] and evaluate it with `evaluator`.
    pub fn check_for_update<M, S>(
        &self,
        manifest_url: &str,
        evaluator: &mut UpdateEvaluator,
        epoch_store: &mut S,
        ctx: VerifyContext,
    ) -> Result<UpdateDecision<M>, TransportError>
    where
        M: serde::de::DeserializeOwned + Clone,
        S: EpochStore,
    {
        self.check_for_update_any(&[manifest_url], evaluator, epoch_store, ctx)
    }

    /// Try `manifest_urls` in order (e.g. primary URL followed by mirror URLs) until one
    /// returns a valid [`SignedManifest`] JSON, then evaluate it fail-closed with `evaluator`.
    pub fn check_for_update_any<M, S>(
        &self,
        manifest_urls: &[&str],
        evaluator: &mut UpdateEvaluator,
        epoch_store: &mut S,
        ctx: VerifyContext,
    ) -> Result<UpdateDecision<M>, TransportError>
    where
        M: serde::de::DeserializeOwned + Clone,
        S: EpochStore,
    {
        if manifest_urls.is_empty() {
            return Err(TransportError::EmptyUrlList);
        }

        let mut last_err = None;
        for &url in manifest_urls {
            match self.fetch_signed_manifest(url) {
                Ok(signed) => return Ok(evaluator.evaluate(&signed, epoch_store, ctx)?),
                Err(err) => last_err = Some(err),
            }
        }

        Err(last_err.unwrap_or(TransportError::EmptyUrlList))
    }

    fn fetch_signed_manifest(&self, manifest_url: &str) -> Result<SignedManifest, TransportError> {
        use std::io::Read as _;

        let mut resp = self.agent.get(manifest_url).call()?;
        let content_len = resp
            .headers()
            .get(ureq::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        if let Some(len) = content_len {
            validate_manifest_len(len, self.max_manifest_bytes)?;
        }

        let limit = self.max_manifest_bytes.saturating_add(1);
        let mut reader = resp.body_mut().as_reader().take(limit);
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        validate_manifest_len(bytes.len() as u64, self.max_manifest_bytes)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Stream an update artifact to `dest_dir` while computing `BLAKE3 + SHA-512 + size`
    /// in flight (zero re-reading from disk), automatically falling back through
    /// `update.asset.fallback_urls` on failure and deleting the staging file if verification fails.
    ///
    /// Note: if a fallback URL is tried after a partial download, `on_progress` restarts from `0`.
    pub fn download_and_verify<M, F>(
        &self,
        update: &AvailableUpdate<M>,
        dest_dir: &Path,
        mut on_progress: F,
    ) -> Result<PathBuf, TransportError>
    where
        F: FnMut(u64, Option<u64>),
    {
        let expected_size = update.asset.digest.size;
        if expected_size > self.max_artifact_bytes {
            return Err(TransportError::SizeLimitExceeded {
                max_bytes: self.max_artifact_bytes,
            });
        }

        std::fs::create_dir_all(dest_dir)?;
        let file_name = derive_file_name(&update.asset.url);
        let temp_path = dest_dir.join(format!("{file_name}.part"));
        let meta_path = part_meta_path(&temp_path);
        let final_path = dest_dir.join(file_name);

        let mut last_err = None;
        for url in update.asset.all_urls() {
            let mut resume_offset =
                resolve_resume_offset_sync(&temp_path, &meta_path, &update.asset.digest);
            if resume_offset == expected_size {
                if verify_complete_part_sync(&temp_path, &update.asset.digest) {
                    on_progress(expected_size, Some(expected_size));
                    let _ = std::fs::remove_file(&meta_path);
                    std::fs::rename(&temp_path, &final_path)?;
                    return Ok(final_path);
                }
                let _ = std::fs::remove_file(&temp_path);
                let _ = std::fs::remove_file(&meta_path);
                resume_offset = 0;
            }

            match self.try_download_single(
                url,
                expected_size,
                &update.asset.digest,
                &temp_path,
                &meta_path,
                resume_offset,
                &mut on_progress,
            ) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&meta_path);
                    std::fs::rename(&temp_path, &final_path)?;
                    return Ok(final_path);
                }
                Err(err) => {
                    if should_discard_part(&err) {
                        let _ = std::fs::remove_file(&temp_path);
                        let _ = std::fs::remove_file(&meta_path);
                    }
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or(TransportError::EmptyUrlList))
    }

    #[allow(clippy::too_many_arguments)]
    fn try_download_single<F>(
        &self,
        url: &str,
        expected_size: u64,
        expected_digest: &sigilup_core::ArtifactDigest,
        temp_path: &Path,
        meta_path: &Path,
        resume_offset: u64,
        on_progress: &mut F,
    ) -> Result<(), TransportError>
    where
        F: FnMut(u64, Option<u64>),
    {
        use std::io::{Read as _, Write as _};

        let mut req = self.agent.get(url);
        if resume_offset > 0 {
            req = req.header("Range", format!("bytes={resume_offset}-"));
        }
        let mut resp = req.call()?;
        let status = resp.status().as_u16();
        let total = resp
            .headers()
            .get(ureq::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        let mut buf = [0u8; STREAM_BUF_BYTES];
        let (mut file, mut hasher) = if resume_offset > 0 && status == 206 {
            let content_range = resp
                .headers()
                .get(ureq::http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok());
            validate_partial_headers(content_range, total, resume_offset, expected_size)?;

            let mut existing = std::fs::File::open(temp_path)?;
            let mut hasher = ArtifactHasher::new();
            let mut remaining = resume_offset;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let n = existing.read(&mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                remaining -= n as u64;
            }
            if hasher.bytes_hashed() != resume_offset {
                return Err(TransportError::Core(sigilup_core::Error::DigestMismatch(
                    "partial staging file truncated before resume",
                )));
            }
            drop(existing);
            on_progress(resume_offset, Some(expected_size));

            let file = std::fs::OpenOptions::new().append(true).open(temp_path)?;
            (file, hasher)
        } else {
            validate_artifact_content_length(total, expected_size, self.max_artifact_bytes)?;
            write_part_metadata_sync(meta_path, expected_digest)?;
            let file = std::fs::File::create(temp_path)?;
            (file, ArtifactHasher::new())
        };

        let mut reader = resp.body_mut().as_reader();
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let next_total = hasher.bytes_hashed().saturating_add(n as u64);
            validate_chunk_bounds(next_total, expected_size, self.max_artifact_bytes)?;
            file.write_all(&buf[..n])?;
            hasher.update(&buf[..n]);
            on_progress(hasher.bytes_hashed(), Some(expected_size));
        }
        file.flush()?;
        drop(file);

        let actual_digest = hasher.finalize();
        expected_digest.verify_matches(&actual_digest)?;
        Ok(())
    }
}
