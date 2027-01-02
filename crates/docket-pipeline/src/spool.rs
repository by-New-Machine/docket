use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use docket_spec::{Blake3Digest, HexDigest64};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::{AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, RawArtifactData, RolloutLimits};

const MAX_SPOOL_CHUNKS: usize = 9999;
const INITIAL_BUFFER_CAP: usize = 1024 * 1024;
const DRAIN_BUF_BYTES: usize = 64 * 1024;

/// Metadata and precomputed digests for a single disk-spooled raw artifact chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolChunkMeta {
    /// 1-based chunk ordinal matching filename `part-NNNN`.
    pub index: usize,
    pub size_bytes: u64,
    pub sha256: HexDigest64,
    pub blake3: Blake3Digest,
}

#[derive(Debug)]
struct SpoolInner {
    dir: TempDir,
    chunks: Vec<SpoolChunkMeta>,
    total_bytes: u64,
}

/// Shared handle to a private (`0700`/`0600`) temporary directory holding chunked raw artifact files.
///
/// The backing directory and all chunk files are removed automatically when the last clone drops.
#[derive(Debug, Clone)]
pub struct SpoolArtifact {
    inner: Arc<SpoolInner>,
}

impl PartialEq for SpoolArtifact {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
            || (self.inner.total_bytes == other.inner.total_bytes
                && self.inner.chunks == other.inner.chunks)
    }
}

impl Eq for SpoolArtifact {}

impl SpoolArtifact {
    /// Directory holding `part-0001..part-NNNN` chunk files.
    #[must_use]
    pub fn dir_path(&self) -> &Path {
        self.inner.dir.path()
    }

    /// Number of spooled chunk files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.chunks.len()
    }

    /// Returns `true` if no chunks are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.chunks.is_empty()
    }

    /// Total size across all spooled chunks in bytes.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.inner.total_bytes
    }

    /// Precomputed metadata (`index`, `size_bytes`, `sha256`, `blake3`) for each chunk.
    #[must_use]
    pub fn chunks_meta(&self) -> &[SpoolChunkMeta] {
        &self.inner.chunks
    }

    /// Path to the 0-indexed chunk file.
    #[must_use]
    pub fn chunk_path(&self, zero_based_index: usize) -> PathBuf {
        self.inner
            .dir
            .path()
            .join(format!("part-{:04}", zero_based_index + 1))
    }

    /// Opens the 0-indexed chunk file read-only, refusing symlinks or non-regular files.
    pub fn open_chunk(&self, zero_based_index: usize) -> Result<File, AdapterError> {
        let meta = self.inner.chunks.get(zero_based_index).ok_or_else(|| {
            AdapterError::MalformedRecord("spool chunk index out of range".to_owned())
        })?;
        let path = self
            .inner
            .dir
            .path()
            .join(format!("part-{:04}", meta.index));
        let (file, _) = crate::open_regular_source_file(&path)
            .map_err(|e| AdapterError::SourceIo(format!("open spool chunk failed: {e}")))?;
        Ok(file)
    }

    /// Reads a single 0-indexed chunk into memory and validates its size against metadata.
    pub fn read_chunk(&self, zero_based_index: usize) -> Result<Bytes, AdapterError> {
        let meta = self.inner.chunks.get(zero_based_index).ok_or_else(|| {
            AdapterError::MalformedRecord("spool chunk index out of range".to_owned())
        })?;
        let file = self.open_chunk(zero_based_index)?;
        let cap = usize::try_from(meta.size_bytes).map_err(|_| {
            AdapterError::OversizedRecord("spool chunk exceeds addressable memory".to_owned())
        })?;
        let mut buf = Vec::with_capacity(cap);
        file.take(meta.size_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| AdapterError::SourceIo(format!("read spool chunk failed: {e}")))?;
        if buf.len() as u64 != meta.size_bytes {
            return Err(AdapterError::SourceIo(
                "spool chunk size mismatch on read".to_owned(),
            ));
        }
        Ok(Bytes::from(buf))
    }

    /// Reads all chunks sequentially into a single `Vec<u8>`. Intended for small tests and checks.
    pub fn read_all_bytes(&self) -> Result<Vec<u8>, AdapterError> {
        let cap = usize::try_from(self.inner.total_bytes).map_err(|_| {
            AdapterError::OversizedRecord("spooled artifact exceeds addressable memory".to_owned())
        })?;
        let mut out = Vec::with_capacity(cap);
        let mut buf = vec![0u8; DRAIN_BUF_BYTES];
        for idx in 0..self.inner.chunks.len() {
            let mut file = self.open_chunk(idx)?;
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        return Err(AdapterError::SourceIo(format!(
                            "read spool chunk failed: {e}"
                        )));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Streams each chunk through `on_chunk` without buffering the whole artifact in RAM.
    pub fn for_each_chunk(
        &self,
        mut on_chunk: impl FnMut(usize, &[u8]) -> Result<(), AdapterError>,
    ) -> Result<(), AdapterError> {
        for idx in 0..self.inner.chunks.len() {
            let bytes = self.read_chunk(idx)?;
            on_chunk(idx, &bytes)?;
        }
        Ok(())
    }
}

fn create_private_spool_dir() -> io::Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("docket-spool-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir()
}

fn create_private_chunk_file(dir: &Path, index: usize) -> io::Result<File> {
    let path = dir.join(format!("part-{index:04}"));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn sha256_hex(hasher: Sha256) -> Result<HexDigest64, AdapterError> {
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(HexDigest64::parse("sha256", hex)?)
}

fn blake3_hex(hasher: &blake3::Hasher) -> Result<Blake3Digest, AdapterError> {
    Ok(Blake3Digest::parse(hasher.finalize().to_hex().to_string())?)
}

struct ActiveChunk {
    index: usize,
    file: File,
    size_bytes: u64,
    sha256: Sha256,
    blake3: blake3::Hasher,
}

impl ActiveChunk {
    fn open(dir: &Path, index: usize) -> io::Result<Self> {
        if index > MAX_SPOOL_CHUNKS {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "chunked raw artifact exceeded maximum 9999 chunk limit",
            ));
        }
        let file = create_private_chunk_file(dir, index)?;
        Ok(Self {
            index,
            file,
            size_bytes: 0,
            sha256: Sha256::new(),
            blake3: blake3::Hasher::new(),
        })
    }

    fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        self.file.write_all(data)?;
        self.sha256.update(data);
        self.blake3.update(data);
        self.size_bytes = self
            .size_bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn finish(mut self) -> io::Result<SpoolChunkMeta> {
        self.file.flush()?;
        let sha256 = sha256_hex(self.sha256).map_err(|e| io::Error::other(e.to_string()))?;
        let blake3 = blake3_hex(&self.blake3).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(SpoolChunkMeta {
            index: self.index,
            size_bytes: self.size_bytes,
            sha256,
            blake3,
        })
    }
}

/// Incremental writer that keeps small artifacts in RAM (`Single`) and spools larger ones
/// directly to private `0700`/`0600` chunk files (`Spool`) without accumulating chunks in memory.
pub struct SpoolWriter {
    limits: RolloutLimits,
    chunk_cap: usize,
    spool_on_first_write: bool,
    total_bytes: u64,
    hasher: Sha256,
    single_buf: Vec<u8>,
    spool_dir: Option<TempDir>,
    active_chunk: Option<ActiveChunk>,
    finished_chunks: Vec<SpoolChunkMeta>,
    oversized: bool,
}

impl fmt::Debug for SpoolWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpoolWriter")
            .field("total_bytes", &self.total_bytes)
            .field("spooled", &self.spool_dir.is_some())
            .field("finished_chunks", &self.finished_chunks.len())
            .field("oversized", &self.oversized)
            .finish_non_exhaustive()
    }
}

impl SpoolWriter {
    /// Creates a new `SpoolWriter`. When `hint_total_bytes` already exceeds
    /// `limits.single_object_bytes`, spooling begins lazily on the first write without
    /// buffering a full `single_object_bytes` slice in RAM.
    #[must_use]
    pub fn new(hint_total_bytes: u64, limits: RolloutLimits) -> Self {
        let single_cap = usize::try_from(limits.single_object_bytes).unwrap_or(usize::MAX);
        let max_part = usize::try_from(DEFAULT_MAX_DECOMPRESSED_BYTES).unwrap_or(usize::MAX);
        let chunk_cap = limits
            .chunk_bytes
            .max(1)
            .min(single_cap.max(1))
            .min(max_part);
        let spool_on_first_write = hint_total_bytes > limits.single_object_bytes;
        let initial_cap = if spool_on_first_write {
            0
        } else {
            usize::try_from(hint_total_bytes)
                .unwrap_or(INITIAL_BUFFER_CAP)
                .min(chunk_cap)
                .min(INITIAL_BUFFER_CAP)
        };
        Self {
            limits,
            chunk_cap,
            spool_on_first_write,
            total_bytes: 0,
            hasher: Sha256::new(),
            single_buf: Vec::with_capacity(initial_cap),
            spool_dir: None,
            active_chunk: None,
            finished_chunks: Vec::new(),
            oversized: false,
        }
    }

    #[must_use]
    pub const fn is_oversized(&self) -> bool {
        self.oversized
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub fn limits(&self) -> RolloutLimits {
        self.limits
    }

    fn ensure_spool_started(&mut self) -> io::Result<()> {
        if self.spool_dir.is_some() {
            return Ok(());
        }
        let dir = create_private_spool_dir()?;
        self.spool_dir = Some(dir);
        let existing = std::mem::take(&mut self.single_buf);
        if !existing.is_empty() {
            self.write_spooled(&existing)?;
        }
        Ok(())
    }

    fn rotate_chunk(&mut self) -> io::Result<()> {
        if let Some(chunk) = self.active_chunk.take() {
            let meta = chunk.finish()?;
            self.finished_chunks.push(meta);
        }
        Ok(())
    }

    fn write_spooled(&mut self, mut data: &[u8]) -> io::Result<()> {
        let Some(dir_path) = self.spool_dir.as_ref().map(|d| d.path().to_path_buf()) else {
            return Err(io::Error::other("spool directory not initialized"));
        };
        let chunk_cap_u64 = u64::try_from(self.chunk_cap).unwrap_or(u64::MAX);
        while !data.is_empty() {
            let current_len = self.active_chunk.as_ref().map_or(0, |c| c.size_bytes);
            if current_len >= chunk_cap_u64 {
                self.rotate_chunk()?;
            }
            if self.active_chunk.is_none() {
                let next_idx = self.finished_chunks.len() + 1;
                self.active_chunk = Some(ActiveChunk::open(&dir_path, next_idx)?);
            }
            let Some(chunk) = self.active_chunk.as_mut() else {
                return Err(io::Error::other("spool chunk unavailable"));
            };
            let space = usize::try_from(chunk_cap_u64.saturating_sub(chunk.size_bytes))
                .unwrap_or(usize::MAX);
            let take = data.len().min(space);
            chunk.write_bytes(&data[..take])?;
            data = &data[take..];
            if chunk.size_bytes >= chunk_cap_u64 {
                self.rotate_chunk()?;
            }
        }
        Ok(())
    }

    /// Appends bytes to the artifact stream, enforcing `limits.max_raw_bytes` and spooling to
    /// disk once `total_bytes > limits.single_object_bytes`.
    pub fn push_io(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let next_total = self
            .total_bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if next_total > self.limits.max_raw_bytes {
            self.oversized = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!(
                    "raw stream exceeds {} byte limit",
                    self.limits.max_raw_bytes
                ),
            ));
        }
        self.total_bytes = next_total;
        self.hasher.update(data);
        if self.spool_dir.is_none()
            && (self.spool_on_first_write || self.total_bytes > self.limits.single_object_bytes)
            && let Err(err) = self.ensure_spool_started()
        {
            if err.kind() == io::ErrorKind::FileTooLarge {
                self.oversized = true;
            }
            return Err(err);
        }
        if self.spool_dir.is_some() {
            if let Err(err) = self.write_spooled(data) {
                if err.kind() == io::ErrorKind::FileTooLarge {
                    self.oversized = true;
                }
                return Err(err);
            }
        } else {
            self.single_buf.extend_from_slice(data);
        }
        Ok(())
    }

    /// Finalizes the stream and returns either `Single(Bytes)` or `Spool(SpoolArtifact)`.
    pub fn finish(mut self) -> Result<(RawArtifactData, HexDigest64), AdapterError> {
        let raw_sha256 = sha256_hex(self.hasher)?;
        let raw_data = if let Some(dir) = self.spool_dir.take() {
            if let Some(chunk) = self.active_chunk.take()
                && chunk.size_bytes > 0
            {
                let meta = chunk
                    .finish()
                    .map_err(|e| AdapterError::SourceIo(format!("finalize spool failed: {e}")))?;
                self.finished_chunks.push(meta);
            }
            RawArtifactData::Spool(SpoolArtifact {
                inner: Arc::new(SpoolInner {
                    dir,
                    chunks: self.finished_chunks,
                    total_bytes: self.total_bytes,
                }),
            })
        } else {
            RawArtifactData::Single(Bytes::from(self.single_buf))
        };
        Ok((raw_data, raw_sha256))
    }
}

impl Write for SpoolWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.push_io(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(chunk) = self.active_chunk.as_mut() {
            chunk.file.flush()?;
        }
        Ok(())
    }
}

/// Read-through wrapper that captures bytes read from a `File` into a [`SpoolWriter`].
#[derive(Debug)]
pub struct SpoolReader {
    file: File,
    writer: SpoolWriter,
}

impl SpoolReader {
    #[must_use]
    pub fn new(file: File, initial_len: u64, limits: RolloutLimits) -> Self {
        Self {
            file,
            writer: SpoolWriter::new(initial_len, limits),
        }
    }

    #[must_use]
    pub const fn is_oversized(&self) -> bool {
        self.writer.is_oversized()
    }

    #[must_use]
    pub const fn max_raw_bytes(&self) -> u64 {
        self.writer.limits.max_raw_bytes
    }

    /// Reads any trailing unread bytes through the capture writer so SHA-256 and raw chunks cover
    /// the entire file (for example when a parser stopped early or skipped trailing bytes).
    pub fn drain_remaining(&mut self, label: &str) -> Result<(), AdapterError> {
        let mut buf = vec![0u8; DRAIN_BUF_BYTES];
        loop {
            match self.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if self.writer.is_oversized() || e.kind() == io::ErrorKind::FileTooLarge => {
                    return Err(AdapterError::OversizedRecord(format!(
                        "{label} exceeds {} byte limit",
                        self.writer.limits.max_raw_bytes
                    )));
                }
                Err(e) => {
                    return Err(AdapterError::SourceIo(format!("read {label} failed: {e}")));
                }
            }
        }
    }

    pub fn finish(self) -> Result<(RawArtifactData, HexDigest64), AdapterError> {
        self.writer.finish()
    }
}

impl Read for SpoolReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        self.writer.push_io(&buf[..n])?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exceeding_max_spool_chunks_sets_oversized_flag() -> Result<(), Box<dyn std::error::Error>> {
        let limits = RolloutLimits {
            single_object_bytes: 16,
            chunk_bytes: 8,
            max_raw_bytes: 1024 * 1024,
            ..RolloutLimits::default()
        };
        let mut writer = SpoolWriter::new(64, limits);
        let dummy_sha = HexDigest64::parse("sha256", "a".repeat(64))?;
        let dummy_b3 = Blake3Digest::parse("b".repeat(64))?;
        writer.finished_chunks = (1..=MAX_SPOOL_CHUNKS)
            .map(|index| SpoolChunkMeta {
                index,
                size_bytes: 8,
                sha256: dummy_sha.clone(),
                blake3: dummy_b3.clone(),
            })
            .collect();
        let err = writer
            .push_io(b"overflow")
            .err()
            .ok_or("expected FileTooLarge when exceeding MAX_SPOOL_CHUNKS")?;
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert!(writer.is_oversized());
        Ok(())
    }
}
