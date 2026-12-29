use std::collections::BTreeSet;
use std::io::Write;

use crate::ExportError;

const BLOCK_SIZE: usize = 512;
const MAX_USTAR_SIZE: u64 = 0o77_777_777_777;
const ZSTD_LEVEL: i32 = 3;

/// Deterministic POSIX ustar tar writer streaming directly into a zstd encoder.
pub(crate) struct ZstdTarWriter<'a, W: Write> {
    encoder: zstd::stream::write::Encoder<'a, W>,
    seen_paths: BTreeSet<String>,
}

impl<W: Write> ZstdTarWriter<'_, W> {
    pub(crate) fn new(writer: W) -> Result<Self, ExportError> {
        let encoder = zstd::stream::write::Encoder::new(writer, ZSTD_LEVEL)
            .map_err(|e| ExportError::Io(format!("init zstd tar encoder: {e}")))?;
        Ok(Self {
            encoder,
            seen_paths: BTreeSet::new(),
        })
    }

    pub(crate) fn append_bytes(&mut self, path: &str, data: &[u8]) -> Result<(), ExportError> {
        let (prefix, name) = split_ustar_path(path)?;
        if !self.seen_paths.insert(path.to_ascii_lowercase()) {
            return Err(ExportError::Io(format!("duplicate tar member: {path}")));
        }
        let size = u64::try_from(data.len())
            .map_err(|_| ExportError::Io("tar member size overflow".into()))?;
        if size > MAX_USTAR_SIZE {
            return Err(ExportError::Io(format!(
                "tar member exceeds 8 GiB ustar limit: {path}"
            )));
        }
        let header = build_ustar_header(prefix, name, size)?;
        self.encoder.write_all(&header)?;
        self.encoder.write_all(data)?;
        let remainder = data.len() % BLOCK_SIZE;
        if remainder != 0 {
            let pad = [0u8; BLOCK_SIZE];
            self.encoder.write_all(&pad[..BLOCK_SIZE - remainder])?;
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<W, ExportError> {
        let eof = [0u8; BLOCK_SIZE * 2];
        self.encoder.write_all(&eof)?;
        let mut inner = self
            .encoder
            .finish()
            .map_err(|e| ExportError::Io(format!("finish zstd tar stream: {e}")))?;
        inner.flush()?;
        Ok(inner)
    }
}

fn validate_member_path(path: &str) -> Result<(), ExportError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path.split('/').any(|seg| matches!(seg, "" | "." | ".."))
    {
        return Err(ExportError::Io(format!("invalid tar member path: {path}")));
    }
    Ok(())
}

fn split_ustar_path(path: &str) -> Result<(&str, &str), ExportError> {
    validate_member_path(path)?;
    if path.len() <= 100 {
        return Ok(("", path));
    }
    // POSIX ustar allows splitting at a '/' boundary into prefix (<=155) + name (<=100).
    for (idx, ch) in path.char_indices().rev() {
        if ch == '/' {
            let prefix = &path[..idx];
            let name = &path[idx + 1..];
            if prefix.len() <= 155 && !name.is_empty() && name.len() <= 100 {
                return Ok((prefix, name));
            }
        }
    }
    Err(ExportError::Io(format!(
        "tar member path exceeds POSIX ustar length limit: {path}"
    )))
}

fn build_ustar_header(
    prefix: &str,
    name: &str,
    size: u64,
) -> Result<[u8; BLOCK_SIZE], ExportError> {
    let mut header = [0u8; BLOCK_SIZE];
    write_field(&mut header[0..100], name.as_bytes())?;
    write_field(&mut header[100..108], b"0000644\0")?;
    write_field(&mut header[108..116], b"0000000\0")?;
    write_field(&mut header[116..124], b"0000000\0")?;
    let size_octal = format!("{size:011o}\0");
    write_field(&mut header[124..136], size_octal.as_bytes())?;
    write_field(&mut header[136..148], b"00000000000\0")?;
    header[148..156].fill(b' ');
    header[156] = b'0';
    write_field(&mut header[257..263], b"ustar\0")?;
    write_field(&mut header[263..265], b"00")?;
    if !prefix.is_empty() {
        write_field(&mut header[345..500], prefix.as_bytes())?;
    }
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let checksum_octal = format!("{checksum:06o}\0 ");
    write_field(&mut header[148..156], checksum_octal.as_bytes())?;
    Ok(header)
}

fn write_field(slot: &mut [u8], value: &[u8]) -> Result<(), ExportError> {
    if value.len() > slot.len() {
        return Err(ExportError::Io("tar header field overflow".into()));
    }
    slot[..value.len()].copy_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ustar_writer_rejects_unsafe_duplicate_and_overlong_paths() -> Result<(), ExportError> {
        let mut out = Vec::new();
        let mut tar = ZstdTarWriter::new(&mut out)?;
        for bad in [
            "",
            "/etc/passwd",
            "../escape.jsonl",
            "a/../b.jsonl",
            "a/./b.jsonl",
            "dir\\file.jsonl",
            "C:stream.jsonl",
            "bad\nname.jsonl",
            "trailing/",
        ] {
            assert!(tar.append_bytes(bad, b"x").is_err(), "{bad:?}");
        }
        let overlong = format!("{}.atif.jsonl", "a".repeat(101));
        assert!(tar.append_bytes(&overlong, b"x").is_err());

        tar.append_bytes("case-1.atif.jsonl", b"hello")?;
        assert!(tar.append_bytes("case-1.atif.jsonl", b"dup").is_err());
        assert!(tar.append_bytes("CASE-1.atif.jsonl", b"case-dup").is_err());
        let _ = tar.finish()?;
        Ok(())
    }
}
