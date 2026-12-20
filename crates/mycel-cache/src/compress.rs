//! Content codings: which bodies are worth compressing, making the
//! compressed copies (brotli, zstd, gzip), and decoding what an origin sent.

use std::io::{self, Read, Write};

use crate::key::Encoding;

/// Smaller bodies are not compressed.
pub const MIN_SIZE: u64 = 1024;
/// Bigger bodies are not compressed (whole body in memory).
pub const MAX_SIZE: u64 = 32 << 20;
/// A compressed copy is kept only if it is at most this share of the
/// identity size (per mille).
const KEEP_RATIO: u64 = 950;

/// How hard to compress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effort {
    /// Short-lived responses: they are compressed again soon.
    Fast,
    /// Long-lived ones: compressed once, served for a long time.
    Best,
}

/// Whether bodies of this `Content-Type` shrink when compressed. Images,
/// video, archives and woff2 are compressed already.
pub fn compressible(content_type: Option<&str>) -> bool {
    let Some(value) = content_type else {
        return false;
    };
    let mime = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
        || matches!(
            mime.as_str(),
            "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/json"
                | "application/xml"
                | "application/wasm"
                | "application/x-font-ttf"
                | "application/vnd.ms-fontobject"
                | "font/ttf"
                | "font/otf"
                | "image/x-icon"
                | "image/vnd.microsoft.icon"
                | "image/bmp"
        )
}

/// Compresses `data`; `None` if the result does not save enough to be
/// worth a copy.
pub fn compress(encoding: Encoding, effort: Effort, data: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let best = effort == Effort::Best;
    let out = match encoding {
        Encoding::Identity => return Ok(None),
        Encoding::Br => {
            let params = brotli::enc::BrotliEncoderParams {
                quality: if best { 11 } else { 5 },
                lgwin: 22,
                size_hint: data.len(),
                ..Default::default()
            };
            let mut out = Vec::with_capacity(data.len() / 3);
            brotli::BrotliCompress(&mut &data[..], &mut out, &params)?;
            out
        }
        Encoding::Zstd => zstd::bulk::compress(data, if best { 19 } else { 3 })?,
        Encoding::Gzip => {
            let level = flate2::Compression::new(if best { 9 } else { 6 });
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::with_capacity(data.len() / 3), level);
            encoder.write_all(data)?;
            encoder.finish()?
        }
    };
    let worth = (out.len() as u64) * 1000 <= (data.len() as u64) * KEEP_RATIO;
    Ok(worth.then_some(out))
}

/// Decodes `input` (in `encoding`) into `output`; at most `limit` bytes
/// come out, more is an error (compression bombs). Returns the bytes
/// written.
pub fn decode(
    encoding: Encoding,
    input: impl Read,
    output: &mut impl Write,
    limit: u64,
) -> io::Result<u64> {
    let reader: Box<dyn Read> = match encoding {
        Encoding::Identity => Box::new(input),
        Encoding::Br => Box::new(brotli::Decompressor::new(input, 64 * 1024)),
        Encoding::Zstd => Box::new(zstd::stream::read::Decoder::new(input)?),
        Encoding::Gzip => Box::new(flate2::read::MultiGzDecoder::new(input)),
    };
    let copied = io::copy(&mut reader.take(limit.saturating_add(1)), output)?;
    if copied > limit {
        return Err(io::Error::other(format!(
            "decoded body larger than {limit} bytes"
        )));
    }
    Ok(copied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types() {
        assert!(compressible(Some("text/html; charset=utf-8")));
        assert!(compressible(Some("application/javascript")));
        assert!(compressible(Some("application/ld+json")));
        assert!(compressible(Some("image/svg+xml")));
        assert!(!compressible(Some("image/png")));
        assert!(!compressible(Some("font/woff2")));
        assert!(!compressible(Some("application/zip")));
        assert!(!compressible(None));
    }

    #[test]
    fn round_trips() {
        let data = b"function hello() { return 'hello, world'; }\n".repeat(200);
        for encoding in crate::key::COMPRESSED {
            for effort in [Effort::Fast, Effort::Best] {
                let packed = compress(encoding, effort, &data).unwrap().unwrap();
                assert!(packed.len() < data.len() / 10, "{encoding:?}");
                let mut out = Vec::new();
                let n = decode(encoding, &packed[..], &mut out, 1 << 20).unwrap();
                assert_eq!(n as usize, data.len());
                assert_eq!(out, data, "{encoding:?} {effort:?}");
            }
        }
    }

    #[test]
    fn incompressible_is_not_kept() {
        // Pseudo-random bytes do not shrink.
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let data: Vec<u8> = (0..8192)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        assert_eq!(compress(Encoding::Gzip, Effort::Best, &data).unwrap(), None);
    }

    #[test]
    fn bombs_are_stopped() {
        let data = vec![0u8; 1 << 20];
        let packed = compress(Encoding::Zstd, Effort::Fast, &data)
            .unwrap()
            .unwrap();
        let mut out = Vec::new();
        assert!(decode(Encoding::Zstd, &packed[..], &mut out, 1000).is_err());
    }
}
