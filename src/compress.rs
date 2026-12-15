//! Decompression for -z: the first part of gzip, bzip2, xz, lzma and zstd
//! data, so the contents can be identified.

use crate::input::HEAD_SIZE;
use std::io::Read;

/// A compression format recognized by its magic number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Gzip,
    Bzip2,
    Xz,
    Lzma,
    Zstd,
}

impl Format {
    pub fn detect(b: &[u8]) -> Option<Self> {
        if b.starts_with(b"\x1f\x8b") {
            Some(Self::Gzip)
        } else if b.starts_with(b"BZh") {
            Some(Self::Bzip2)
        } else if b.starts_with(b"\xfd7zXZ\0") {
            Some(Self::Xz)
        } else if b.starts_with(b"\x28\xb5\x2f\xfd") {
            Some(Self::Zstd)
        } else if b.len() >= 13 && b[0] == 0x5d && b[1] == 0 && b[2] == 0 {
            Some(Self::Lzma)
        } else {
            None
        }
    }

    /// The MIME type used in compressed-encoding=.
    pub fn mime(self) -> &'static str {
        match self {
            Self::Gzip => "application/gzip",
            Self::Bzip2 => "application/x-bzip2",
            Self::Xz => "application/x-xz",
            Self::Lzma => "application/x-lzma",
            Self::Zstd => "application/zstd",
        }
    }
}

/// Decompress the start of `data`: at most [`HEAD_SIZE`] bytes of output.
/// Data cut off partway still yields what was decoded before the cut.
pub fn decompress(format: Format, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let res = match format {
        Format::Gzip => read_limited(flate2::read::MultiGzDecoder::new(data), &mut out),
        Format::Bzip2 => read_limited(bzip2::read::MultiBzDecoder::new(data), &mut out),
        Format::Zstd => match ruzstd::decoding::StreamingDecoder::new(data) {
            Ok(d) => read_limited(d, &mut out),
            Err(e) => Err(std::io::Error::other(e.to_string())),
        },
        Format::Xz | Format::Lzma => {
            let mut w = LimitedWriter(Vec::new());
            let mut r = std::io::BufReader::new(data);
            let res = if format == Format::Xz {
                lzma_rs::xz_decompress(&mut r, &mut w)
            } else {
                lzma_rs::lzma_decompress(&mut r, &mut w)
            };
            out = w.0;
            res.map_err(|e| std::io::Error::other(format!("{e:?}")))
        }
    };
    match res {
        Ok(()) => Ok(out),
        Err(_) if !out.is_empty() => Ok(out),
        Err(e) => Err(e.to_string()),
    }
}

fn read_limited<R: Read>(r: R, out: &mut Vec<u8>) -> std::io::Result<()> {
    r.take(HEAD_SIZE as u64).read_to_end(out).map(|_| ())
}

/// Stops the decoder once enough output is collected.
struct LimitedWriter(Vec<u8>);

impl std::io::Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let room = HEAD_SIZE - self.0.len();
        if room == 0 {
            return Err(std::io::Error::other("limit reached"));
        }
        let n = buf.len().min(room);
        self.0.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn round_trips() {
        let text = b"hello\n".repeat(10);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&text).unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(Format::detect(&gz), Some(Format::Gzip));
        assert_eq!(decompress(Format::Gzip, &gz).unwrap(), text);
        // Cut short: what was decoded is still returned, or an error.
        let _ = decompress(Format::Gzip, &gz[..gz.len() - 4]);

        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
        bz.write_all(&text).unwrap();
        let bz = bz.finish().unwrap();
        assert_eq!(Format::detect(&bz), Some(Format::Bzip2));
        assert_eq!(decompress(Format::Bzip2, &bz).unwrap(), text);

        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &text[..], &mut xz).unwrap();
        assert_eq!(Format::detect(&xz), Some(Format::Xz));
        assert_eq!(decompress(Format::Xz, &xz).unwrap(), text);

        let mut lz = Vec::new();
        lzma_rs::lzma_compress(&mut &text[..], &mut lz).unwrap();
        assert_eq!(Format::detect(&lz), Some(Format::Lzma));
        assert_eq!(decompress(Format::Lzma, &lz).unwrap(), text);

        assert!(decompress(Format::Zstd, b"\x28\xb5\x2f\xfd\0").is_err());
        assert!(decompress(Format::Gzip, b"\x1f\x8bjunk").is_err());
        assert_eq!(Format::detect(b"plain"), None);
        assert_eq!(Format::Zstd.mime(), "application/zstd");
    }

    #[test]
    fn output_is_bounded() {
        let big = vec![b'a'; HEAD_SIZE * 2];
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&big).unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(decompress(Format::Gzip, &gz).unwrap().len(), HEAD_SIZE);
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &big[..], &mut xz).unwrap();
        assert_eq!(decompress(Format::Xz, &xz).unwrap().len(), HEAD_SIZE);
    }
}
