//! The bytes being identified: the first part of a file held in memory, with
//! bounded reads past it for formats that keep their tables at the end.

use std::borrow::Cow;
use std::fs::File;
use std::io::Read;

/// Bytes read into memory from the start of a file.
pub const HEAD_SIZE: usize = 1 << 20;

/// Largest single read past the head.
pub const MAX_READ: usize = 1 << 20;

/// A file (or buffer) under test.
pub struct Input {
    head: Vec<u8>,
    size: Option<u64>,
    file: Option<File>,
}

impl Input {
    /// A buffer held entirely in memory, such as stdin or decompressed data.
    pub fn from_bytes(data: Vec<u8>) -> Self {
        let size = Some(data.len() as u64);
        Self {
            head: data,
            size,
            file: None,
        }
    }

    /// A buffer whose total length is unknown: offsets from the end fail.
    pub fn stream(data: Vec<u8>) -> Self {
        Self {
            head: data,
            size: None,
            file: None,
        }
    }

    /// The first [`HEAD_SIZE`] bytes of an open file, keeping the file for
    /// reads past them.
    pub fn from_file(mut file: File, size: u64) -> std::io::Result<Self> {
        let mut head = Vec::with_capacity(HEAD_SIZE.min(size as usize));
        (&mut file).take(HEAD_SIZE as u64).read_to_end(&mut head)?;
        let complete = (head.len() as u64) < HEAD_SIZE as u64;
        Ok(Self {
            size: Some(if complete {
                head.len() as u64
            } else {
                size.max(head.len() as u64)
            }),
            file: if complete { None } else { Some(file) },
            head,
        })
    }

    /// The bytes held in memory.
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// Total length, when known.
    pub fn size(&self) -> Option<u64> {
        self.size
    }

    /// Up to `len` bytes at `off` (fewer at the end of the data), or `None` if
    /// `off` is past the end or cannot be read.
    pub fn read_at(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let len = len.min(MAX_READ);
        let head_len = self.head.len() as u64;
        if off < head_len {
            let start = off as usize;
            let end = start.saturating_add(len).min(self.head.len());
            if end - start == len || self.file.is_none() {
                return Some(Cow::Borrowed(&self.head[start..end]));
            }
        }
        let file = self.file.as_ref()?;
        if let Some(size) = self.size
            && off >= size
        {
            return None;
        }
        read_file_at(file, off, len).map(Cow::Owned)
    }

    /// Exactly `len` bytes at `off`, or `None`.
    pub fn exact(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let b = self.read_at(off, len)?;
        (b.len() == len).then_some(b)
    }
}

#[cfg(unix)]
fn read_file_at(file: &File, off: u64, len: usize) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; len];
    let mut got = 0;
    while got < len {
        match file.read_at(&mut buf[got..], off + got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    buf.truncate(got);
    (got > 0).then_some(buf)
}

#[cfg(not(unix))]
fn read_file_at(file: &File, off: u64, len: usize) -> Option<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    let mut f = file.try_clone().ok()?;
    f.seek(SeekFrom::Start(off)).ok()?;
    let mut buf = Vec::with_capacity(len);
    f.take(len as u64).read_to_end(&mut buf).ok()?;
    (!buf.is_empty()).then_some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_inside_and_past_the_end() {
        let i = Input::from_bytes(b"hello".to_vec());
        assert_eq!(&*i.read_at(1, 3).unwrap(), b"ell");
        assert_eq!(&*i.read_at(3, 10).unwrap(), b"lo");
        assert!(i.read_at(5, 1).is_none());
        assert!(i.exact(3, 3).is_none());
        assert_eq!(i.size(), Some(5));
        assert_eq!(Input::stream(vec![1]).size(), None);
    }

    #[test]
    fn reads_a_large_file_past_the_head() {
        let mut f = tempfile::tempfile().unwrap();
        let mut data = vec![0u8; HEAD_SIZE + 10];
        data[HEAD_SIZE + 5] = 7;
        std::io::Write::write_all(&mut f, &data).unwrap();
        std::io::Seek::rewind(&mut f).unwrap();
        let i = Input::from_file(f, data.len() as u64).unwrap();
        assert_eq!(i.head().len(), HEAD_SIZE);
        assert_eq!(i.size(), Some(data.len() as u64));
        assert_eq!(&*i.exact(HEAD_SIZE as u64 + 4, 2).unwrap(), &[0, 7]);
        let across = i.exact(HEAD_SIZE as u64 - 2, 4).unwrap();
        assert_eq!(across.len(), 4);
        assert!(i.read_at(data.len() as u64, 1).is_none());
    }
}
