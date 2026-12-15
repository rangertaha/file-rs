//! File system checks: directories, links, devices and permissions, before
//! the contents are read.

use crate::input::{HEAD_SIZE, Input};
use crate::{Detection, Detector, Options};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::path::Path;

/// Why a file could not be looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// "cannot open `name' (No such file or directory)"
    pub message: String,
    /// The same with "cannot stat", as -E prints it.
    pub stat_message: String,
}

/// The text of an I/O error without Rust's " (os error N)" suffix.
pub fn strerror(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

fn failure(name: &str, e: &std::io::Error) -> Failure {
    let why = strerror(e);
    Failure {
        message: format!("cannot open `{name}' ({why})"),
        stat_message: format!("cannot stat `{name}' ({why})"),
    }
}

#[cfg(unix)]
fn mode_prefix(md: &Metadata) -> Vec<&'static str> {
    use std::os::unix::fs::PermissionsExt;
    let mode = md.permissions().mode();
    let mut v = Vec::new();
    if mode & 0o4000 != 0 {
        v.push("setuid");
    }
    if mode & 0o2000 != 0 {
        v.push("setgid");
    }
    if mode & 0o1000 != 0 {
        v.push("sticky");
    }
    v
}

#[cfg(not(unix))]
fn mode_prefix(_md: &Metadata) -> Vec<&'static str> {
    Vec::new()
}

fn inode(desc: String, mime: &str) -> Detection {
    Detection::new(desc, mime, "binary")
}

impl Detector {
    /// Identify the file at `path`. `name` is how it is reported in errors.
    pub fn detect_path(&self, path: &Path, opts: &Options) -> Result<Detection, Failure> {
        let name = path.display().to_string();
        let md = if opts.follow_symlinks {
            fs::metadata(path)
        } else {
            fs::symlink_metadata(path)
        }
        .map_err(|e| failure(&name, &e))?;
        let ft = md.file_type();
        let prefix = mode_prefix(&md);
        let with_prefix = |what: &str| {
            let mut parts = prefix.clone();
            parts.push(what);
            parts.join(", ")
        };

        if ft.is_symlink() {
            let target = fs::read_link(path).map_err(|e| failure(&name, &e))?;
            let target = target.display().to_string();
            let broken = fs::metadata(path).is_err();
            let d = if broken {
                format!("broken symbolic link to {target}")
            } else {
                format!("symbolic link to {target}")
            };
            return Ok(inode(d, "inode/symlink"));
        }
        if ft.is_dir() {
            return Ok(inode(with_prefix("directory"), "inode/directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let dev = || {
                let r = md.rdev();
                (libc::major(r), libc::minor(r))
            };
            if ft.is_char_device() && !opts.special_files {
                let (a, b) = dev();
                return Ok(inode(
                    with_prefix(&format!("character special ({a}/{b})")),
                    "inode/chardevice",
                ));
            }
            if ft.is_block_device() && !opts.special_files {
                let (a, b) = dev();
                return Ok(inode(
                    with_prefix(&format!("block special ({a}/{b})")),
                    "inode/blockdevice",
                ));
            }
            if ft.is_fifo() && !opts.special_files {
                return Ok(inode(with_prefix("fifo (named pipe)"), "inode/fifo"));
            }
            if ft.is_socket() {
                return Ok(inode(with_prefix("socket"), "inode/socket"));
            }
        }

        if ft.is_file() && md.len() == 0 {
            let d = if prefix.is_empty() {
                "empty".to_string()
            } else {
                format!("{} empty", prefix.join(", "))
            };
            return Ok(Detection::new(d, "inode/x-empty", "binary"));
        }
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && ft.is_file() => {
                return Ok(inode(
                    with_prefix("regular file, no read permission"),
                    "regular file, no read permission",
                ));
            }
            Err(e) => return Err(failure(&name, &e)),
        };
        let input = Input::from_file(file, md.len()).map_err(|e| {
            let why = strerror(&e);
            Failure {
                message: format!("cannot read `{name}' ({why})"),
                stat_message: format!("cannot read `{name}' ({why})"),
            }
        })?;
        if opts.preserve_date {
            restore_atime(path, &md);
        }
        let mut d = self.detect_input(&input, opts);
        if !prefix.is_empty() {
            d.description = format!("{} {}", prefix.join(", "), d.description);
        }
        Ok(d)
    }

    /// Identify data read from `r` (standard input): at most [`HEAD_SIZE`]
    /// bytes are read.
    pub fn detect_reader<R: Read>(&self, r: R, opts: &Options) -> std::io::Result<Detection> {
        let mut buf = Vec::new();
        let mut r = r.take(HEAD_SIZE as u64 + 1);
        r.read_to_end(&mut buf)?;
        let input = if buf.len() > HEAD_SIZE {
            buf.truncate(HEAD_SIZE);
            Input::stream(buf)
        } else {
            Input::from_bytes(buf)
        };
        Ok(self.detect_input(&input, opts))
    }
}

#[cfg(unix)]
fn restore_atime(path: &Path, md: &Metadata) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let times = [
        libc::timespec {
            tv_sec: md.atime() as libc::time_t,
            tv_nsec: md.atime_nsec() as _,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
    ];
    // SAFETY: `c` is a valid NUL-terminated path and `times` holds two
    // initialized timespec values, as utimensat requires.
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0);
    }
}

#[cfg(not(unix))]
fn restore_atime(_path: &Path, _md: &Metadata) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn det(p: &Path, opts: &Options) -> Result<Detection, Failure> {
        Detector::new().detect_path(p, opts)
    }

    #[test]
    fn file_system_objects() {
        let dir = tempfile::tempdir().unwrap();
        let o = Options::default();
        assert_eq!(det(dir.path(), &o).unwrap().description, "directory");
        assert_eq!(det(dir.path(), &o).unwrap().mime_type, "inode/directory");

        let empty = dir.path().join("empty");
        fs::write(&empty, b"").unwrap();
        assert_eq!(
            det(&empty, &o).unwrap().mime(),
            "inode/x-empty; charset=binary"
        );

        let text = dir.path().join("t");
        fs::write(&text, b"hello\n").unwrap();
        assert_eq!(det(&text, &o).unwrap().description, "ASCII text");

        let missing = dir.path().join("missing");
        let e = det(&missing, &o).unwrap_err();
        assert!(e.message.starts_with("cannot open `"), "{}", e.message);
        assert!(
            e.message.ends_with("(No such file or directory)"),
            "{}",
            e.message
        );
        assert!(e.stat_message.starts_with("cannot stat"));
    }

    #[cfg(unix)]
    #[test]
    fn links_modes_and_devices() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let o = Options::default();
        let target = dir.path().join("t");
        fs::write(&target, b"hello\n").unwrap();
        let link = dir.path().join("l");
        std::os::unix::fs::symlink("t", &link).unwrap();
        assert_eq!(det(&link, &o).unwrap().description, "symbolic link to t");
        let follow = Options {
            follow_symlinks: true,
            ..Options::default()
        };
        assert_eq!(det(&link, &follow).unwrap().description, "ASCII text");
        let broken = dir.path().join("b");
        std::os::unix::fs::symlink("nowhere", &broken).unwrap();
        assert_eq!(
            det(&broken, &o).unwrap().description,
            "broken symbolic link to nowhere"
        );
        assert_eq!(det(&broken, &o).unwrap().mime_type, "inode/symlink");
        assert!(det(&broken, &follow).is_err());

        fs::set_permissions(&target, fs::Permissions::from_mode(0o4755)).unwrap();
        assert_eq!(det(&target, &o).unwrap().description, "setuid ASCII text");
        let sub = dir.path().join("d");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o3755)).unwrap();
        assert_eq!(
            det(&sub, &o).unwrap().description,
            "setgid, sticky, directory"
        );

        let null = Path::new("/dev/null");
        if null.exists() {
            assert_eq!(
                det(null, &o).unwrap().description,
                "character special (1/3)"
            );
            let special = Options {
                special_files: true,
                ..Options::default()
            };
            assert_eq!(det(null, &special).unwrap().description, "empty");
        }

        let p = Options {
            preserve_date: true,
            ..Options::default()
        };
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(det(&target, &p).unwrap().description, "ASCII text");
    }

    #[test]
    fn reader() {
        let d = Detector::new();
        let r = d
            .detect_reader(&b"hello\n"[..], &Options::default())
            .unwrap();
        assert_eq!(r.description, "ASCII text");
        let big = vec![b'a'; HEAD_SIZE + 10];
        let r = d.detect_reader(&big[..], &Options::default()).unwrap();
        assert!(r.description.starts_with("ASCII text"));
    }
}
