// End-to-end tests: run the built binary on generated files and check the
// exact output.

use assert_cmd::Command;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn bin() -> Command {
    Command::cargo_bin("file-rs").unwrap()
}

/// A fresh directory with the given files in it.
fn dir(files: &[(&str, &[u8])]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    for (name, data) in files {
        fs::write(d.path().join(name), data).unwrap();
    }
    d
}

fn run(args: &[&str], cwd: &Path) -> (String, String, i32) {
    let out = bin().args(args).current_dir(cwd).output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

fn stdout(args: &[&str], cwd: &Path) -> String {
    run(args, cwd).0
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x10\0\0\0\x20\x08\x06\0\0\0";

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn names_and_padding() {
    let d = dir(&[("a.txt", b"hello\n"), ("image.png", PNG)]);
    assert_eq!(
        stdout(&["a.txt", "image.png"], d.path()),
        "a.txt:     ASCII text\n\
         image.png: PNG image data, 16 x 32, 8-bit/color RGBA, non-interlaced\n"
    );
    assert_eq!(
        stdout(&["-N", "a.txt", "image.png"], d.path()),
        "a.txt: ASCII text\nimage.png: PNG image data, 16 x 32, 8-bit/color RGBA, non-interlaced\n"
    );
    assert_eq!(stdout(&["-b", "a.txt"], d.path()), "ASCII text\n");
    assert_eq!(
        stdout(&["-F", " =>", "a.txt"], d.path()),
        "a.txt => ASCII text\n"
    );
    assert_eq!(stdout(&["-n", "a.txt"], d.path()), "a.txt: ASCII text\n");
}

#[test]
fn print0() {
    let d = dir(&[("a.txt", b"hello\n")]);
    assert_eq!(stdout(&["-0", "a.txt"], d.path()), "a.txt\0: ASCII text\n");
    assert_eq!(stdout(&["-00", "a.txt"], d.path()), "a.txt\0ASCII text\0");
}

#[test]
fn mime_options() {
    let d = dir(&[("a.txt", b"hello\n"), ("u.txt", "h\u{e9}\n".as_bytes())]);
    assert_eq!(
        stdout(&["-i", "a.txt"], d.path()),
        "a.txt: text/plain; charset=us-ascii\n"
    );
    assert_eq!(
        stdout(&["--mime-type", "-b", "u.txt"], d.path()),
        "text/plain\n"
    );
    assert_eq!(
        stdout(&["--mime-encoding", "-b", "u.txt"], d.path()),
        "utf-8\n"
    );
    assert_eq!(stdout(&["--extension", "-b", "a.txt"], d.path()), "txt\n");
}

#[test]
fn text_details() {
    let d = dir(&[
        ("crlf", b"a\r\nb\r\n"),
        ("script", b"#!/bin/sh\necho hi\n"),
        ("py", b"#!/usr/bin/env python3\nprint(1)\n"),
        ("other", b"#!/opt/tool -x\n"),
        ("utf16", b"\xff\xfeh\0i\0\n\0"),
        ("latin1", b"caf\xe9\n"),
        ("json", b"{\"a\": [1, 2]}\n"),
        ("csv", b"a,b,c\n1,2,3\n4,5,6\n"),
    ]);
    let p = d.path();
    let b = |f: &str| stdout(&["-b", f], p);
    assert_eq!(b("crlf"), "ASCII text, with CRLF line terminators\n");
    assert_eq!(b("script"), "POSIX shell script, ASCII text executable\n");
    assert_eq!(b("py"), "Python script, ASCII text executable\n");
    assert_eq!(b("other"), "a /opt/tool -x script, ASCII text executable\n");
    assert_eq!(b("utf16"), "Unicode text, UTF-16, little-endian text\n");
    assert_eq!(b("latin1"), "ISO-8859 text\n");
    assert_eq!(b("json"), "JSON text data\n");
    assert_eq!(b("csv"), "CSV ASCII text\n");
}

#[test]
fn special_files_and_errors() {
    let d = dir(&[("empty", b""), ("one", b"x")]);
    let p = d.path();
    std::os::unix::fs::symlink("one", p.join("link")).unwrap();
    std::os::unix::fs::symlink("nowhere", p.join("broken")).unwrap();
    fs::create_dir(p.join("sub")).unwrap();
    let b = |args: &[&str]| stdout(args, p);
    assert_eq!(b(&["-b", "empty"]), "empty\n");
    assert_eq!(b(&["-b", "one"]), "very short file (no magic)\n");
    assert_eq!(b(&["-b", "link"]), "symbolic link to one\n");
    assert_eq!(b(&["-b", "-L", "link"]), "very short file (no magic)\n");
    assert_eq!(b(&["-b", "broken"]), "broken symbolic link to nowhere\n");
    assert_eq!(b(&["-b", "sub"]), "directory\n");
    assert_eq!(b(&["-b", "-i", "sub"]), "inode/directory; charset=binary\n");

    let (out, _, code) = run(&["missing"], p);
    assert_eq!(
        out,
        "missing: cannot open `missing' (No such file or directory)\n"
    );
    assert_eq!(code, 0);
    let (out, _, code) = run(&["-E", "missing"], p);
    assert_eq!(
        out,
        "missing: ERROR: cannot stat `missing' (No such file or directory)\n"
    );
    assert_eq!(code, 1);
}

#[test]
fn stdin_and_namefile() {
    let d = dir(&[("a.txt", b"hello\n"), ("names", b"a.txt\n")]);
    let out = bin().args(["-"]).write_stdin(PNG).output().unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "/dev/stdin: PNG image data, 16 x 32, 8-bit/color RGBA, non-interlaced\n"
    );
    assert_eq!(stdout(&["-f", "names"], d.path()), "a.txt: ASCII text\n");
}

#[test]
fn compressed() {
    let gz = gzip(b"hello\n");
    let d = dir(&[("a.gz", &gz)]);
    let p = d.path();
    let plain = stdout(&["-b", "a.gz"], p);
    assert!(plain.starts_with("gzip compressed data"), "{plain}");
    let z = stdout(&["-b", "-z", "a.gz"], p);
    assert!(z.starts_with("ASCII text (gzip compressed data"), "{z}");
    assert_eq!(stdout(&["-b", "-Z", "a.gz"], p), "ASCII text\n");
    assert_eq!(
        stdout(&["-b", "-z", "-i", "a.gz"], p),
        "text/plain; charset=us-ascii compressed-encoding=application/gzip; charset=binary\n"
    );
}

#[test]
fn keep_going_and_raw() {
    let d = dir(&[("a.png", PNG), ("bad\x01name", b"hello\n")]);
    let p = d.path();
    let k = stdout(&["-b", "-k", "a.png"], p);
    assert!(k.starts_with("PNG image data"), "{k}");
    assert_eq!(stdout(&["bad\x01name"], p), "bad\\001name: ASCII text\n");
    assert_eq!(
        stdout(&["-r", "bad\x01name"], p),
        "bad\x01name: ASCII text\n"
    );
}

#[test]
fn custom_magic() {
    let d = dir(&[
        ("rules", b"0 string FOO Foo data, version %c\n>3 byte x\n"),
        (
            "rules2",
            b"0 string FOO Foo data\n!:mime application/x-foo\n",
        ),
        ("bad", b"0 nonsense FOO x\n"),
        ("data", b"FOO1"),
    ]);
    let p = d.path();
    assert_eq!(stdout(&["-b", "-m", "rules2", "data"], p), "Foo data\n");
    assert_eq!(
        stdout(&["-b", "-i", "-m", "rules2", "data"], p),
        "application/x-foo; charset=us-ascii\n"
    );
    let (out, _, code) = run(&["-C", "-m", "rules2"], p);
    assert_eq!((out.as_str(), code), ("1 rules, 0 warnings\n", 0));
    let (_, _, code) = run(&["-C", "-m", "bad"], p);
    assert_eq!(code, 1);
    let l = stdout(&["-l", "-m", "rules2"], p);
    assert!(
        l.contains("Binary patterns:") && l.contains("Foo data [application/x-foo]"),
        "{l}"
    );
}

#[test]
fn listing_and_version() {
    let l = stdout(&["-l"], Path::new("."));
    assert!(l.starts_with("Set 0:\nBinary patterns:\n"));
    assert!(l.contains("Text patterns:"));
    let v = stdout(&["--version"], Path::new("."));
    assert!(v.starts_with("file-rs "));
    let (_, err, code) = run(&[], Path::new("."));
    assert!(err.contains("Usage"), "{err}");
    assert_eq!(code, 1);
}

#[test]
fn man_and_completions() {
    let man = stdout(&["--man"], Path::new("."));
    assert!(man.contains(".TH file-rs"), "{}", &man[..80.min(man.len())]);
    for sh in ["bash", "zsh", "fish"] {
        assert!(!stdout(&["--completions", sh], Path::new(".")).is_empty());
    }
}

#[test]
fn exclude_tests() {
    let d = dir(&[("json", b"{\"a\": 1}\n"), ("png", PNG)]);
    let p = d.path();
    assert_eq!(stdout(&["-b", "-e", "json", "json"], p), "ASCII text\n");
    assert_eq!(stdout(&["-b", "-e", "soft", "png"], p), "data\n");
    let (_, err, code) = run(&["-e", "nonsense", "png"], p);
    assert_eq!(code, 1, "{err}");
}

#[test]
fn elf_self() {
    // The test binary itself is an ELF file on Linux.
    let exe: PathBuf = std::env::current_exe().unwrap();
    let out = stdout(&["-b", exe.to_str().unwrap()], Path::new("."));
    assert!(out.starts_with("ELF 64-bit LSB"), "{out}");
}
