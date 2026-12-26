# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- File type detection from content, with file's descriptions, MIME types and
  extensions, without libmagic.
- A magic(5) engine (numeric, string, search, regex, date and pstring types,
  indirect and relative offsets, name/use, default/clear, !:mime, !:ext,
  !:strength) and a built-in rule set of about 250 rules in that syntax.
- Parsers for ELF (machine, ABI, pie/static/dynamic, interpreter, BuildID,
  GNU/Linux version, debug info, stripped), PE and MS-DOS, Mach-O, ZIP and
  the formats built on it (OpenDocument, OOXML, EPUB, JAR, APK), tar, JPEG
  and PDF.
- Text and encoding detection: ASCII, UTF-8 with or without BOM, UTF-16 and
  UTF-32 with BOM, ISO-8859, extended ASCII and EBCDIC, with file's line
  terminator, long line, escape sequence and overstriking suffixes. JSON,
  CSV, source code and markup by content, and scripts by their #! line.
- file's command line: -b, -i, --mime-type, --mime-encoding, --extension,
  -k, -L, -h, -s, -z, -Z, -f, -F, -0, -N, -n, -E, -p, -r, -e,
  --exclude-quiet, -m, -C, -l; -S and -d are accepted.
- -z and -Z for gzip, bzip2, xz, lzma and zstd data.
- Bounded reads (1 MiB per file) and property tests that no input makes it
  panic.
- scripts/compare.sh to compare the output with file over a sample of system
  files.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page and bash, zsh and fish completions.

[Unreleased]: https://github.com/rangertaha/file-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/file-rs/releases/tag/v0.1.0
