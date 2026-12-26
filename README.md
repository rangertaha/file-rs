# file-rs

[![Build](https://github.com/rangertaha/file-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/file-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/file-rs/coverage.json)](https://rangertaha.github.io/file-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/file-rs)](https://github.com/rangertaha/file-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/file-rs-cli.svg)](https://crates.io/crates/file-rs-cli)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/file-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/file-rs/status.svg)](https://deps.rs/repo/github/rangertaha/file-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/file-rs/total)](https://github.com/rangertaha/file-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/file-rs)](https://github.com/rangertaha/file-rs/stargazers)

A Rust rewrite of file. Determines file types from their content, without
libmagic, and prints the same descriptions, MIME types and extensions as
file for the formats it knows. It takes file's command line, so scripts
written for file work with it (see [Compared with file](#compared-with-file)).

* Executables: ELF (class, byte order, machine, ABI, pie/static/dynamic,
  interpreter, BuildID, GNU/Linux version, stripped or not), PE and MS-DOS,
  Mach-O (thin and universal)
* Scripts by their `#!` line, and source code by content (C, C++, Python,
  Perl, Ruby, PHP, JavaScript, shell, Tcl, M4, TeX, troff, makefiles)
* Text encodings (ASCII, UTF-8 with or without BOM, UTF-16 and UTF-32 with
  BOM, ISO-8859, extended ASCII, EBCDIC), with file's suffixes such as
  "with CRLF line terminators" and "with very long lines (N)"
* HTML, XML, SVG, JSON, CSV, PEM certificates and keys, OpenSSH and PGP keys
* Images, audio and video, fonts, archives (zip and the formats built on it,
  tar, ar, deb, rpm, cpio, 7z, rar, cab), compressed data, PDF and office
  documents, databases, filesystem and disk images, bytecode
* `-z` looks inside gzip, bzip2, xz, lzma and zstd data
* Never panics on arbitrary input and reads at most 1 MiB per file, plus
  small bounded reads for headers further in (property tested)

![file-rs on system binaries](docs/images/usage.png)

## Requirements

* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024)
* Linux or another Unix (it uses `libc` for file metadata)

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/file-rs/releases) page. All of them
hold a static binary, so they install on any distribution release.

```bash
sudo dpkg -i file-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i file-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install file-rs-cli    # installs the command `file-rs`
```

From source:

```bash
git clone https://github.com/rangertaha/file-rs
cd file-rs
make build      # or: cargo build --release
```

## Usage

```
$ file-rs /usr/bin/ls /bin/sh /etc/passwd /usr/bin/gzexe
/usr/bin/ls:    ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]=0243f2a3ad64d635299a574bbc8ef951ddde9b21, for GNU/Linux 3.2.0, stripped
/bin/sh:        symbolic link to dash
/etc/passwd:    ASCII text
/usr/bin/gzexe: POSIX shell script, ASCII text executable
```

MIME types (`-i`, `--mime-type`, `--mime-encoding`) and extensions:

![file-rs -i](docs/images/mime.png)

```
$ file-rs --mime-type -b /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
font/sfnt
$ file-rs --extension /usr/share/pixmaps/debian-logo.png
/usr/share/pixmaps/debian-logo.png: png
```

Inside compressed files with `-z` (`-Z` prints the contents' type only):

```
$ file-rs -z /usr/share/doc/bash/changelog.Debian.gz
/usr/share/doc/bash/changelog.Debian.gz: Unicode text, UTF-8 text (gzip compressed data, max compression, from Unix)
```

Line endings and encodings:

```
$ printf 'line one\r\nline two\r\n' > notes.txt
$ file-rs notes.txt
notes.txt: ASCII text, with CRLF line terminators
```

Names from a file or standard input with `-f`, and NUL-separated output with
`-0` for scripts:

```
$ find /etc -maxdepth 1 -name '*.conf' | file-rs -f - -b | sort | uniq -c | sort -rn | head -3
     40 ASCII text
      2 Unicode text, UTF-8 text
      1 symbolic link to default/keyboard
$ file-rs -00 /etc/passwd | xargs -0 printf '%s => %s\n'
/etc/passwd => ASCII text
```

Rules of your own, in magic(5) syntax:

```
$ cat my.magic
0	string	FOO1	Foo data, version 1
!:mime	application/x-foo
$ file-rs -m my.magic -C
1 rules, 0 warnings
$ file-rs -m my.magic sample.foo
sample.foo: Foo data, version 1
$ file-rs -m my.magic -i sample.foo
sample.foo: application/x-foo; charset=us-ascii
```

`file-rs --help` lists every option; `file-rs -l` lists the built-in rules by
strength.

## How detection works

The system's `/usr/share/misc/magic` is usually only the compiled
`magic.mgc`, whose format is internal to libmagic and changes between
versions, and the text sources are not installed. Instead file-rs ships its
own rule set:

* `src/rules/builtin.magic`: about 250 rules in magic(5) syntax, embedded in
  the binary and evaluated by a magic(5) engine (numeric, string, search,
  regex, date and pstring types, indirect and relative offsets, `name`/`use`,
  `default`/`clear`, `!:mime`, `!:ext`, `!:strength`). Rules are tried by
  strength, as file does. Adding a format is usually a few lines here, and
  `-m` loads more rule files in the same syntax at run time.
* Rust parsers for the formats where the details need real parsing: ELF, PE,
  Mach-O, ZIP (OpenDocument, OOXML, EPUB, JAR, APK), tar, JPEG and PDF.
* `src/text.rs` for text and encodings, using file's byte classes and the
  order file tries encodings in, then the text rules (source code, markup)
  and a `#!` fallback ("a /opt/tool script, ASCII text executable").

The order is: empty and special files, `-z` decompression, tar, JSON and
CSV, the parsers, the binary rules, then text. The rules were written for
this project and use file's messages so the output matches.

## Compared with file

`scripts/compare.sh` (`make compare`) runs file and file-rs on the same
sample of system files (500 from /usr/bin, 500 from /etc, 2000 from
/usr/share, a fixed random sample) and counts identical output lines. Against
file 5.46:

```
corpus:        3000 files (/usr/bin 500, /etc 500, /usr/share 2000)
descriptions:  2969 / 3000 match (99.0%)
mime (-i):     2979 / 3000 match (99.3%)
```

A second sample (`SEED=abc scripts/compare.sh`) gives 98.4% and 98.7%. The
script prints the most common differences, or all of them with `-v`. Most
are formats with no rule yet (see TODO) and Python 3.14 bytecode, which
file 5.46 does not know and calls "data".

| file | file-rs |
|---|---|
| `-b`, `-i`, `--mime-type`, `--mime-encoding`, `--extension` | same |
| `-L`, `-h`, `-s`, `-z`, `-Z`, `-f`, `-F`, `-0`, `-00`, `-N`, `-n`, `-E`, `-p`, `-r` | same |
| `-k` | lists every matching rule, one per `\012- ` line |
| `-e`, `--exclude-quiet` | same test names; `apptype`, `cdf` and `tokens` have no separate test |
| `-m file:file` | text magic files only; a compiled `.mgc` is rejected with an error |
| `-C` | checks the `-m` files and reports lines it cannot parse; writes no `.mgc` |
| `-l` | lists the rules by strength |
| `-S`, `-d` | accepted, do nothing |
| `-P`, `--apple`, `-c` | not supported |

Differences:

* Only the formats in the built-in rules and parsers are known; anything
  else is "data" or plain text where file may know more.
* With `-k`, file splits one match into fragments and ends with "- data";
  file-rs prints each match once.
* Some of file's own quirks are not reproduced, such as XHTML pages
  described twice ("XHTML document text ... XHTML document text").
* `-z` reads the first 1 MiB of the decompressed data.

## Documentation

`file-rs --help`, `man file-rs` (installed by the packages) and
[magic(5)](https://man7.org/linux/man-pages/man5/magic.5.html) for the rule
syntax. The docs site at https://rangertaha.github.io/file-rs/ goes live
once the repository is public and Pages publishes. See also
[CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## TODO

* JSON output
* More rules: OLE2 property details (author, dates), TrueType name strings,
  PGP packet details, ID3 tags with the MPEG stream inside, PHP phar, lex,
  ReStructuredText, AVR firmware, magic text fragments
* GNU message catalogs: count of sysdep messages
* Read compiled `.mgc` files with `-m`
* `-z` for formats inside archives (zip members, tar entries)
* macOS and Windows builds
