mod cli;

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, Parser};

use cli::{Args, Cli};
use file_rs::magic::TestType;
use file_rs::{Detection, Detector, Exclude, Options};

const BIN: &str = "file-rs";

fn main() -> ExitCode {
    let args = Args::parse();
    match run(args) {
        Ok(code) => code,
        // The reader went away (e.g. `| head`): stop quietly.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{BIN}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> io::Result<ExitCode> {
    if args.man {
        return print(&man_page()?);
    }
    if let Some(shell) = args.completions {
        // Generated into memory: writing straight to stdout panics on errors.
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut Cli::command(), BIN, &mut script);
        return print(&script);
    }
    let cli = args.cli;

    let mut exclude = Exclude::default();
    for t in &cli.exclude {
        if !exclude.add(t) {
            eprintln!("{BIN}: unknown test `{t}' for -e");
            return Ok(ExitCode::FAILURE);
        }
    }
    for t in &cli.exclude_quiet {
        exclude.add(t);
    }

    let detector = match &cli.magic_file {
        Some(list) => {
            let paths: Vec<PathBuf> = list
                .split(':')
                .filter(|p| !p.is_empty())
                .map(PathBuf::from)
                .collect();
            match Detector::with_magic_files(&paths) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{BIN}: {}", file_rs::fs::strerror(&e));
                    return Ok(ExitCode::FAILURE);
                }
            }
        }
        None => Detector::new(),
    };

    if cli.compile {
        if cli.magic_file.is_none() {
            eprintln!("{BIN}: -C needs the magic files to check, given with -m");
            return Ok(ExitCode::FAILURE);
        }
        for w in detector.warnings() {
            eprintln!("{BIN}: {w}");
        }
        let n = detector.magic().rules.len();
        println!("{n} rules, {} warnings", detector.warnings().len());
        return Ok(if detector.warnings().is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
    if cli.list {
        return list(&detector);
    }

    let mut names: Vec<PathBuf> = Vec::new();
    for f in &cli.files_from {
        match read_names(f) {
            Ok(n) => names.extend(n),
            Err(e) => {
                eprintln!(
                    "{BIN}: cannot open `{}' ({})",
                    f.display(),
                    file_rs::fs::strerror(&e)
                );
                return Ok(ExitCode::FAILURE);
            }
        }
    }
    names.extend(cli.files.iter().cloned());
    if names.is_empty() {
        eprintln!("Usage: {BIN} [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]");
        eprintln!("               [--mime-type] [-e <testname>] [-F <separator>] [-f <namefile>]");
        eprintln!("               [-m <magicfiles>] <file> ...");
        eprintln!("Try `{BIN} --help' for more information.");
        return Ok(ExitCode::FAILURE);
    }

    let opts = Options {
        keep_going: cli.keep_going,
        uncompress: cli.uncompress || cli.uncompress_noreport,
        uncompress_only: cli.uncompress_noreport,
        follow_symlinks: cli.dereference && !cli.no_dereference,
        special_files: cli.special_files,
        preserve_date: cli.preserve_date,
        exclude,
    };

    let shown: Vec<String> = names
        .iter()
        .map(|n| {
            let s = if n.as_os_str() == "-" {
                "/dev/stdin".to_string()
            } else {
                n.display().to_string()
            };
            if cli.raw { s } else { escape(&s) }
        })
        .collect();
    let width = if cli.no_pad {
        0
    } else {
        shown.iter().map(|s| s.chars().count()).max().unwrap_or(0)
    };

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut failed = false;
    for (name, shown) in names.iter().zip(&shown) {
        let text = match detect(&detector, name, &opts) {
            Ok(d) => format_result(&cli, &d),
            Err(f) => {
                if cli.error_exit {
                    failed = true;
                    format!("ERROR: {}", f.stat_message)
                } else {
                    f.message
                }
            }
        };
        let text = if cli.raw { text } else { escape(&text) };
        if !cli.brief {
            out.write_all(shown.as_bytes())?;
            if cli.print0 > 0 {
                out.write_all(b"\0")?;
            }
            if cli.print0 < 2 {
                let pad = width.saturating_sub(shown.chars().count());
                write!(out, "{}{:pad$} ", cli.separator, "")?;
            }
        }
        out.write_all(text.as_bytes())?;
        out.write_all(if cli.print0 >= 2 { b"\0" } else { b"\n" })?;
        if cli.no_buffer {
            out.flush()?;
        }
    }
    out.flush()?;
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn detect(
    detector: &Detector,
    name: &Path,
    opts: &Options,
) -> Result<Detection, file_rs::fs::Failure> {
    if name.as_os_str() == "-" {
        return detector
            .detect_reader(io::stdin().lock(), opts)
            .map_err(|e| {
                let why = file_rs::fs::strerror(&e);
                file_rs::fs::Failure {
                    message: format!("cannot read `/dev/stdin' ({why})"),
                    stat_message: format!("cannot read `/dev/stdin' ({why})"),
                }
            });
    }
    detector.detect_path(name, opts)
}

/// The output for one file, by the mode chosen on the command line.
fn format_result(cli: &Cli, d: &Detection) -> String {
    let inode = d.mime_type.starts_with("inode/") || d.mime_type.starts_with("regular file");
    if cli.extension {
        return d.extensions.clone();
    }
    if cli.mime || (cli.mime_type && cli.mime_encoding) {
        if d.mime_type.starts_with("regular file") {
            return d.mime_type.clone();
        }
        return d.mime();
    }
    if cli.mime_type {
        return d.mime_type.clone();
    }
    if cli.mime_encoding {
        return if inode && d.mime_type.starts_with("regular file") {
            d.mime_type.clone()
        } else {
            d.encoding.clone()
        };
    }
    d.description.clone()
}

/// Unprintable characters as \ooo, as file(1) prints them without -r.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("\\{b:03o}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// File names from a -f file, one per line ("-" reads standard input).
fn read_names(path: &Path) -> io::Result<Vec<PathBuf>> {
    let reader: Box<dyn BufRead> = if path.as_os_str() == "-" {
        Box::new(io::BufReader::new(io::stdin()))
    } else {
        Box::new(io::BufReader::new(std::fs::File::open(path)?))
    };
    let mut names = Vec::new();
    for line in reader.split(b'\n') {
        let mut line = line?;
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        names.push(path_from_bytes(line));
    }
    Ok(names)
}

#[cfg(unix)]
fn path_from_bytes(b: Vec<u8>) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    PathBuf::from(std::ffi::OsString::from_vec(b))
}

#[cfg(not(unix))]
fn path_from_bytes(b: Vec<u8>) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(&b).into_owned())
}

/// -l: the rules by strength, as "Strength = N@LINE: description [mime]".
fn list(detector: &Detector) -> io::Result<ExitCode> {
    let mut out = String::from("Set 0:\n");
    for (title, t) in [
        ("Binary patterns:", TestType::Binary),
        ("Text patterns:", TestType::Text),
    ] {
        out.push_str(title);
        out.push('\n');
        for r in detector.magic().rules(t) {
            let (desc, mime) = r.summary();
            out.push_str(&format!(
                "Strength = {:3}@{}: {desc} [{mime}]\n",
                r.strength,
                r.line()
            ));
        }
    }
    print(out.as_bytes())
}

fn print(b: &[u8]) -> io::Result<ExitCode> {
    let mut out = io::stdout().lock();
    out.write_all(b)?;
    out.flush()?;
    Ok(ExitCode::SUCCESS)
}

/// The man page: clap's sections, with COMPATIBILITY before VERSION.
fn man_page() -> io::Result<Vec<u8>> {
    let man = clap_mangen::Man::new(Cli::command());
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    man.render_synopsis_section(&mut page)?;
    man.render_description_section(&mut page)?;
    man.render_options_section(&mut page)?;
    page.extend_from_slice(b".SH COMPATIBILITY\n");
    for para in cli::COMPATIBILITY.split("\n\n") {
        // Escape backslashes, dashes (so options copy as typed), and dots
        // that would start a request.
        let text = para
            .replace('\\', "\\e")
            .replace('-', "\\-")
            .replace("\n.", "\n\\&.");
        page.extend_from_slice(format!(".PP\n{text}\n").as_bytes());
    }
    man.render_version_section(&mut page)?;
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_characters() {
        assert_eq!(escape("a\nb\tc"), "a\\012b\\011c");
        assert_eq!(escape("caf\u{e9}"), "caf\u{e9}");
        assert_eq!(escape("\u{85}"), "\\302\\205");
    }

    #[test]
    fn man_page_has_compatibility() {
        let page = String::from_utf8(man_page().unwrap()).unwrap();
        assert!(page.contains(".SH COMPATIBILITY"));
        assert!(page.contains("file\\-rs"));
    }
}
