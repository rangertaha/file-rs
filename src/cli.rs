use clap::{ArgAction, Parser};
use std::path::PathBuf;

/// How file-rs relates to file(1), for --help and the man page.
macro_rules! compatibility {
    () => {
        "file-rs takes file's command line and prints the same descriptions,
MIME types and extensions for the formats it knows. The rules are built in
(magic(5) syntax, with parsers for ELF, PE, Mach-O, ZIP, tar, JPEG and PDF)
instead of the system's compiled magic.mgc; -m reads text magic files in
the same syntax instead. -C checks those files and reports the lines it
cannot parse rather than writing a .mgc file.

-P (engine limits) and --apple are not supported. -S and -d are accepted
and do nothing."
    };
}

pub const COMPATIBILITY: &str = compatibility!();

/// Determine file types from their content.
#[derive(Parser)]
#[command(
    name = "file-rs",
    version,
    about,
    disable_help_flag = true,
    disable_version_flag = true,
    after_long_help = concat!("Compatibility with file:\n\n", compatibility!())
)]
pub struct Cli {
    /// Files to test ("-" for standard input).
    #[arg(value_name = "FILE")]
    pub files: Vec<PathBuf>,

    /// Do not prepend file names to output lines.
    #[arg(short = 'b', long)]
    pub brief: bool,

    /// Print MIME type and encoding, as "type; charset=encoding".
    #[arg(short = 'i', long)]
    pub mime: bool,

    /// Print the MIME type only.
    #[arg(long)]
    pub mime_type: bool,

    /// Print the MIME encoding only.
    #[arg(long)]
    pub mime_encoding: bool,

    /// Print a slash-separated list of valid extensions ("???" if unknown).
    #[arg(long)]
    pub extension: bool,

    /// Do not stop at the first match; list the others after "\012- ".
    #[arg(short = 'k', long)]
    pub keep_going: bool,

    /// Follow symbolic links.
    #[arg(short = 'L', long, overrides_with = "no_dereference")]
    pub dereference: bool,

    /// Do not follow symbolic links (the default).
    #[arg(short = 'h', long, overrides_with = "dereference")]
    pub no_dereference: bool,

    /// Read block and character special files (and FIFOs) as ordinary files.
    #[arg(short = 's', long)]
    pub special_files: bool,

    /// Look inside gzip, bzip2, xz, lzma and zstd compressed files.
    #[arg(short = 'z', long)]
    pub uncompress: bool,

    /// Like -z, but print only the type of the contents.
    #[arg(short = 'Z', long = "uncompress-noreport")]
    pub uncompress_noreport: bool,

    /// Read the names of the files to test from FILE, one per line ("-" for
    /// standard input).
    #[arg(short = 'f', long = "files-from", value_name = "FILE")]
    pub files_from: Vec<PathBuf>,

    /// Use STRING instead of ":" after file names.
    #[arg(short = 'F', long, value_name = "STRING", default_value = ":")]
    pub separator: String,

    /// Print a NUL after file names; given twice, print "name\0type\0".
    #[arg(short = '0', long = "print0", action = ArgAction::Count)]
    pub print0: u8,

    /// Do not pad file names to line up the output.
    #[arg(short = 'N', long = "no-pad")]
    pub no_pad: bool,

    /// Flush the output after each file.
    #[arg(short = 'n', long = "no-buffer")]
    pub no_buffer: bool,

    /// Exit with status 1 and print "ERROR:" for files that cannot be read.
    #[arg(short = 'E')]
    pub error_exit: bool,

    /// Restore the access time of files after reading them.
    #[arg(short = 'p', long = "preserve-date")]
    pub preserve_date: bool,

    /// Print unprintable characters as they are instead of as \ooo.
    #[arg(short = 'r', long)]
    pub raw: bool,

    /// Use the rules in this colon-separated LIST of text magic files
    /// instead of the built-in ones.
    #[arg(short = 'm', long = "magic-file", value_name = "LIST")]
    pub magic_file: Option<String>,

    /// Check the magic files given with -m and report lines that cannot be
    /// parsed.
    #[arg(short = 'C', long)]
    pub compile: bool,

    /// List the rules by strength, binary rules first.
    #[arg(short = 'l', long)]
    pub list: bool,

    /// Leave out a test: apptype, ascii, cdf, compress, csv, elf, encoding,
    /// json, soft, tar, text, tokens.
    #[arg(short = 'e', long, value_name = "TEST")]
    pub exclude: Vec<String>,

    /// Like -e, but ignore unknown test names.
    #[arg(long, value_name = "TEST")]
    pub exclude_quiet: Vec<String>,

    /// Accepted for compatibility; there is no sandbox to disable.
    #[arg(short = 'S', long = "no-sandbox")]
    pub no_sandbox: bool,

    /// Accepted for compatibility; prints nothing extra.
    #[arg(short = 'd', long = "debug")]
    pub debug: bool,

    /// Print help.
    #[arg(long, action = ArgAction::Help)]
    pub help: Option<bool>,

    /// Print version.
    #[arg(short = 'v', long, action = ArgAction::Version)]
    pub version: Option<bool>,
}

/// What the binary parses: the documented options plus hidden packaging
/// flags. The man page and completions are rendered from [`Cli`] alone, so
/// the hidden flags never show up in them.
#[derive(Parser)]
#[command(
    name = "file-rs",
    version,
    about,
    disable_help_flag = true,
    disable_version_flag = true,
    after_long_help = concat!("Compatibility with file:\n\n", compatibility!())
)]
pub struct Args {
    #[command(flatten)]
    pub cli: Cli,

    /// Print the man page and exit.
    #[arg(long, hide = true, exclusive = true)]
    pub man: bool,

    /// Print shell completions for SHELL and exit.
    #[arg(long, hide = true, exclusive = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}
