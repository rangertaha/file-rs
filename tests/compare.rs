// Opt-in black-box comparison with the system file(1).
// Ignored by default; run with: cargo test --test compare -- --ignored
// Skipped when file is not installed. scripts/compare.sh does the same over a
// larger corpus and prints the differences.

use assert_cmd::cargo::cargo_bin;
use std::path::PathBuf;
use std::process::Command;

fn file_available() -> bool {
    Command::new("file")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Up to `n` regular files under `dir`, in a stable order.
fn sample(dir: &str, n: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::from(dir)];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() && out.len() < n {
                out.push(p);
            }
        }
        if out.len() >= n {
            break;
        }
    }
    out
}

fn brief(prog: &std::ffi::OsStr, files: &[PathBuf]) -> Vec<String> {
    let out = Command::new(prog).arg("-b").args(files).output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
#[ignore]
fn matches_file() {
    if !file_available() {
        eprintln!("file not installed, skipping");
        return;
    }
    let mut files = sample("/usr/bin", 200);
    files.extend(sample("/etc", 200));
    files.extend(sample("/usr/share", 400));
    let a = brief("file".as_ref(), &files);
    let b = brief(cargo_bin("file-rs").as_os_str(), &files);
    assert_eq!(a.len(), b.len());
    let same = a.iter().zip(&b).filter(|(x, y)| x == y).count();
    let rate = same as f64 * 100.0 / a.len().max(1) as f64;
    eprintln!("{same} / {} match ({rate:.1}%)", a.len());
    for (f, (x, y)) in files.iter().zip(a.iter().zip(&b)) {
        if x != y {
            eprintln!("{}\n  file:    {x}\n  file-rs: {y}", f.display());
        }
    }
    assert!(rate >= 90.0, "match rate {rate:.1}% is below 90%");
}
