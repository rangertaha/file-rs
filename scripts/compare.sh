#!/usr/bin/env bash
# Black-box comparison with file(1). Runs both on the same corpus of system
# files (a fixed sample of /usr/bin, /etc and /usr/share) and reports how
# many descriptions and MIME types match exactly. Paths under $HOME are
# masked in the report.
#
#   scripts/compare.sh            summary and the most common differences
#   scripts/compare.sh -v         every difference
#   N_BIN=200 N_ETC=200 N_SHARE=1000 scripts/compare.sh
#   SEED=other scripts/compare.sh     (a different sample)
set -u

RS="${RS_BIN:-./target/release/file-rs}"
ORIG="${ORIG_BIN:-file}"
N_BIN="${N_BIN:-500}"
N_ETC="${N_ETC:-500}"
N_SHARE="${N_SHARE:-2000}"
SEED="${SEED:-y}"
VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

if ! command -v "$ORIG" >/dev/null 2>&1; then
    echo "file(1) not found, skipping comparison"
    exit 0
fi
if [ ! -x "$RS" ]; then
    echo "build the release binary first: cargo build --release"
    exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# A fixed sample: the same files on every run on the same system.
sample() {
    local n="$1"
    shift
    find "$@" -xdev 2>/dev/null | LC_ALL=C sort | shuf -n "$n" --random-source=<(yes "$SEED")
}
{
    sample "$N_BIN" /usr/bin
    sample "$N_ETC" /etc
    sample "$N_SHARE" /usr/share
} | grep -v $'\r' >"$work/corpus"
total=$(wc -l <"$work/corpus")

"$ORIG" -b -f "$work/corpus" >"$work/a" 2>/dev/null
"$RS" -b -f "$work/corpus" >"$work/b" 2>/dev/null
"$ORIG" -b --mime -f "$work/corpus" >"$work/ai" 2>/dev/null
"$RS" -b --mime -f "$work/corpus" >"$work/bi" 2>/dev/null

mask() { sed "s|$HOME|~|g"; }

paste -d '\n' "$work/corpus" "$work/a" "$work/b" | awk -v out="$work/diffs" '
    NR % 3 == 1 { name = $0 }
    NR % 3 == 2 { a = $0 }
    NR % 3 == 0 {
        if (a == $0) same++
        else print name "\n  file:    " a "\n  file-rs: " $0 > out
    }
    END { print same + 0 }' >"$work/same"
same=$(cat "$work/same")
same_mime=$(paste -d '\t' "$work/ai" "$work/bi" | awk -F '\t' '$1 == $2' | wc -l)

pct() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b ? 100 * a / b : 0 }'; }

echo "corpus:        $total files (/usr/bin $N_BIN, /etc $N_ETC, /usr/share $N_SHARE)"
echo "descriptions:  $same / $total match ($(pct "$same" "$total")%)"
echo "mime (-i):     $same_mime / $total match ($(pct "$same_mime" "$total")%)"

if [ -s "$work/diffs" ]; then
    echo
    if [ "$VERBOSE" = 1 ]; then
        mask <"$work/diffs"
    else
        echo "Most common differences (file's output, digits masked):"
        awk 'NR % 3 == 2' "$work/diffs" | sed -E 's/^  file: +//; s/[0-9]+/N/g' |
            sort | uniq -c | sort -rn | head -20 | mask
        echo
        echo "Run with -v to list every difference."
    fi
fi
