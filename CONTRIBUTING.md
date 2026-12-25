# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make build        # cargo build --release
make test         # unit, property and e2e tests
make e2e          # end-to-end tests against the built binary
make compare      # compare the output with the system file(1)
make check        # everything CI runs: fmt-check, clippy, tests
```

You can also run the tools directly:

```bash
cargo test
cargo run -- /usr/bin/ls
cargo test --test compare -- --ignored    # opt-in comparison with file(1)
```

## Adding a format

Most formats are a few lines of magic(5) syntax in `src/rules/builtin.magic`.
Use the description and MIME type file prints, so the outputs match, and
add a test with a small generated sample. Check the rules with:

```bash
cargo run -- -C -m src/rules/builtin.magic
```

Formats that need real parsing (offset tables, variable-length records) go in
their own module next to `src/elf.rs` and `src/pe.rs`. Every read has to be
bounds-checked: the property tests in `tests/props.rs` feed random data to
each detector.

## Code style

Run these before opening a pull request:

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
