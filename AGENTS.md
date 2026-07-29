# Repository commands

These instructions apply to the entire repository. The Rust toolchain and its
`clippy` and `rustfmt` components are pinned by `rust-toolchain.toml`; do not add
toolchain overrides to the commands below.

## Formatting

Format changed Rust files with:

```sh
cargo fmt --all
```

Verify formatting without changing files:

```sh
cargo fmt --all --check
```

## Tests and static checks

Run the same Rust checks used by CI:

```sh
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

Check the maintained shell scripts after changing them:

```sh
bash -n scripts/install.sh scripts/release.sh
```

Validate the crates.io package contents and metadata with:

```sh
cargo publish --dry-run --locked
```

Before handing off a change, run:

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
git diff --check
```

Platform-gated Rust code must be checked by the native Linux, macOS, and Windows
CI jobs. A successful check on one operating system does not validate code that
is excluded there. Do not add tests that only assert command help text, and do
not put personal filesystem paths in fixtures.

## Release

Creating a release pushes commits and a tag, so do it only after explicit user
authorization.

Before releasing:

1. Ensure the working tree is clean and the current branch is `main`.
2. Ensure local `main` can be pushed normally to `origin/main`. Never force-push
   unless the user explicitly authorizes it.
3. Wait for every branch CI job to succeed on Linux, macOS, and Windows.
4. Choose a new `X.Y.Z` version that has no existing `vX.Y.Z` tag.

Ensure Cargo is authenticated to crates.io on the local machine, then start the
release with:

```sh
scripts/release.sh X.Y.Z
```

The script updates `Cargo.toml` and `Cargo.lock`, runs the release checks,
commits the version, publishes to crates.io using the local Cargo credentials,
creates an annotated `vX.Y.Z` tag, and atomically pushes `main` and the tag. The
tag-triggered release workflow validates the tag, builds all platform archives,
and then creates the GitHub release and checksums. It does not publish to
crates.io.

Wait for the complete release workflow before reporting success. If any job
fails, do not move or recreate the tag; diagnose the failure and wait for user
direction.
