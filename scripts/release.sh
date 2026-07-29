#!/usr/bin/env bash

set -Eeuo pipefail

VERSION="${1:-${VERSION:-}}"
BACKUP_DIR=""
RESTORE_MANIFEST=false

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    local status=$?
    trap - EXIT
    if [[ "${RESTORE_MANIFEST}" == true && -n "${BACKUP_DIR}" ]]; then
        cp "${BACKUP_DIR}/Cargo.toml" Cargo.toml
        cp "${BACKUP_DIR}/Cargo.lock" Cargo.lock
        printf 'Restored Cargo.toml and Cargo.lock after the failed release.\n' >&2
    fi
    if [[ -n "${BACKUP_DIR}" && -d "${BACKUP_DIR}" ]]; then
        rm -rf -- "${BACKUP_DIR}"
    fi
    exit "${status}"
}

trap cleanup EXIT

show_help() {
    cat <<'EOF'
Publish hsalc locally, create a release tag, and push it to GitHub.

Usage:
  scripts/release.sh VERSION
  VERSION=X.Y.Z scripts/release.sh

VERSION must have the form X.Y.Z. The script updates Cargo.toml when needed,
runs release checks, commits the version change, publishes the crate using the
local Cargo credentials, creates an annotated vX.Y.Z tag, and atomically pushes
main and the tag to origin.
EOF
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

manifest_version() {
    local package_id
    package_id="$(cargo pkgid -p hsalc)"
    package_id="${package_id##*#}"
    printf '%s\n' "${package_id##*@}"
}

update_manifest_version() {
    local output="${BACKUP_DIR}/Cargo.toml.updated"
    if ! awk -v version="${VERSION}" '
        BEGIN {
            in_package = 0
            replaced = 0
        }
        $0 == "[package]" {
            in_package = 1
            print
            next
        }
        in_package && /^\[/ {
            in_package = 0
        }
        in_package && !replaced && /^version = "[^"]+"$/ {
            print "version = \"" version "\""
            replaced = 1
            next
        }
        { print }
        END {
            if (!replaced) exit 1
        }
    ' Cargo.toml > "${output}"; then
        die "failed to update the package version in Cargo.toml"
    fi
    mv "${output}" Cargo.toml
}

main() {
    local root
    local current_version
    local tag
    local branch

    if [[ "${VERSION}" == "-h" || "${VERSION}" == "--help" ]]; then
        show_help
        return
    fi
    (( $# <= 1 )) || die "expected one VERSION argument"
    [[ -n "${VERSION}" ]] || die "VERSION is required; run with --help for usage"
    VERSION="${VERSION#v}"
    if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        die "invalid version ${VERSION}; expected X.Y.Z"
    fi
    tag="v${VERSION}"

    require_command awk
    require_command cargo
    require_command git
    require_command mktemp

    root="$(git rev-parse --show-toplevel 2>/dev/null)" \
        || die "not inside a Git repository"
    cd "${root}"
    [[ -f Cargo.toml && -f Cargo.lock ]] || die "Cargo.toml or Cargo.lock is missing"
    git rev-parse --verify HEAD >/dev/null 2>&1 \
        || die "the repository has no commits"
    if [[ -n "$(git status --porcelain)" ]]; then
        die "the working tree is not clean; commit or stash changes first"
    fi

    branch="$(git branch --show-current)"
    [[ "${branch}" == "main" ]] || die "releases must be created from main, not ${branch:-detached HEAD}"
    git remote get-url origin >/dev/null 2>&1 \
        || die "the origin remote is not configured"

    printf 'Fetching tags from origin...\n'
    git fetch origin --tags
    if git rev-parse --verify "refs/tags/${tag}" >/dev/null 2>&1; then
        die "tag ${tag} already exists"
    fi

    current_version="$(manifest_version)"
    BACKUP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hsalc-release.XXXXXX")"
    cp Cargo.toml "${BACKUP_DIR}/Cargo.toml"
    cp Cargo.lock "${BACKUP_DIR}/Cargo.lock"

    if [[ "${current_version}" != "${VERSION}" ]]; then
        printf 'Updating hsalc from %s to %s...\n' "${current_version}" "${VERSION}"
        RESTORE_MANIFEST=true
        update_manifest_version
        cargo check
    else
        printf 'Cargo.toml already contains version %s.\n' "${VERSION}"
    fi

    printf 'Running release checks...\n'
    cargo fmt --all --check
    cargo clippy --all-targets --locked -- -D warnings
    cargo test --all-targets --locked
    cargo publish --dry-run --locked --allow-dirty
    git diff --check

    if [[ "${current_version}" != "${VERSION}" ]]; then
        git add Cargo.toml Cargo.lock
        git commit -m "release ${tag}"
        RESTORE_MANIFEST=false
    fi

    printf 'Publishing hsalc %s to crates.io from this machine...\n' "${VERSION}"
    cargo publish --locked

    git tag --annotate "${tag}" --message "hsalc ${tag}"
    printf 'Pushing main and %s atomically...\n' "${tag}"
    git push --atomic origin main "${tag}"

    printf 'Release %s started: https://github.com/waterlens/hsalc/actions\n' "${tag}"
}

main "$@"
