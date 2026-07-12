#!/usr/bin/env bash

set -Eeuo pipefail

PROGRAM="hsalc"
REPO="${HSALC_REPO:-waterlens/hsalc}"
INSTALL_DIR="${HSALC_INSTALL_DIR:-}"
ACTION="install"
ACTION_SET=false
VERSION=""
LOCAL_FILE=""
ASSUME_YES=false
COMPLETIONS_MODE="auto"
WORK_DIR=""
STAGED_INSTALL=""
STAGED_COMPLETION=""

if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-}" != "dumb" ]]; then
    COLOR_INFO=$'\033[0;36m'
    COLOR_OK=$'\033[0;32m'
    COLOR_WARN=$'\033[0;33m'
    COLOR_ERROR=$'\033[0;31m'
    COLOR_RESET=$'\033[0m'
else
    COLOR_INFO=""
    COLOR_OK=""
    COLOR_WARN=""
    COLOR_ERROR=""
    COLOR_RESET=""
fi

info() {
    printf '%s==>%s %s\n' "${COLOR_INFO}" "${COLOR_RESET}" "$*"
}

success() {
    printf '%s==>%s %s\n' "${COLOR_OK}" "${COLOR_RESET}" "$*"
}

warn() {
    printf '%swarning:%s %s\n' "${COLOR_WARN}" "${COLOR_RESET}" "$*" >&2
}

die() {
    printf '%serror:%s %s\n' "${COLOR_ERROR}" "${COLOR_RESET}" "$*" >&2
    exit 1
}

cleanup() {
    if [[ -n "${STAGED_INSTALL}" && -e "${STAGED_INSTALL}" ]]; then
        rm -f -- "${STAGED_INSTALL}"
    fi
    if [[ -n "${STAGED_COMPLETION}" && -e "${STAGED_COMPLETION}" ]]; then
        rm -f -- "${STAGED_COMPLETION}"
    fi
    if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
        rm -rf -- "${WORK_DIR}"
    fi
}

interrupted() {
    warn "interrupted; temporary files will be removed"
    warn "the installed executable is either the previous version or a complete atomic replacement"
    exit 130
}

trap cleanup EXIT
trap interrupted HUP INT TERM

show_help() {
    cat <<'EOF'
hsalc installer

Usage:
  install.sh [ACTION] [OPTIONS]

Actions:
  install      Install or reinstall hsalc (default)
  upgrade      Install the latest or selected release
  check        Compare the installed and latest versions
  uninstall    Remove hsalc and installer-managed shell completions
  help         Show this help

Options:
  -v, --version VERSION    Install a specific release, such as v0.1.0
  -f, --file PATH          Install from a local executable or .tar.gz archive
  -r, --repo OWNER/REPO    GitHub repository (default: waterlens/hsalc)
      --install-dir PATH   Executable directory (default: ~/.local/bin)
      --completions MODE   auto, all, bash, zsh, or fish (default: auto)
      --no-completions     Do not install or remove shell completions
  -y, --yes                Confirm executable removal without prompting
  -h, --help               Show this help

Environment:
  HSALC_INSTALL_DIR        Default executable directory
  HSALC_REPO               Default GitHub repository
  NO_COLOR                 Disable colored output

This script installs or removes the executable and shell completion files that
it owns. It does not install, modify, or remove background services, profiles,
configuration, cores, or state. Run `hsalc setup deinit` before uninstalling
for a complete cleanup.
EOF
}

require_value() {
    local option="$1"
    local count="$2"
    if (( count < 2 )); then
        die "${option} requires a value"
    fi
}

set_action() {
    local action="$1"
    if [[ "${ACTION_SET}" == true ]]; then
        die "only one action may be specified"
    fi
    ACTION="${action}"
    ACTION_SET=true
}

parse_args() {
    while (( $# > 0 )); do
        case "$1" in
            install|upgrade|check|uninstall|help)
                set_action "$1"
                shift
                ;;
            -v|--version)
                require_value "$1" "$#"
                VERSION="$2"
                shift 2
                ;;
            --version=*)
                VERSION="${1#*=}"
                shift
                ;;
            -f|--file)
                require_value "$1" "$#"
                LOCAL_FILE="$2"
                shift 2
                ;;
            --file=*)
                LOCAL_FILE="${1#*=}"
                shift
                ;;
            -r|--repo)
                require_value "$1" "$#"
                REPO="$2"
                shift 2
                ;;
            --repo=*)
                REPO="${1#*=}"
                shift
                ;;
            --install-dir)
                require_value "$1" "$#"
                INSTALL_DIR="$2"
                shift 2
                ;;
            --install-dir=*)
                INSTALL_DIR="${1#*=}"
                shift
                ;;
            --completions)
                require_value "$1" "$#"
                COMPLETIONS_MODE="$2"
                shift 2
                ;;
            --completions=*)
                COMPLETIONS_MODE="${1#*=}"
                shift
                ;;
            --no-completions)
                COMPLETIONS_MODE="none"
                shift
                ;;
            -y|--yes)
                ASSUME_YES=true
                shift
                ;;
            -h|--help)
                set_action help
                shift
                ;;
            --)
                shift
                if (( $# > 0 )); then
                    die "unexpected positional argument: $1"
                fi
                ;;
            *)
                die "unknown argument: $1; run with --help for usage"
                ;;
        esac
    done
}

validate_completions_mode() {
    case "${COMPLETIONS_MODE}" in
        auto|all|bash|zsh|fish|none)
            ;;
        *)
            die "invalid completion mode: ${COMPLETIONS_MODE}; expected auto, all, bash, zsh, fish, or none"
            ;;
    esac
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

initialize_paths() {
    if [[ -z "${INSTALL_DIR}" ]]; then
        [[ -n "${HOME:-}" ]] || die "HOME is not set; use --install-dir"
        INSTALL_DIR="${HOME}/.local/bin"
    fi
    [[ -n "${INSTALL_DIR}" ]] || die "the install directory cannot be empty"
    BINARY="${INSTALL_DIR}/${PROGRAM}"
}

validate_repo() {
    if [[ ! "${REPO}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
        die "invalid GitHub repository: ${REPO}; expected OWNER/REPO"
    fi
}

normalize_version() {
    local version="${1#v}"
    if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        die "invalid release version: $1; expected vX.Y.Z"
    fi
    printf 'v%s\n' "${version}"
}

latest_version() {
    local effective_url
    local tag

    require_command curl
    if ! effective_url="$(curl --fail --silent --show-error --location \
        --output /dev/null --write-out '%{url_effective}' \
        "https://github.com/${REPO}/releases/latest")"; then
        die "failed to resolve the latest release for ${REPO}"
    fi
    effective_url="${effective_url%/}"
    tag="${effective_url##*/}"
    if [[ -z "${tag}" || "${tag}" == "latest" ]]; then
        die "GitHub did not return a latest release tag for ${REPO}"
    fi
    normalize_version "${tag}"
}

resolve_version() {
    if [[ -n "${VERSION}" ]]; then
        VERSION="$(normalize_version "${VERSION}")"
    else
        info "Resolving the latest hsalc release..."
        VERSION="$(latest_version)"
    fi
}

detect_platform() {
    local os
    local arch

    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}:${arch}" in
        Linux:x86_64|Linux:amd64)
            TARGET="x86_64-unknown-linux-gnu"
            ;;
        Linux:aarch64|Linux:arm64)
            TARGET="aarch64-unknown-linux-gnu"
            ;;
        Darwin:x86_64|Darwin:amd64)
            TARGET="x86_64-apple-darwin"
            ;;
        Darwin:arm64|Darwin:aarch64)
            TARGET="aarch64-apple-darwin"
            ;;
        *)
            die "unsupported platform: ${os} ${arch}"
            ;;
    esac
}

make_work_dir() {
    if [[ -z "${WORK_DIR}" ]]; then
        require_command mktemp
        WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hsalc-install.XXXXXX")"
    fi
}

file_sha256() {
    local path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${path}" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${path}" | awk '{print $1}'
    else
        die "checksum verification requires sha256sum or shasum"
    fi
}

download_release() {
    local archive_url
    local checksums_url
    local expected
    local actual

    require_command curl
    require_command awk
    make_work_dir

    ARTIFACT_NAME="hsalc-${VERSION}-${TARGET}.tar.gz"
    DOWNLOADED_FILE="${WORK_DIR}/${ARTIFACT_NAME}"
    archive_url="https://github.com/${REPO}/releases/download/${VERSION}/${ARTIFACT_NAME}"
    checksums_url="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS"

    info "Downloading ${ARTIFACT_NAME}..."
    curl --fail --show-error --location --retry 3 --retry-delay 1 \
        --output "${DOWNLOADED_FILE}" "${archive_url}" \
        || die "failed to download ${archive_url}"
    curl --fail --silent --show-error --location --retry 3 --retry-delay 1 \
        --output "${WORK_DIR}/SHA256SUMS" "${checksums_url}" \
        || die "failed to download release checksums"

    expected="$(awk -v file="${ARTIFACT_NAME}" '$2 == file { print $1 }' \
        "${WORK_DIR}/SHA256SUMS")"
    if [[ ! "${expected}" =~ ^[0-9A-Fa-f]{64}$ ]]; then
        die "SHA256SUMS does not contain a valid digest for ${ARTIFACT_NAME}"
    fi
    actual="$(file_sha256 "${DOWNLOADED_FILE}")"
    actual="$(printf '%s' "${actual}" | tr '[:upper:]' '[:lower:]')"
    expected="$(printf '%s' "${expected}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${actual}" != "${expected}" ]]; then
        die "checksum mismatch for ${ARTIFACT_NAME}"
    fi
    success "Verified ${ARTIFACT_NAME} (${actual})"
}

prepare_binary() {
    local source="$1"
    local entry
    local version_output

    [[ -f "${source}" ]] || die "file not found: ${source}"
    make_work_dir
    PREPARED_BINARY="${WORK_DIR}/hsalc-prepared"

    case "${source}" in
        *.tar.gz|*.tgz)
            require_command tar
            if ! entry="$(tar -tzf "${source}" | awk '
                BEGIN { count = 0 }
                /(^|\/)hsalc$/ { entry = $0; count += 1 }
                END {
                    if (count != 1) exit 1
                    print entry
                }
            ')"; then
                die "archive must contain exactly one hsalc executable"
            fi
            case "/${entry}/" in
                *"/../"*|"//"*)
                    die "archive contains an unsafe executable path"
                    ;;
            esac
            tar -xOzf "${source}" "${entry}" > "${PREPARED_BINARY}" \
                || die "failed to extract hsalc from ${source}"
            ;;
        *)
            cp -- "${source}" "${PREPARED_BINARY}"
            ;;
    esac

    chmod 0755 "${PREPARED_BINARY}"
    if ! version_output="$("${PREPARED_BINARY}" --version 2>&1)"; then
        die "the prepared executable could not run: ${version_output}"
    fi
    if [[ ! "${version_output}" =~ ^hsalc[[:space:]][0-9]+\.[0-9]+\.[0-9]+ ]]; then
        die "the prepared file does not identify itself as hsalc: ${version_output}"
    fi
    info "Prepared ${version_output}"
}

install_binary() {
    local source="$1"

    require_command install
    require_command mv
    if [[ -e "${INSTALL_DIR}" && ! -d "${INSTALL_DIR}" ]]; then
        die "install path exists but is not a directory: ${INSTALL_DIR}"
    fi
    mkdir -p -- "${INSTALL_DIR}"
    STAGED_INSTALL="$(mktemp "${INSTALL_DIR}/.hsalc.XXXXXX")"
    install -m 0755 "${source}" "${STAGED_INSTALL}"
    "${STAGED_INSTALL}" --version >/dev/null
    mv -f -- "${STAGED_INSTALL}" "${BINARY}"
    STAGED_INSTALL=""

    success "Installed $("${BINARY}" --version) at ${BINARY}"
    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*)
            ;;
        *)
            warn "${INSTALL_DIR} is not in PATH"
            warn "add it to your shell configuration before running hsalc"
            ;;
    esac
}

completion_shells() {
    local current_shell="${SHELL:-}"
    case "${COMPLETIONS_MODE}" in
        auto)
            case "${current_shell##*/}" in
                bash|zsh|fish)
                    printf '%s\n' "${current_shell##*/}"
                    ;;
                *)
                    return
                    ;;
            esac
            ;;
        all)
            printf '%s\n' bash zsh fish
            ;;
        bash|zsh|fish)
            printf '%s\n' "${COMPLETIONS_MODE}"
            ;;
        none)
            ;;
    esac
}

completion_path() {
    local shell="$1"
    local data_home="${XDG_DATA_HOME:-${HOME}/.local/share}"
    local config_home="${XDG_CONFIG_HOME:-${HOME}/.config}"
    case "${shell}" in
        bash)
            printf '%s\n' "${data_home}/bash-completion/completions/hsalc"
            ;;
        zsh)
            printf '%s\n' "${data_home}/zsh/site-functions/_hsalc"
            ;;
        fish)
            printf '%s\n' "${config_home}/fish/completions/hsalc.fish"
            ;;
        *)
            die "unsupported completion shell: ${shell}"
            ;;
    esac
}

installer_owns_completion() {
    local path="$1"
    local last_line=""
    if [[ ! -f "${path}" ]]; then
        return 1
    fi
    last_line="$(tail -n 1 "${path}")"
    [[ "${last_line}" == "# Generated by the hsalc installer; local edits are not preserved." ]]
}

install_completion() {
    local shell="$1"
    local path
    local directory

    path="$(completion_path "${shell}")"
    directory="${path%/*}"
    if [[ -e "${path}" ]] && ! installer_owns_completion "${path}"; then
        warn "leaving user-managed completion unchanged: ${path}"
        return
    fi

    mkdir -p -- "${directory}"
    STAGED_COMPLETION="$(mktemp "${directory}/.hsalc-completion.XXXXXX")"
    "${BINARY}" completions "${shell}" > "${STAGED_COMPLETION}"
    printf '\n%s\n' '# Generated by the hsalc installer; local edits are not preserved.' \
        >> "${STAGED_COMPLETION}"
    chmod 0644 "${STAGED_COMPLETION}"
    mv -f -- "${STAGED_COMPLETION}" "${path}"
    STAGED_COMPLETION=""
    success "Installed ${shell} completion at ${path}"

    if [[ "${shell}" == "zsh" ]]; then
        warn "ensure ${directory} appears in fpath before compinit"
    fi
}

install_completions() {
    local shells
    local shell

    if [[ "${COMPLETIONS_MODE}" == "none" ]]; then
        return
    fi
    shells="$(completion_shells)"
    if [[ -z "${shells}" ]]; then
        warn "could not infer a supported shell from SHELL=${SHELL:-unset}"
        warn "run '${BINARY} completions --help' for manual installation"
        return
    fi
    while IFS= read -r shell; do
        install_completion "${shell}"
    done <<< "${shells}"
}

uninstall_completions() {
    local shell
    local path

    if [[ "${COMPLETIONS_MODE}" == "none" ]]; then
        return
    fi
    for shell in bash zsh fish; do
        path="$(completion_path "${shell}")"
        if installer_owns_completion "${path}"; then
            rm -f -- "${path}"
            success "Removed ${shell} completion at ${path}"
        fi
    done
}

installed_version() {
    local output
    if [[ ! -x "${BINARY}" ]]; then
        return 1
    fi
    if ! output="$("${BINARY}" --version 2>/dev/null)"; then
        return 1
    fi
    awk 'NR == 1 { print $2 }' <<< "${output}"
}

confirm_executable_removal() {
    local answer
    if [[ "${ASSUME_YES}" == true ]]; then
        return
    fi
    if [[ ! -r /dev/tty ]]; then
        die "confirmation requires a terminal; pass --yes to remove the executable"
    fi
    printf 'Remove %s and installer-managed completions? Managed state will remain. [y/N] ' \
        "${BINARY}" >/dev/tty
    IFS= read -r answer </dev/tty || true
    case "${answer}" in
        y|Y|yes|YES)
            ;;
        *)
            info "No files were changed."
            exit 0
            ;;
    esac
}

uninstall_binary() {
    if [[ ! -e "${BINARY}" && ! -L "${BINARY}" ]]; then
        info "No hsalc executable was found at ${BINARY}."
        return
    fi

    warn "profiles, configuration, cores, services, and state will not be removed"
    warn "run '${BINARY} setup deinit' first when complete cleanup is intended"
    confirm_executable_removal
    rm -f -- "${BINARY}"
    success "Removed ${BINARY}; managed state was left unchanged."
}

check_version() {
    local current
    local latest

    latest="$(latest_version)"
    if ! current="$(installed_version)"; then
        printf 'Installed: not found at %s\n' "${BINARY}"
        printf 'Latest:    %s\n' "${latest}"
        return
    fi

    printf 'Installed: v%s\n' "${current#v}"
    printf 'Latest:    %s\n' "${latest}"
    if [[ "${current#v}" == "${latest#v}" ]]; then
        success "hsalc is up to date."
    else
        warn "an update is available; run install.sh upgrade"
    fi
}

main() {
    local source

    parse_args "$@"
    validate_completions_mode
    if [[ "${ACTION}" == "help" ]]; then
        show_help
        return
    fi

    initialize_paths
    validate_repo

    case "${ACTION}" in
        install|upgrade)
            if [[ -n "${LOCAL_FILE}" && -n "${VERSION}" ]]; then
                die "--file and --version cannot be used together"
            fi
            if [[ -n "${LOCAL_FILE}" ]]; then
                source="${LOCAL_FILE}"
                info "Using local file ${source}..."
            else
                detect_platform
                resolve_version
                download_release
                source="${DOWNLOADED_FILE}"
            fi
            prepare_binary "${source}"
            install_binary "${PREPARED_BINARY}"
            install_completions
            ;;
        check)
            [[ -z "${LOCAL_FILE}" ]] || die "--file is not valid with check"
            [[ -z "${VERSION}" ]] || die "--version is not valid with check"
            check_version
            ;;
        uninstall)
            [[ -z "${LOCAL_FILE}" ]] || die "--file is not valid with uninstall"
            [[ -z "${VERSION}" ]] || die "--version is not valid with uninstall"
            uninstall_binary
            uninstall_completions
            ;;
        *)
            die "unsupported action: ${ACTION}"
            ;;
    esac
}

main "$@"
