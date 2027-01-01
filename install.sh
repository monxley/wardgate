#!/bin/sh
# Install the Wardgate agent-security bundle: wardgate, wardmem, and skill-gate.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/monxley/wardgate/main/install.sh | sh
#   sh install.sh [--dry-run]
#
# Environment:
#   PREFIX              Directory that receives the binaries (default: $HOME/.local/bin)
#   WARDGATE_VERSION    Pin wardgate (default: v0.7.0). Set to "latest" to opt in to the newest release.
#   WARDMEM_VERSION     Pin wardmem (default: v0.6.1). Set to "latest" to opt in to the newest release.
#   SKILL_GATE_REV      Git commit SHA for skill-gate (default: 507e2f84189bcfaa569c7d520ce47eafbfa1855d, tag v0.5.0)
#   WARDGATE_LIBC       Linux libc: gnu (default) or musl
#
# TODO: after monxley publishes the PyPI distribution, add an opt-in exact pin:
#   SKILL_GATE_PYPI=1 pipx install --force 'monxley-skill-gate==0.5.0'
# Do not install an unpinned PyPI name; the distribution is unpublished and could be registered by anyone.
set -eu

DRY_RUN=0
PREFIX_DIR="${PREFIX:-}"
WARDGATE_VERSION="${WARDGATE_VERSION:-v0.7.0}"
WARDMEM_VERSION="${WARDMEM_VERSION:-v0.6.1}"
SKILL_GATE_TAG="v0.5.0"
SKILL_GATE_REV="${SKILL_GATE_REV:-507e2f84189bcfaa569c7d520ce47eafbfa1855d}"
WARDGATE_LIBC="${WARDGATE_LIBC:-gnu}"
WARDGATE_REPO="monxley/wardgate"
WARDMEM_REPO="monxley/wardmem"
SKILL_GATE_GIT="git+https://github.com/monxley/skill-gate"
TMPDIR_INSTALL=""

usage() {
    cat <<'EOF'
Install wardgate, wardmem, and skill-gate without sudo.

Usage: install.sh [--dry-run] [--help]

  --dry-run   Print the plan and exit without downloading or writing files.
  --help      Show this help.

Environment:
  PREFIX              Binary directory (default: $HOME/.local/bin)
  WARDGATE_VERSION    Pin the wardgate release tag (default: v0.7.0; "latest" opts in)
  WARDMEM_VERSION     Pin the wardmem release tag (default: v0.6.1; "latest" opts in)
  SKILL_GATE_REV      skill-gate git commit SHA (default: v0.5.0 commit)
  WARDGATE_LIBC       Linux libc variant: gnu (default) or musl
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --help | -h)
            usage
            exit 0
            ;;
        *)
            echo "install.sh: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "install.sh: required command not found: $1" >&2
        exit 1
    fi
}

https_get() {
    curl -fsSL --proto '=https' --tlsv1.2 --proto-redir '=https' "$@"
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{ print $1 }'
    else
        echo "install.sh: need sha256sum or shasum" >&2
        exit 1
    fi
}

detect_os() {
    case "$(uname -s)" in
        Linux) echo linux ;;
        Darwin) echo macos ;;
        *)
            echo "install.sh: unsupported OS: $(uname -s) (Linux and macOS only; use install.ps1 on Windows)" >&2
            exit 1
            ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64 | amd64) echo x86_64 ;;
        aarch64 | arm64) echo aarch64 ;;
        *)
            echo "install.sh: unsupported architecture: $(uname -m)" >&2
            exit 1
            ;;
    esac
}

normalize_tag() {
    case "$1" in
        "") echo "" ;;
        v*) echo "$1" ;;
        *) echo "v$1" ;;
    esac
}

resolve_latest_tag() {
    _repo="$1"
    _effective="$(https_get -o /dev/null -w '%{url_effective}' "https://github.com/${_repo}/releases/latest")"
    _tag="${_effective##*/}"
    case "$_tag" in
        v[0-9]*) echo "$_tag" ;;
        *)
            echo "install.sh: could not resolve latest release tag for ${_repo} (got ${_effective})" >&2
            exit 1
            ;;
    esac
}

resolve_release_tag() {
    _repo="$1"
    _requested="$2"
    case "$_requested" in
        latest | LATEST) resolve_latest_tag "$_repo" ;;
        *) normalize_tag "$_requested" ;;
    esac
}

pick_asset() {
    _sums="$1"
    shift
    for _cand in "$@"; do
        if awk -v a="$_cand" '{ sub(/\r$/, "", $2) } $2 == a || $2 == ("*" a) { found = 1 } END { exit found ? 0 : 1 }' "$_sums"; then
            echo "$_cand"
            return 0
        fi
    done
    return 1
}

expected_hash() {
    awk -v a="$2" '{ sub(/\r$/, "", $1); sub(/\r$/, "", $2) } $2 == a || $2 == ("*" a) { print $1; exit }' "$1"
}

verify_sha256() {
    _file="$1"
    _sums="$2"
    _asset="$3"
    _expected="$(expected_hash "$_sums" "$_asset")"
    if [ -z "$_expected" ]; then
        echo "install.sh: SHA256SUMS has no entry for ${_asset}" >&2
        exit 1
    fi
    case "$_expected" in
        *[!0123456789abcdefABCDEF]* | "")
            echo "install.sh: SHA256SUMS entry for ${_asset} is not a SHA-256 hex digest" >&2
            exit 1
            ;;
    esac
    if [ "${#_expected}" -ne 64 ]; then
        echo "install.sh: SHA256SUMS entry for ${_asset} is not a SHA-256 hex digest" >&2
        exit 1
    fi
    _actual="$(sha256_file "$_file")"
    if [ "$_actual" != "$_expected" ]; then
        echo "install.sh: SHA-256 mismatch for ${_asset}" >&2
        echo "  expected ${_expected}" >&2
        echo "  actual   ${_actual}" >&2
        exit 1
    fi
}

cleanup() {
    if [ -n "$TMPDIR_INSTALL" ] && [ -d "$TMPDIR_INSTALL" ]; then
        rm -rf "$TMPDIR_INSTALL"
    fi
}

download_verified() {
    _repo="$1"
    _tag="$2"
    _label="$3"
    shift 3
    _base="https://github.com/${_repo}/releases/download/${_tag}"
    _sums="${TMPDIR_INSTALL}/${_label}.SHA256SUMS"
    https_get -o "$_sums" "${_base}/SHA256SUMS"
    if ! _asset="$(pick_asset "$_sums" "$@")"; then
        echo "install.sh: no matching ${_label} asset in ${_tag} SHA256SUMS" >&2
        echo "install.sh: looked for: $*" >&2
        exit 1
    fi
    _file="${TMPDIR_INSTALL}/${_asset}"
    https_get -o "$_file" "${_base}/${_asset}"
    verify_sha256 "$_file" "$_sums" "$_asset"
    echo "verified ${_label} ${_tag} ${_asset}" >&2
    printf '%s\n' "$_file"
}

install_bin() {
    mkdir -p "$PREFIX_DIR"
    _tmp="${PREFIX_DIR}/.${2}.tmp.$$"
    cp "$1" "$_tmp"
    chmod 0755 "$_tmp"
    mv -f "$_tmp" "${PREFIX_DIR}/$2"
}

python3_has_venv() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -c 'import ensurepip, venv' >/dev/null 2>&1
}

skill_gate_venv_dir() {
    if [ -n "${SKILL_GATE_VENV:-}" ]; then
        printf '%s\n' "$SKILL_GATE_VENV"
    elif [ -n "${HOME:-}" ]; then
        printf '%s\n' "${HOME}/.local/share/skill-gate-venv"
    else
        echo "install.sh: HOME is unset; cannot place the skill-gate virtualenv" >&2
        exit 1
    fi
}

# Decide how skill-gate will be installed before any release download.
require_skill_gate_prereqs() {
    if ! command -v git >/dev/null 2>&1; then
        echo "install.sh: git is required to install skill-gate from the pinned commit" >&2
        exit 1
    fi
    if command -v pipx >/dev/null 2>&1; then
        SKILL_GATE_INSTALLER="pipx"
        return 0
    fi
    if python3_has_venv; then
        SKILL_GATE_INSTALLER="venv"
        return 0
    fi
    echo "install.sh: skill-gate needs pipx or python3 with the venv/ensurepip modules" >&2
    echo "install.sh: install pipx, or install python3-venv (Debian/Ubuntu: apt install python3-venv), then re-run" >&2
    echo "install.sh: refusing to download wardgate or wardmem until skill-gate can be installed" >&2
    exit 1
}

install_skill_gate() {
    _spec="${SKILL_GATE_GIT}@${SKILL_GATE_REV}"
    echo "installing skill-gate from ${_spec} (${SKILL_GATE_TAG}) via ${SKILL_GATE_INSTALLER}"
    if [ "$SKILL_GATE_INSTALLER" = "pipx" ]; then
        export PIPX_BIN_DIR="$PREFIX_DIR"
        pipx install --force "$_spec"
        return 0
    fi
    _venv="$(skill_gate_venv_dir)"
    python3 -m venv "$_venv"
    "${_venv}/bin/pip" install --upgrade "$_spec"
    mkdir -p "$PREFIX_DIR"
    ln -sfn "${_venv}/bin/skill-gate" "${PREFIX_DIR}/skill-gate"
}

need_cmd curl
need_cmd uname
need_cmd awk
need_cmd mktemp
need_cmd chmod
need_cmd mkdir
need_cmd cp
need_cmd mv
need_cmd rm

OS="$(detect_os)"
ARCH="$(detect_arch)"

if [ -z "$PREFIX_DIR" ]; then
    if [ -z "${HOME:-}" ]; then
        echo "install.sh: HOME is unset and PREFIX is empty" >&2
        exit 1
    fi
    PREFIX_DIR="${HOME}/.local/bin"
fi

case "$WARDGATE_LIBC" in
    gnu | musl) ;;
    *)
        echo "install.sh: WARDGATE_LIBC must be gnu or musl" >&2
        exit 1
        ;;
esac

case "$SKILL_GATE_REV" in
    *[!0123456789abcdefABCDEF]*)
        echo "install.sh: SKILL_GATE_REV must be a full 40-character commit SHA" >&2
        exit 1
        ;;
esac
if [ "${#SKILL_GATE_REV}" -ne 40 ]; then
    echo "install.sh: SKILL_GATE_REV must be a full 40-character commit SHA" >&2
    exit 1
fi

echo "Bundle install plan"
echo "  os/arch:     ${OS}/${ARCH}"
echo "  prefix:      ${PREFIX_DIR}"
echo "  wardgate:    ${WARDGATE_VERSION} (${WARDGATE_REPO})"
echo "  wardmem:     ${WARDMEM_VERSION} (${WARDMEM_REPO})"
echo "  skill-gate:  ${SKILL_GATE_GIT}@${SKILL_GATE_REV} (${SKILL_GATE_TAG})"
echo "  libc:        ${WARDGATE_LIBC}"

if [ "$DRY_RUN" -eq 1 ]; then
    echo "dry-run: no downloads, no writes"
    exit 0
fi

require_skill_gate_prereqs
echo "  skill-gate installer: ${SKILL_GATE_INSTALLER}"

WARDGATE_TAG="$(resolve_release_tag "$WARDGATE_REPO" "$WARDGATE_VERSION")"
WARDMEM_TAG="$(resolve_release_tag "$WARDMEM_REPO" "$WARDMEM_VERSION")"

TMPDIR_INSTALL="$(mktemp -d "${TMPDIR:-/tmp}/wardgate-install.XXXXXX")"
trap cleanup EXIT
trap 'exit 130' INT TERM

case "${OS}-${ARCH}-${WARDGATE_LIBC}" in
    linux-x86_64-musl)
        set -- wardgate-linux-x86_64-musl
        WG_FILE="$(download_verified "$WARDGATE_REPO" "$WARDGATE_TAG" wardgate "$@")"
        set -- wardmem-linux-x86_64-musl
        WM_FILE="$(download_verified "$WARDMEM_REPO" "$WARDMEM_TAG" wardmem "$@")"
        ;;
    linux-x86_64-gnu)
        set -- wardgate-linux-x86_64
        WG_FILE="$(download_verified "$WARDGATE_REPO" "$WARDGATE_TAG" wardgate "$@")"
        set -- wardmem-linux-x86_64
        WM_FILE="$(download_verified "$WARDMEM_REPO" "$WARDMEM_TAG" wardmem "$@")"
        ;;
    linux-aarch64-gnu | linux-aarch64-musl)
        set -- wardgate-linux-aarch64
        WG_FILE="$(download_verified "$WARDGATE_REPO" "$WARDGATE_TAG" wardgate "$@")"
        set -- wardmem-linux-aarch64
        WM_FILE="$(download_verified "$WARDMEM_REPO" "$WARDMEM_TAG" wardmem "$@")"
        ;;
    macos-aarch64-gnu | macos-aarch64-musl)
        set -- wardgate-macos-aarch64
        WG_FILE="$(download_verified "$WARDGATE_REPO" "$WARDGATE_TAG" wardgate "$@")"
        set -- wardmem-macos-arm64
        WM_FILE="$(download_verified "$WARDMEM_REPO" "$WARDMEM_TAG" wardmem "$@")"
        ;;
    macos-x86_64-gnu | macos-x86_64-musl)
        set -- wardgate-macos-x86_64
        WG_FILE="$(download_verified "$WARDGATE_REPO" "$WARDGATE_TAG" wardgate "$@")"
        set -- wardmem-macos-x86_64
        WM_FILE="$(download_verified "$WARDMEM_REPO" "$WARDMEM_TAG" wardmem "$@")"
        ;;
    *)
        echo "install.sh: no asset mapping for ${OS}/${ARCH}" >&2
        exit 1
        ;;
esac

install_bin "$WG_FILE" wardgate
install_bin "$WM_FILE" wardmem
install_skill_gate

echo
echo "Installed versions"
"${PREFIX_DIR}/wardgate" --version
"${PREFIX_DIR}/wardmem" --version
if [ -x "${PREFIX_DIR}/skill-gate" ]; then
    "${PREFIX_DIR}/skill-gate" --version
elif command -v skill-gate >/dev/null 2>&1; then
    skill-gate --version
else
    echo "install.sh: skill-gate was installed but is not on PATH" >&2
    exit 1
fi

case ":${PATH}:" in
    *":${PREFIX_DIR}:"*) ;;
    *)
        echo
        echo "export PATH=\"${PREFIX_DIR}:\$PATH\""
        ;;
esac
