#!/bin/sh
# ShieldSwarm CLI installer
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/shieldswarm/cli/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/shieldswarm/cli/main/install.sh | sh -s -- -v v0.1.0 -b /usr/local/bin
#
# Environment variables:
#   SHIELDSWARM_VERSION      Release version to install (default: latest; e.g. v0.1.0 or 0.1.0)
#   SHIELDSWARM_INSTALL_DIR  Destination directory (default: /usr/local/bin if writable, else $HOME/.local/bin)
#   SHIELDSWARM_REPO         GitHub repository in owner/name form (default: shieldswarm/cli)
#   GITHUB_TOKEN             Optional token for GitHub API requests (avoids rate limits / supports private repos)

set -eu

REPO="${SHIELDSWARM_REPO:-shieldswarm/cli}"
BINARY="shieldswarm"
VERSION="${SHIELDSWARM_VERSION:-latest}"
INSTALL_DIR="${SHIELDSWARM_INSTALL_DIR:-}"

usage() {
  cat <<'EOF'
Install the ShieldSwarm CLI from GitHub Releases (with SHA-256 verification).

Usage:
  install.sh [-v <version>] [-b <dir>] [-h]

Options:
  -v, --version <version>  Version to install (default: latest, e.g. v0.1.0)
  -b, --bin-dir <dir>      Install directory (default: /usr/local/bin if writable, else ~/.local/bin)
  -h, --help               Show this help message

Environment variables:
  SHIELDSWARM_VERSION      Same as -v
  SHIELDSWARM_INSTALL_DIR  Same as -b
  SHIELDSWARM_REPO         GitHub repository (default: shieldswarm/cli)
  GITHUB_TOKEN             Optional GitHub token for API calls
EOF
}

log() {
  printf '%s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -v|--version)
        [ "$#" -ge 2 ] || err "missing value for $1"
        VERSION="$2"
        shift 2
        ;;
      -b|--bin-dir)
        [ "$#" -ge 2 ] || err "missing value for $1"
        INSTALL_DIR="$2"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        err "unknown argument: $1 (run with --help for usage)"
        ;;
    esac
  done
}

detect_os() {
  os="$(uname -s)"
  case "$os" in
    Linux)  printf '%s' "linux" ;;
    Darwin) printf '%s' "darwin" ;;
    MINGW*|MSYS*|CYGWIN*)
      err "Windows is not supported by install.sh; download the .zip archive from https://github.com/${REPO}/releases"
      ;;
    *)
      err "unsupported operating system: ${os}"
      ;;
  esac
}

detect_arch() {
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64)  printf '%s' "amd64" ;;
    arm64|aarch64) printf '%s' "arm64" ;;
    *)
      err "unsupported architecture: ${arch}"
      ;;
  esac
}

default_install_dir() {
  if [ -n "${INSTALL_DIR}" ]; then
    printf '%s' "${INSTALL_DIR}"
    return
  fi

  if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    printf '%s' "/usr/local/bin"
  else
    [ -n "${HOME:-}" ] || err "HOME is not set; specify an install directory with -b"
    printf '%s' "${HOME}/.local/bin"
  fi
}

resolve_tag() {
  if [ "${VERSION}" != "latest" ]; then
    case "${VERSION}" in
      v*) printf '%s' "${VERSION}" ;;
      *)  printf 'v%s' "${VERSION}" ;;
    esac
    return
  fi

  # Prefer GitHub API when authenticated (works for private repos and avoids low anonymous limits).
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    tag="$(
      curl -fsSL \
        -H "Accept: application/vnd.github+json" \
        -H "Authorization: Bearer ${GITHUB_TOKEN}" \
        "${api_url}" \
        | tr ',' '\n' \
        | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
        | head -n 1
    )"
    [ -n "${tag}" ] || err "failed to resolve latest release from ${api_url}"
    printf '%s' "${tag}"
    return
  fi

  # For unauthenticated public installs, follow the /releases/latest redirect to avoid API rate limits.
  effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)"
  tag="${effective_url##*/}"
  case "${tag}" in
    v[0-9]*)
      printf '%s' "${tag}"
      return
      ;;
  esac

  # Fallback to the GitHub API if redirect inspection didn't yield a version tag.
  api_url="https://api.github.com/repos/${REPO}/releases/latest"
  tag="$(
    curl -fsSL -H "Accept: application/vnd.github+json" "${api_url}" \
      | tr ',' '\n' \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
      | head -n 1
  )"
  [ -n "${tag}" ] || err "failed to resolve latest release for ${REPO}"
  printf '%s' "${tag}"
}

download_release_asset() {
  tag="$1"
  asset_name="$2"
  dest="$3"

  if [ -n "${GITHUB_TOKEN:-}" ]; then
    # Use the release API so private repositories work seamlessly with GITHUB_TOKEN.
    release_json="${TMPDIR_INSTALL}/release.json"
    if [ ! -f "${release_json}" ]; then
      curl -fsSL \
        -H "Accept: application/vnd.github+json" \
        -H "Authorization: Bearer ${GITHUB_TOKEN}" \
        "https://api.github.com/repos/${REPO}/releases/tags/${tag}" \
        -o "${release_json}"
    fi

    asset_api_url="$(
      tr ',' '\n' < "${release_json}" | awk -v target="${asset_name}" '
        /"url":[[:space:]]*"https:\/\/api\.github\.com\/repos\/[^"]*\/releases\/assets\/[0-9]+"/ {
          u = $0
          sub(/.*"url":[[:space:]]*"/, "", u)
          sub(/".*/, "", u)
        }
        /"name":[[:space:]]*"/ {
          n = $0
          sub(/.*"name":[[:space:]]*"/, "", n)
          sub(/".*/, "", n)
          if (n == target && u != "") {
            print u
            exit
          }
        }
      '
    )"
    [ -n "${asset_api_url}" ] || err "asset '${asset_name}' not found in release ${tag}"

    curl -fsSL \
      -H "Accept: application/octet-stream" \
      -H "Authorization: Bearer ${GITHUB_TOKEN}" \
      "${asset_api_url}" \
      -o "${dest}"
    return
  fi

  curl -fsSL \
    "https://github.com/${REPO}/releases/download/${tag}/${asset_name}" \
    -o "${dest}"
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "${file}" | awk '{print $NF}'
  else
    err "no SHA-256 tool found (need sha256sum, shasum, or openssl)"
  fi
}

verify_checksum() {
  archive_path="$1"
  archive_name="$2"
  checksums_path="$3"

  expected="$(
    awk -v name="${archive_name}" '
      $2 == name || $2 == ("*" name) { print $1; exit }
    ' "${checksums_path}"
  )"
  [ -n "${expected}" ] || err "checksum entry for ${archive_name} not found in checksums.txt"

  actual="$(sha256_file "${archive_path}")"
  if [ "${actual}" != "${expected}" ]; then
    err "SHA-256 mismatch for ${archive_name} (expected ${expected}, got ${actual})"
  fi
}

main() {
  parse_args "$@"

  need_cmd curl
  need_cmd tar

  os="$(detect_os)"
  arch="$(detect_arch)"
  install_dir="$(default_install_dir)"
  tag="$(resolve_tag)"
  ver="${tag#v}"
  archive="${BINARY}_${ver}_${os}_${arch}.tar.gz"

  TMPDIR_INSTALL="$(mktemp -d)"
  trap 'rm -rf "${TMPDIR_INSTALL}"' EXIT INT TERM

  log "Downloading ${BINARY} ${tag} (${os}/${arch})..."
  download_release_asset "${tag}" "${archive}" "${TMPDIR_INSTALL}/${archive}"
  download_release_asset "${tag}" "checksums.txt" "${TMPDIR_INSTALL}/checksums.txt"

  log "Verifying SHA-256 checksum..."
  verify_checksum "${TMPDIR_INSTALL}/${archive}" "${archive}" "${TMPDIR_INSTALL}/checksums.txt"

  tar -xzf "${TMPDIR_INSTALL}/${archive}" -C "${TMPDIR_INSTALL}" "${BINARY}"
  [ -f "${TMPDIR_INSTALL}/${BINARY}" ] || err "binary '${BINARY}' not found in archive"

  mkdir -p "${install_dir}" || err "failed to create ${install_dir} (try -b ~/.local/bin or run with sudo)"
  [ -w "${install_dir}" ] || err "directory ${install_dir} is not writable (try -b ~/.local/bin or run with sudo)"

  chmod 0755 "${TMPDIR_INSTALL}/${BINARY}"
  mv -f "${TMPDIR_INSTALL}/${BINARY}" "${install_dir}/${BINARY}"

  log "Installed ${BINARY} ${tag} to ${install_dir}/${BINARY}"

  case ":${PATH:-}:" in
    *":${install_dir}:"*) ;;
    *)
      log ""
      log "Note: ${install_dir} is not in your PATH. Add it to your shell profile:"
      log "  export PATH=\"${install_dir}:\$PATH\""
      ;;
  esac
}

main "$@"
