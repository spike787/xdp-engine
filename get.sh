#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Installs the xdp-engine package for this system from the latest GitHub
# release (Fedora 44 and 45, Ubuntu 22.04, 24.04 and 26.04, Debian 12 and
# 13; x86_64):
#
#   curl -fsSL https://github.com/spike787/xdp-engine/releases/latest/download/get.sh | sudo bash
#   ... | sudo bash -s -- --setup          then runs: xdp-engine setup
#   ... | sudo bash -s -- --setup --yes    the same, without its questions
#   ... | sudo bash -s -- --version 2.0.3  a given release
#
# It checks the download against the release's SHA256SUMS, and, when the
# GitHub CLI is installed and signed in, against the signed record of the
# workflow run that built it (gh attestation verify). Anywhere else:
# build from source (README).
set -euo pipefail

REPO=spike787/xdp-engine
API=https://api.github.com/repos/$REPO

say() { printf '%s\n' "$*"; }
die() {
    printf 'get.sh: %s\n' "$*" >&2
    exit 1
}

# The package for this system among a release's file URLs (one per line
# on stdin). Arguments: ID VERSION_ID ARCH, as in /etc/os-release and
# dpkg --print-architecture / uname -m.
# GitHub stores "~" in a file name as ".", so a deb (1.0-1~ubuntu24.04)
# is found by either.
pick_package() {
    local id=$1 version_id=$2 arch=$3
    case $id in
        ubuntu | debian) grep -E "/xdp-engine_[^/]*[~.]${id}${version_id//./\\.}_${arch}\.deb$" | head -n 1 ;;
        fedora) grep -E "/xdp-engine-[0-9][^/]*\.fc${version_id}\.${arch}\.rpm$" | head -n 1 ;;
    esac
}

# The checksum SHA256SUMS (file $2) lists for the file named $1, also when
# the list says "~" where GitHub's name says ".". Empty if not listed.
expected_sum() {
    awk -v n="$1" '{f = $2; sub(/^\*/, "", f); g = f; gsub(/~/, ".", g); if (f == n || g == n) { print $1; exit }}' "$2"
}

# Runs setup so that its questions are answered by a person. Under
# "curl | bash" stdin is this script, so they are asked on the terminal;
# with no terminal either, setup is left for later unless --yes ($1 = 1).
start_setup() {
    if [[ $1 == 1 ]]; then
        xdp-engine setup --yes
    elif [[ -t 0 ]]; then
        xdp-engine setup
    elif (: </dev/tty) 2>/dev/null; then
        xdp-engine setup </dev/tty
    else
        say ""
        say "Installed, but not set up: there is no terminal to ask on."
        say "Next: sudo xdp-engine setup   (or use --setup --yes to accept its plan unasked)"
    fi
}

main() {
    local version="" run_setup=0 yes=0
    while (($#)); do
        case $1 in
            --version) version=${2:?--version needs a version}; shift ;;
            --setup) run_setup=1 ;;
            --yes) yes=1 ;;
            *) die "unknown option $1 (--version X.Y.Z, --setup [--yes])" ;;
        esac
        shift
    done
    [[ $EUID -eq 0 ]] || die "run as root: curl -fsSL ... | sudo bash"
    command -v curl >/dev/null || die "needs curl"
    [[ -r /etc/os-release ]] || die "can't tell which system this is (/etc/os-release)"
    # shellcheck disable=SC1091
    . /etc/os-release
    local arch
    case ${ID:-} in
        ubuntu | debian) arch=$(dpkg --print-architecture) ;;
        fedora) arch=$(uname -m) ;;
        *) die "no package for ${PRETTY_NAME:-this system}; build from source: https://github.com/$REPO#quick-start" ;;
    esac

    local release_url=$API/releases/latest
    [[ -n $version ]] && release_url=$API/releases/tags/v${version#v}
    local urls
    urls=$(curl -fsSL "$release_url" | grep -o '"browser_download_url": *"[^"]*"' | sed 's/.*"\(https[^"]*\)"$/\1/') ||
        die "can't read the release from GitHub ($release_url)"
    local pkg_url sums_url
    pkg_url=$(pick_package "$ID" "${VERSION_ID:-}" "$arch" <<<"$urls")
    sums_url=$(grep '/SHA256SUMS$' <<<"$urls" || true)
    [[ -n $pkg_url ]] || die "the release has no package for $PRETTY_NAME ($arch); build from source: https://github.com/$REPO#quick-start"
    [[ -n $sums_url ]] || die "the release has no SHA256SUMS"

    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    local file=$tmp/${pkg_url##*/}
    say "Downloading ${pkg_url##*/}..."
    curl -fsSL -o "$file" "$pkg_url"
    curl -fsSL -o "$tmp/SHA256SUMS" "$sums_url"
    local want got
    want=$(expected_sum "${pkg_url##*/}" "$tmp/SHA256SUMS")
    [[ -n $want ]] || die "SHA256SUMS doesn't list ${pkg_url##*/}"
    got=$(sha256sum "$file" | awk '{print $1}')
    [[ $got == "$want" ]] || die "the download doesn't match SHA256SUMS"
    say "Checksum OK."
    if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
        gh attestation verify "$file" --repo "$REPO" >/dev/null || die "the download's build record doesn't check out"
        say "Built by this repository's release workflow (gh attestation verify)."
    fi

    case $ID in
        ubuntu | debian) DEBIAN_FRONTEND=noninteractive apt-get install -y "$file" ;;
        fedora) dnf install -y "$file" ;;
    esac
    if [[ $run_setup == 1 ]]; then
        start_setup "$yes"
    else
        say ""
        say "Installed. Next: sudo xdp-engine setup"
    fi
}

if [[ -z ${XE_GET_LIB:-} ]]; then main "$@"; fi
