#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Installs the tools tools/compare.py measures xdp-engine against, that
# distributions don't ship, into /opt/xe-rivals/bin (nothing else on the
# system changes: no services, users or settings; compare.py gives each
# its own settings and removes its firewall table afterwards):
#
#   fail2ban-rs   its latest release binary, checksum checked
#   reaction      built with cargo from its latest v2 tag (framagit.org/ppom/reaction)
#   Inner Warden  its latest release binaries (sensor, agent), checksums checked
#
#   sudo tools/install_rivals.sh [fail2ban-rs] [reaction] [innerwarden]
#   sudo tools/install_rivals.sh --uninstall
#
# fail2ban and CrowdSec come from the distribution (dnf/apt install
# fail2ban crowdsec crowdsec-firewall-bouncer-nftables). Inner Warden
# blocks only when its AI says so: compare.py uses a local Ollama model.
set -euo pipefail

PREFIX=${XE_RIVALS:-/opt/xe-rivals}
BIN=$PREFIX/bin

say() { printf '%s\n' "$*"; }
die() {
    printf 'install_rivals: %s\n' "$*" >&2
    exit 1
}

[[ $EUID -eq 0 ]] || die "run with sudo"
if [[ ${1:-} == --uninstall ]]; then
    rm -rf "$PREFIX"
    say "removed $PREFIX"
    exit 0
fi
for t in curl tar sha256sum; do command -v "$t" >/dev/null || die "needs $t"; done
case $(uname -m) in
    x86_64) arch=x86_64 deb_arch=amd64 ;;
    aarch64) arch=aarch64 deb_arch=arm64 ;;
    *) die "unsupported machine $(uname -m)" ;;
esac
mkdir -p "$BIN"
TMP=$(mktemp -d)
chmod 755 "$TMP"
trap 'rm -rf "$TMP"' EXIT

# latest_tag OWNER/REPO: the newest release's tag, from where GitHub's
# /releases/latest page redirects (no API call, so no API rate limit).
latest_tag() {
    curl -fsSI -o /dev/null -w '%{redirect_url}' "https://github.com/$1/releases/latest" | sed -n 's#.*/releases/tag/##p'
}

# Downloads URL to FILE and checks it against URL.sha256 (its first word).
fetch_checked() {
    local url=$1 file=$2 want got
    curl -fsSL -o "$file" "$url" || die "download failed: $url (curl -sIL $url shows why)"
    want=$(curl -fsSL "$url.sha256" | awk '{print $1}') || die "no checksum at $url.sha256"
    got=$(sha256sum "$file" | awk '{print $1}')
    [[ -n $want && $want == "$got" ]] || die "checksum mismatch for $url"
}

install_fail2ban_rs() {
    local tag ver asset
    tag=$(latest_tag aejimmi/fail2ban-rs)
    [[ -n $tag ]] || die "can't find fail2ban-rs's latest release"
    ver=${tag#v}
    asset="fail2ban-rs-$ver-linux-$deb_arch.tar.gz"
    fetch_checked "https://github.com/aejimmi/fail2ban-rs/releases/download/$tag/$asset" "$TMP/$asset"
    mkdir -p "$TMP/f2brs"
    tar -xzf "$TMP/$asset" -C "$TMP/f2brs"
    install -m 0755 "$(find "$TMP/f2brs" -type f -name fail2ban-rs | head -1)" "$BIN/fail2ban-rs"
    say "fail2ban-rs: $("$BIN/fail2ban-rs" --version)"
}

install_reaction() {
    local repo=https://framagit.org/ppom/reaction tag user=${SUDO_USER:-}
    command -v git >/dev/null || die "reaction needs git"
    tag=$(git ls-remote --tags --refs "$repo" | sed 's#.*refs/tags/##' | grep -E '^v2\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
    [[ -n $tag ]] || die "can't find reaction's v2 tags at $repo"
    # Built as the user who ran sudo, with their Rust toolchain.
    local cargo="" home
    if [[ -n $user ]]; then
        home=$(getent passwd "$user" | cut -d: -f6)
        cargo=$(sudo -u "$user" -H bash -lc 'command -v cargo' 2>/dev/null || true)
        [[ -z $cargo && -x $home/.cargo/bin/cargo ]] && cargo=$home/.cargo/bin/cargo
    fi
    if [[ -n $cargo ]]; then
        install -d -o "$user" "$TMP/reaction"
        sudo -u "$user" -H env PATH="$(dirname "$cargo"):$PATH" \
            "$cargo" install --locked --root "$TMP/reaction" --git "$repo" --tag "$tag" reaction
    elif command -v cargo >/dev/null; then
        cargo install --locked --root "$TMP/reaction" --git "$repo" --tag "$tag" reaction
    else
        say "reaction: skipped, needs cargo (Fedora: sudo dnf install cargo; Ubuntu: sudo apt install cargo)"
        return 0
    fi
    install -m 0755 "$TMP/reaction/bin/reaction" "$BIN/reaction"
    say "reaction: $("$BIN/reaction" --version) ($tag)"
}

install_innerwarden() {
    # Its binaries are published in a repository of their own.
    local repo=InnerWarden/innerwarden-releases tag b
    tag=$(latest_tag "$repo")
    [[ -n $tag ]] || die "can't find Inner Warden's latest release at github.com/$repo"
    for b in innerwarden-sensor innerwarden-agent; do
        fetch_checked "https://github.com/$repo/releases/download/$tag/$b-linux-$arch" "$TMP/$b"
        install -m 0755 "$TMP/$b" "$BIN/$b"
    done
    say "Inner Warden: $tag ($("$BIN/innerwarden-agent" --version 2>/dev/null | head -1))"
    if curl -fsS -m 3 "${OLLAMA_HOST:-http://127.0.0.1:11434}/api/tags" >/dev/null 2>&1; then
        say "  Ollama is running: compare.py will ask its first model (or --ollama-model NAME)"
    else
        say "  Ollama isn't running: compare.py skips Inner Warden until it is (it blocks only on its AI's say-so)"
    fi
}

wanted=("$@")
[[ ${#wanted[@]} -gt 0 ]] || wanted=(fail2ban-rs reaction innerwarden)
for t in "${wanted[@]}"; do
    case $t in
        fail2ban-rs) install_fail2ban_rs ;;
        reaction) install_reaction ;;
        innerwarden) install_innerwarden ;;
        *) die "unknown tool $t (fail2ban-rs, reaction, innerwarden)" ;;
    esac
done
say "installed in $BIN; run: sudo tools/compare.py"
