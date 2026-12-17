#!/bin/bash
# SPDX-License-Identifier: MIT
#
# get.sh picks the right package for each system from a release's files.
#   tests/get_test.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export XE_GET_LIB=1
# shellcheck source=get.sh
source get.sh

base=https://github.com/spike787/xdp-engine/releases/download/v1.9.0
files=$(printf '%s\n' \
    "$base/SHA256SUMS" "$base/get.sh" \
    "$base/xdp-engine_1.9.0-1~ubuntu22.04_amd64.deb" "$base/xdp-engine_1.9.0-1~ubuntu24.04_amd64.deb" \
    "$base/xdp-engine_1.9.0-1~debian12_amd64.deb" "$base/xdp-engine_1.9.0-1~debian13_amd64.deb" \
    "$base/xdp-engine-1.9.0-1.fc44.src.rpm" "$base/xdp-engine-1.9.0-1.fc44.x86_64.rpm" \
    "$base/xdp-engine-1.9.0-1.fc45.x86_64.rpm")

failures=0
check() {
    local want=$1 got
    got=$(pick_package "$2" "$3" "$4" <<<"$files" || true)
    if [[ $got == "$want" ]]; then echo "PASS: $2 $3 $4"; else
        echo "FAIL: $2 $3 $4: want '$want', got '$got'"
        failures=$((failures + 1))
    fi
}
check "$base/xdp-engine_1.9.0-1~ubuntu24.04_amd64.deb" ubuntu 24.04 amd64
check "$base/xdp-engine_1.9.0-1~ubuntu22.04_amd64.deb" ubuntu 22.04 amd64
check "$base/xdp-engine_1.9.0-1~debian12_amd64.deb" debian 12 amd64
check "$base/xdp-engine-1.9.0-1.fc45.x86_64.rpm" fedora 45 x86_64
check "$base/xdp-engine-1.9.0-1.fc44.x86_64.rpm" fedora 44 x86_64
check "" ubuntu 24.04 arm64
check "" ubuntu 2404 amd64
check "" fedora 43 x86_64
check "" debian 1 amd64
((failures == 0)) && echo "all get.sh checks passed" || exit 1
