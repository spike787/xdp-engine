#!/usr/bin/env bash
# Runs inside a test VM booted with another kernel (the CI "kernels" job,
# through virtme-ng): can that kernel run the XDP program?
#
#   tools/kernel_check.sh ok        bouncer-xdp check passes and every
#                                   program test (BPF_PROG_TEST_RUN) passes
#   tools/kernel_check.sh refused   bouncer-xdp check refuses, and says why
#                                   and what to use instead
set -euo pipefail
expect=${1:?usage: tools/kernel_check.sh ok|refused}
cd "$(dirname "$0")/.."
echo "kernel: $(uname -r)"
if [[ $expect == ok ]]; then
    build/bouncer-xdp check
    build/xdp-prog-test
else
    if out=$(build/bouncer-xdp check 2>&1); then
        echo "$out"
        echo "expected this kernel to be refused" >&2
        exit 1
    fi
    echo "$out"
    grep -q "Linux 5.12" <<<"$out"
    grep -q "bouncer-nft" <<<"$out"
fi
echo "kernel_check: passed ($expect)"
