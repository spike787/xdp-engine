#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Builds the deb package from this source tree, on Debian or Ubuntu, into
# build/packages/. Needs dpkg-dev, debhelper and the Build-Depends in
# packaging/debian/control (apt-get build-dep can't read them from here:
# packaging/build-deb.sh --deps installs them).
# The version carries the distribution (1.9.0-1~ubuntu24.04), since each
# is linked against its own libraries.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} == --deps ]]; then
    # shellcheck disable=SC2046 # one word per package
    apt-get install -y --no-install-recommends build-essential dpkg-dev debhelper git ca-certificates \
        $(sed -n '/^Build-Depends:/,/^[A-Z]/p' packaging/debian/control | grep -v '^Standards' |
            sed 's/Build-Depends://; s/([^)]*)//g; s/,/ /g')
    exit 0
fi
. /etc/os-release
version=$(cat VERSION)
full=$version-1~$ID$VERSION_ID
src=build/deb/xdp-engine-$version
rm -rf build/deb
mkdir -p "$src" build/packages
# Tracked files, with the libbpf submodule (used where the system's
# libbpf is older than 1.0).
git ls-files -z --recurse-submodules | tar --null -T - -cf - | tar -xf - -C "$src"
cp -r packaging/debian "$src/debian"
cat >"$src/debian/changelog" <<CHANGELOG
xdp-engine ($full) unstable; urgency=medium

  * Built from the source at version $version for $PRETTY_NAME.

 -- spike787 <spike787@users.noreply.github.com>  $(LC_ALL=C date -R)
CHANGELOG
(cd "$src" && dpkg-buildpackage -b -us -uc)
# Not the -dbgsym package Debian 13 builds beside it.
cp build/deb/xdp-engine_*.deb build/packages/
command ls -1 build/packages/*.deb
