#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Builds the RPM (and source RPM) from this source tree, on Fedora or a
# relative, into build/packages/. Needs rpm-build and the build
# dependencies: sudo dnf builddep packaging/rpm/xdp-engine.spec (after a
# first run writes it), or see BuildRequires in the .spec.in.
#   packaging/build-rpm.sh            binary and source RPM
#   packaging/build-rpm.sh --deps     install the build dependencies (dnf)
#   packaging/build-rpm.sh --srpm D   only the source RPM, into D (COPR)
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(cat VERSION)
top=$PWD/build/rpm
rm -rf "$top"
mkdir -p "$top"/{SOURCES,SPECS,SRPMS,RPMS,BUILD} build/packages
sed -e "s/@VERSION@/$version/g" -e "s/@DATE@/$(LC_ALL=C date '+%a %b %d %Y')/" \
    packaging/rpm/xdp-engine.spec.in >"$top/SPECS/xdp-engine.spec"
cp "$top/SPECS/xdp-engine.spec" packaging/rpm/xdp-engine.spec
if [[ ${1:-} == --deps ]]; then
    dnf -y builddep "$top/SPECS/xdp-engine.spec"
    exit 0
fi
# The tracked files only (Fedora's libbpf is new enough, so the libbpf
# submodule isn't needed).
git ls-files -z | tar --null -T - --transform "s,^,xdp-engine-$version/," -czf "$top/SOURCES/xdp-engine-$version.tar.gz"
if [[ ${1:-} == --srpm ]]; then
    rpmbuild -bs --define "_topdir $top" "$top/SPECS/xdp-engine.spec"
    cp "$top"/SRPMS/*.src.rpm "${2:?--srpm needs a folder}/"
    exit 0
fi
rpmbuild -ba --define "_topdir $top" "$top/SPECS/xdp-engine.spec"
find "$top/RPMS" "$top/SRPMS" -name '*.rpm' ! -name '*debug*' -exec cp {} build/packages/ \;
command ls -1 build/packages/*.rpm
