# Fedora COPR builds the source RPM with this ("make_srpm" source type):
#   make -f .copr/Makefile srpm outdir=DIR spec=SPEC
.PHONY: srpm
srpm:
	dnf -y install git rpm-build tar
	git config --global --add safe.directory '*'
	packaging/build-rpm.sh --srpm $(outdir)
