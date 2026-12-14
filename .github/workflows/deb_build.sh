#!/bin/sh
# Builds the Debian packages (libapache2-mod-repudiator, repudiator-statd, repudiator-tokend) inside a Debian/Ubuntu
# container.
#
#   deb_build.sh <source dir> <version>
#
# The source dir is the staged tree of the RPM build (repository, generated templates, dist/dashboard, dist/tokend); the
# packages are written next to it. The Debian revision carries the distribution (1.29.0-1~debian13,
# 1.29.0-1~ubuntu24.04), so the packages of the distributions can be told apart.
set -eu

SRC=$1
VERSION=$2

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -qy --no-install-recommends build-essential devscripts equivs

# /etc/os-release sets VERSION as well: read it in a subshell
DIST=$(. /etc/os-release && echo "${ID}${VERSION_ID}")
CODENAME=$(. /etc/os-release && echo "${VERSION_CODENAME}")

cd "$SRC"
rm -rf debian && cp -r packaging/debian debian
cat > debian/changelog <<CHANGELOG
mod-repudiator (${VERSION}-1~${DIST}) ${CODENAME}; urgency=medium

  * Release ${VERSION}, see CHANGELOG.md.

 -- René Adler <rene.adler@uni-jena.de>  $(date -R)
CHANGELOG

mk-build-deps -i -r -t "apt-get -qy --no-install-recommends" debian/control
dpkg-buildpackage -b -us -uc
