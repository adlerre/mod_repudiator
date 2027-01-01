#!/bin/bash
# Builds the signed package repositories for DNF and APT from the packages of the releases.
#
#   website/tools/repository.sh <directory with *.rpm and *.deb> <output directory> [URL of the output directory]
#
# Signs with the only secret key in the GnuPG keyring (without a passphrase). Runs on Ubuntu and needs createrepo-c,
# rpm, apt-utils and gpg. The packages of all releases given are kept, so older versions stay installable.
set -euo pipefail
export LC_ALL=C

IN=$(realpath "$1")
mkdir -p "$2"
OUT=$(realpath "$2")
URL=${3:-https://mod-repudiator.de/repo}

KEYS=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "sec" {k = 1} $1 == "fpr" && k {print $10; k = 0}')
[ "$(wc -w <<< "$KEYS")" = 1 ] || { echo "expected exactly one secret key" >&2; exit 1; }
sign() { gpg --batch --yes --local-user "$KEYS" --digest-algo SHA256 "$@"; }
gpg --armor --export "$KEYS" > "$OUT/mod-repudiator.asc"

# DNF: rpm/el8/x86_64, rpm/el9/x86_64, rpm/el10/x86_64
for el in el8 el9 el10; do
  # Releases up to 1.32.1 have no packages for Enterprise Linux 10
  if [ "$el" = el10 ] && [ -z "$(find "$IN" -name "*.el10.*.rpm" -print -quit)" ]; then
    echo "no packages for el10 yet, repository skipped"
    continue
  fi
  dir=$OUT/rpm/$el/x86_64
  mkdir -p "$dir"
  find "$IN" -name "*.$el.x86_64.rpm" ! -name "*-debug*" -exec cp {} "$dir/" \;
  find "$IN" -name "*.$el.noarch.rpm" -exec cp {} "$dir/" \;
  ls "$dir"/*.rpm > /dev/null
  rpmsign --define "__gpg $(command -v gpg)" --define "_gpg_name $KEYS" --addsign "$dir"/*.rpm > /dev/null
  createrepo_c --quiet "$dir"
  sign --armor --detach-sign "$dir/repodata/repomd.xml"
done
cat > "$OUT/mod_repudiator.repo" <<REPO
[mod_repudiator]
name=mod_repudiator for Enterprise Linux \$releasever
baseurl=$URL/rpm/el\$releasever/x86_64/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$URL/mod-repudiator.asc
REPO

# APT: one suite per distribution, the packages of both have the same names
for suite in trixie:debian13 noble:ubuntu24.04; do
  dist=${suite#*:}
  suite=${suite%:*}
  pool=pool/$suite
  meta=dists/$suite
  mkdir -p "$OUT/deb/$pool" "$OUT/deb/$meta/main/binary-amd64"
  find "$IN" -name "*.${dist}_amd64.deb" -exec cp {} "$OUT/deb/$pool/" \;
  cd "$OUT/deb"
  ls "$pool"/*.deb > /dev/null
  apt-ftparchive packages "$pool" > "$meta/main/binary-amd64/Packages"
  gzip -9nk "$meta/main/binary-amd64/Packages"
  apt-ftparchive -o APT::FTPArchive::Release::Origin=mod_repudiator \
    -o APT::FTPArchive::Release::Label=mod_repudiator \
    -o APT::FTPArchive::Release::Suite="$suite" -o APT::FTPArchive::Release::Codename="$suite" \
    -o APT::FTPArchive::Release::Architectures=amd64 -o APT::FTPArchive::Release::Components=main \
    release "$meta" > "$OUT/Release.tmp"
  mv "$OUT/Release.tmp" "$meta/Release"
  sign --clearsign --output "$meta/InRelease" "$meta/Release"
  sign --armor --detach-sign --output "$meta/Release.gpg" "$meta/Release"
  cat > "$OUT/$dist.sources" <<SOURCES
Types: deb
URIs: $URL/deb
Suites: $suite
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/mod-repudiator.asc
SOURCES
done
echo "$(find "$OUT" -name '*.rpm' | wc -l) RPMs and $(find "$OUT" -name '*.deb' | wc -l) DEBs, signed with $KEYS"
