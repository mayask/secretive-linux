#!/bin/sh
# Build release artifacts into dist/: for amd64 and arm64, a static binary,
# a tarball with a per-user installer, and .deb/.rpm packages.
# Usage: packaging/build.sh VERSION   (e.g. 0.2.0, no leading v)
set -eu
VERSION=${1:?usage: packaging/build.sh VERSION}
NFPM=github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist

for ARCH in amd64 arm64; do
	bin=dist/secretive-linux-$ARCH
	CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -buildvcs=true \
		-ldflags "-s -X main.version=$VERSION" -o "$bin" .

	# Tarball: everything needed for `./install.sh` without root.
	stage=$(mktemp -d)/secretive-$VERSION
	mkdir -p "$stage"
	cp "$bin" "$stage/secretive"
	cp gui/secretive-gtk gui/io.github.mayask.Secretive.desktop \
		contrib/secretive-agent.service contrib/io.github.mayask.secretive.policy \
		packaging/install.sh packaging/70-secretive-tpm.rules README.md SECURITY.md LICENSE "$stage/"
	if [ -f CHANGELOG.md ]; then cp CHANGELOG.md "$stage/"; fi
	tar -C "$(dirname "$stage")" --owner=0 --group=0 -czf "dist/secretive-$VERSION-linux-$ARCH.tar.gz" "secretive-$VERSION"
	rm -rf "$(dirname "$stage")"

	# nfpm does not expand variables in source paths.
	mkdir -p build && cp "$bin" build/secretive
	for fmt in deb rpm; do
		ARCH=$ARCH VERSION=$VERSION go run $NFPM package \
			--config packaging/nfpm.yaml --packager $fmt --target dist/
	done
done
rm -rf build

(cd dist && sha256sum -- * > SHA256SUMS)
ls -l dist
