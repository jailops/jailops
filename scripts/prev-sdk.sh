#!/bin/sh
# Writes the baseline of the previous-client test: the client library (sdk/ and sdk/api/, without tests and without the
# fake) of a release, as a module of its own under internal/server/testdata/prevsdk. The test builds a small program
# with that old library and runs it against the current server (internal/server TestPreviousSDKWorksAgainstTheServer),
# and TestSDKGoAPIOnlyGrows holds sdk/ to its Go API: a change the client of the last release cannot follow fails there.
#
#   sh scripts/prev-sdk.sh                 the sdk of the newest release tag (what `just freeze` runs). A baseline that
#                                          --working-tree made after that tag is kept until the next release is tagged.
#   sh scripts/prev-sdk.sh vX.Y.Z          the sdk of that tag
#   sh scripts/prev-sdk.sh --working-tree  the sdk of the working tree: a break of the client that is meant, before 1.0
#                                          (`just freeze sdk`). The next release tag replaces it.
set -eu
cd "$(dirname "$0")/.."
dest=internal/server/testdata/prevsdk
# the newest release, as TestEveryReleaseHasAFixture lists the releases
newest=$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' | sort -V | tail -1)
case ${1:-} in
--working-tree)
	[ -n "$newest" ] || { echo "prev-sdk: no release tag (git fetch --tags)" >&2; exit 1; }
	ref="" what="the working tree after $newest"
	;;
"")
	[ -n "$newest" ] || { echo "prev-sdk: no release tag (git fetch --tags)" >&2; exit 1; }
	if head -1 "$dest/README" 2>/dev/null | grep -qF "The client library of the working tree after $newest "; then
		echo "baseline: kept, a meant break after $newest (the next release tag replaces it)"
		exit 0
	fi
	ref=$newest what=$newest
	;;
v*) ref=$1 what=$1 ;;
*) echo "usage: sh scripts/prev-sdk.sh [vX.Y.Z | --working-tree]" >&2; exit 2 ;;
esac
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
if [ -n "$ref" ]; then
	git archive "$ref" sdk | tar -x -C "$src"
else
	mkdir "$src/sdk" && cp -R sdk/. "$src/sdk/"
fi
rm -rf "$dest"
mkdir -p "$dest/api"
for f in "$src"/sdk/*.go; do
	case $f in *_test.go) continue ;; esac
	cp "$f" "$dest/"
done
for f in "$src"/sdk/api/*.go; do
	case $f in *_test.go) continue ;; esac
	cp "$f" "$dest/api/"
done
cp "$src/sdk/go.mod" "$dest/go.mod"
cat > "$dest/README" <<README
The client library of $what (sdk and sdk/api without tests). Made by scripts/prev-sdk.sh; do not edit.
internal/server prevsdk_test.go builds a program with it (../prevsdk_driver) and runs it against the current server.
README
echo "baseline: $(ls "$dest"/*.go "$dest"/api/*.go | wc -l) files from $what"
