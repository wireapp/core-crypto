#!/usr/bin/env bash
# Report the size of a packaged artifact in the OpenMetrics text format.
#
# Usage: scripts/artifact-size-to-openmetrics.sh ARCHIVE
#
# ARCHIVE is the file we publish: a gzipped tarball (.tgz, .tar.gz), such as an npm
# package, or a zip archive (.zip, .jar, .aar). artifact_size_bytes is the size of the
# archive itself. artifact_file_size_bytes is the uncompressed size of each file in it,
# by its path in the archive.

set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 ARCHIVE" >&2
    exit 2
fi
archive=$1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$archive" in
*.tgz | *.tar.gz) tar -xzf "$archive" -C "$work" ;;
*.zip | *.jar | *.aar) unzip -q "$archive" -d "$work" ;;
*)
    echo "$0: don't know how to unpack $archive" >&2
    exit 2
    ;;
esac

size() { wc -c <"$1" | tr -d ' '; }

echo "# TYPE artifact_size_bytes gauge"
echo "# HELP artifact_size_bytes Size of the packaged artifact as published, in bytes."
echo "artifact_size_bytes $(size "$archive")"

echo "# TYPE artifact_file_size_bytes gauge"
echo "# HELP artifact_file_size_bytes Uncompressed size of a file in the artifact, in bytes."
(cd "$work" && find . -type f | LC_ALL=C sort) | while read -r file; do
    file=${file#./}
    echo "artifact_file_size_bytes{file=\"$file\"} $(size "$work/$file")"
done

echo "# EOF"
