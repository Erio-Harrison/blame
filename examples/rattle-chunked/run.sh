#!/usr/bin/env bash
# Build the decoder (BUILD and RATTLE_HOME as build.sh reads them) and give it
# two bodies: an honest one, and the one of hyper's test for CVE-2021-32714,
# whose chunk says it is 0xf0000000000000003 bytes long, followed by a request.
#
#   BUILD=rustc examples/rattle-chunked/run.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$here/build.sh" "$work/chunked" || exit 1
printf '3\r\nabc\r\n0\r\n\r\n' > "$work/honest"
printf 'f0000000000000003\r\nabc\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: x\r\n\r\n' > "$work/overflow"
for input in honest overflow; do
    echo "== $input"
    (cd "$work" && ./chunked "$input")
    echo "exit $?"
done
