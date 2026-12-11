#!/bin/sh
# The container image: builds, runs as a non-root user on a read-only root filesystem with no capabilities, answers /ready and
# /metrics, and refuses to start without its one required setting.
# Usage: ci/image_check.sh [image-tag]   (set SKIP_BUILD=1 to test an image that is already built)
set -eu
TAG="${1:-sprintable-relay:check}"
NAME="relay-image-check-$$"
PORT="${IMAGE_CHECK_PORT:-18080}"
mfile="$(mktemp)"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -f "$mfile"; }
trap cleanup EXIT
if [ "${SKIP_BUILD:-0}" = 1 ]; then docker image inspect "$TAG" >/dev/null 2>&1 || docker pull "$TAG"; else docker build -t "$TAG" .; fi

user="$(docker image inspect "$TAG" --format '{{.Config.User}}')"
case "$user" in ""|0|root|0:*|root:*) echo "FAIL: image runs as '$user'"; exit 1;; esac

# no required setting -> exit code 2 and a message that names it
set +e; out="$(docker run --rm --read-only --cap-drop ALL "$TAG" 2>&1)"; rc=$?; set -e
[ "$rc" = 2 ] || { echo "FAIL: expected exit 2 without RELAY_AUTHORITY, got $rc"; exit 1; }
echo "$out" | grep -q 'RELAY_AUTHORITY' || { echo "FAIL: the message does not name RELAY_AUTHORITY: $out"; exit 1; }

docker run -d --name "$NAME" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --pids-limit 256 \
  -p "127.0.0.1:$PORT:8080" -e RELAY_AUTHORITY=wss://relay.test "$TAG" >/dev/null
# 200 counts only when the whole answer arrived: curl must also exit 0 (a cut body is a failure, not a pass)
ready() { code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:$PORT/ready")" && [ "$code" = 200 ]; }
i=0; until ready; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "FAIL: /ready never answered 200 (last code '${code:-none}')"; docker logs "$NAME" 2>&1 | tail -5; exit 1; }
  sleep 1
done
# the first column of the process list is the user (a uid or a name); an empty or root answer fails
uid="$(docker top "$NAME" | sed -n 2p | awk '{print $1}')"
case "$uid" in ""|0|root) echo "FAIL: cannot show a non-root user for the process (got '$uid')"; exit 1;; esac
# exactly 200 (a redirect is not an answer) and the whole transfer (curl exits 0); then the exact line
mcode="$(curl -s -m 3 -o "$mfile" -w '%{http_code}' "http://127.0.0.1:$PORT/metrics")" && [ "$mcode" = 200 ] || { echo "FAIL: /metrics did not answer 200 in full (code '${mcode:-none}')"; exit 1; }
grep -qx 'relay_hosts 0' "$mfile" || { echo "FAIL: /metrics has no 'relay_hosts 0' line"; exit 1; }
[ "$(docker inspect "$NAME" --format '{{.HostConfig.ReadonlyRootfs}}')" = true ]
size="$(docker image inspect "$TAG" --format '{{.Size}}')"
echo "image ok: user=$user uid=$uid size=$size bytes"
