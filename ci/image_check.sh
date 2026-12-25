#!/bin/sh
# The container image: builds, runs as a non-root user on a read-only root filesystem with no capabilities, answers /health on the
# public port and /ready and /metrics on the admin port only (with its token; the public port answers 404 for both), and refuses to
# start without its one required setting.
# Usage: ci/image_check.sh [image-tag]   (set SKIP_BUILD=1 to test an image that is already built)
set -eu
TAG="${1:-sprintable-relay:check}"
NAME="relay-image-check-$$"
PORT="${IMAGE_CHECK_PORT:-18080}"
APORT="${IMAGE_CHECK_ADMIN_PORT:-19090}"
ATOKEN="image-check-token-0123456789"
mfile=""; tdir=""
cleanup() { docker rm -f "$NAME" "$NAME-tls" >/dev/null 2>&1 || true; [ -z "$mfile" ] || rm -f "$mfile"; [ -z "$tdir" ] || rm -rf "$tdir"; }
# dash does not run an EXIT trap when a signal ends it: turn INT and TERM into a normal exit so cleanup always runs
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mfile="$(mktemp)"
tdir="$(mktemp -d)"
if [ "${SKIP_BUILD:-0}" = 1 ]; then docker image inspect "$TAG" >/dev/null 2>&1 || docker pull "$TAG"; else docker build -t "$TAG" .; fi

user="$(docker image inspect "$TAG" --format '{{.Config.User}}')"
case "$user" in ""|0|root|0:*|root:*) echo "FAIL: image runs as '$user'"; exit 1;; esac

# no required setting -> exit code 2 and a message that names it
set +e; out="$(docker run --rm --read-only --cap-drop ALL "$TAG" 2>&1)"; rc=$?; set -e
[ "$rc" = 2 ] || { echo "FAIL: expected exit 2 without RELAY_PUBLIC_AUTHORITY, got $rc"; exit 1; }
echo "$out" | grep -q 'RELAY_PUBLIC_AUTHORITY' || { echo "FAIL: the message does not name RELAY_PUBLIC_AUTHORITY: $out"; exit 1; }
# the names of before story 5250 are not read: a deploy file that still has one must stop the start and be told the new name
for pair in RELAY_LISTEN:RELAY_LISTEN_ADDR RELAY_AUTHORITY:RELAY_PUBLIC_AUTHORITY; do
  old="${pair%%:*}"; new="${pair##*:}"
  set +e; out="$(docker run --rm --read-only --cap-drop ALL -e RELAY_PUBLIC_AUTHORITY=wss://relay.test -e "$old=x" "$TAG" 2>&1)"; rc=$?; set -e
  [ "$rc" = 2 ] || { echo "FAIL: expected exit 2 with the old name $old, got $rc"; exit 1; }
  echo "$out" | grep -q "$old is not read any more: rename it to $new" || { echo "FAIL: the message does not tell $old -> $new: $out"; exit 1; }
done
# the image listens on 0.0.0.0: without an answer to RELAY_PUBLIC it must not start (it would be a public relay without the public checks)
set +e; out="$(docker run --rm --read-only --cap-drop ALL -e RELAY_PUBLIC_AUTHORITY=wss://relay.test "$TAG" 2>&1)"; rc=$?; set -e
[ "$rc" = 2 ] || { echo "FAIL: expected exit 2 on 0.0.0.0 without RELAY_PUBLIC, got $rc"; exit 1; }
echo "$out" | grep -q 'RELAY_PUBLIC' || { echo "FAIL: the message does not name RELAY_PUBLIC: $out"; exit 1; }

docker run -d --name "$NAME" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --pids-limit 256 \
  -p "127.0.0.1:$PORT:8080" -p "127.0.0.1:$APORT:9090" -e RELAY_PUBLIC_AUTHORITY=wss://relay.test -e RELAY_PUBLIC=0 \
  -e RELAY_ADMIN_ADDR=0.0.0.0:9090 -e RELAY_ADMIN_TOKEN="$ATOKEN" "$TAG" >/dev/null
# 200 counts only when the whole answer arrived: curl must also exit 0 (a cut body is a failure, not a pass)
ready() { code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 -H "Authorization: Bearer $ATOKEN" "http://127.0.0.1:$APORT/ready")" && [ "$code" = 200 ]; }
i=0; until ready; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "FAIL: /ready never answered 200 (last code '${code:-none}')"; docker logs "$NAME" 2>&1 | tail -5; exit 1; }
  sleep 1
done
# the first column of the process list is the user (a uid or a name); an empty or root answer fails
uid="$(docker top "$NAME" | sed -n 2p | awk '{print $1}')"
case "$uid" in ""|0|root) echo "FAIL: cannot show a non-root user for the process (got '$uid')"; exit 1;; esac
# exactly 200 (a redirect is not an answer) and the whole transfer (curl exits 0); then the exact line
mcode="$(curl -s -m 3 -o "$mfile" -w '%{http_code}' -H "Authorization: Bearer $ATOKEN" "http://127.0.0.1:$APORT/metrics")" && [ "$mcode" = 200 ] || { echo "FAIL: admin /metrics did not answer 200 in full (code '${mcode:-none}')"; exit 1; }
grep -qx 'relay_hosts 0' "$mfile" || { echo "FAIL: /metrics has no 'relay_hosts 0' line"; exit 1; }
# the admin address asks for its token, and the PUBLIC port serves /health only: /ready and /metrics are 404 there, with no numbers in the body
acode="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:$APORT/metrics")" || true
[ "$acode" = 401 ] || { echo "FAIL: admin /metrics without the token answered '$acode', not 401"; exit 1; }
hcode="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:$PORT/health")" || true
[ "$hcode" = 200 ] || { echo "FAIL: public /health answered '$hcode', not 200"; exit 1; }
for path in /ready /metrics; do
  pcode="$(curl -s -m 3 -o "$mfile" -w '%{http_code}' "http://127.0.0.1:$PORT$path")" || true
  [ "$pcode" = 404 ] || { echo "FAIL: public $path answered '$pcode', not 404"; exit 1; }
  ! grep -q 'relay_' "$mfile" || { echo "FAIL: public $path leaked metrics"; exit 1; }
done
[ "$(docker inspect "$NAME" --format '{{.HostConfig.ReadonlyRootfs}}')" = true ]
# The production path is TLS in the process (spec section 7): run the same image with a throwaway certificate and talk TLS 1.3 and
# TLS 1.2 to it. This is what proves the shipped binary's TLS on the machine that runs this script.
chmod 755 "$tdir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$tdir/k.pem" -out "$tdir/c.pem" >/dev/null 2>&1
openssl pkcs8 -topk8 -nocrypt -in "$tdir/k.pem" -out "$tdir/key.pem"
mv "$tdir/c.pem" "$tdir/crt.pem"
rm -f "$tdir/k.pem"
chmod 644 "$tdir"/*.pem
TLSPORT="${IMAGE_CHECK_TLS_PORT:-18443}"
docker run -d --name "$NAME-tls" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --pids-limit 256 \
  -p "127.0.0.1:$TLSPORT:8443" -e RELAY_LISTEN_ADDR=0.0.0.0:8443 -e RELAY_PUBLIC_AUTHORITY=wss://localhost:8443 \
  -e RELAY_PUBLIC=1 -e RELAY_REGISTER_POW_BITS=12 -e RELAY_MAX_HOSTS=4000 -e RELAY_ADMIN_TOKEN="$ATOKEN" \
  -e RELAY_TLS_CERT=/tls/crt.pem -e RELAY_TLS_KEY=/tls/key.pem -v "$tdir:/tls:ro" "$TAG" >/dev/null
# `openssl s_client` pins the protocol version exactly (curl builds differ in what they can force); the answer must be the status line 200
# The status of s_client itself is checked, not only the text: a handshake that dies after the first line must not pass.
tls_get() {
  out="$(printf 'GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' "$2" \
    | timeout 8 openssl s_client "-$1" -connect "127.0.0.1:$TLSPORT" -servername localhost -quiet 2>/dev/null)" || return 1
  printf '%s' "$out" | head -n 1 | grep -q "^HTTP/1.1 $3"
}
i=0; until tls_get tls1_2 /health 200; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "FAIL: TLS /health never answered 200"; docker logs "$NAME-tls" 2>&1 | tail -5; exit 1; }
  sleep 1
done
tls_get tls1_3 /health 200 || { echo "FAIL: TLS 1.3 /health did not answer 200"; exit 1; }
tls_get tls1_2 /health 200 || { echo "FAIL: TLS 1.2 /health did not answer 200"; exit 1; }
tls_get tls1_3 /ready 404 || { echo "FAIL: TLS /ready is not 404 on the public port"; exit 1; }
tls_get tls1_3 /metrics 404 || { echo "FAIL: TLS /metrics is not 404 on the public port"; exit 1; }
arch="$(docker image inspect "$TAG" --format '{{.Os}}/{{.Architecture}}')"
size="$(docker image inspect "$TAG" --format '{{.Size}}')"
echo "image ok: user=$user uid=$uid size=$size bytes arch=$arch tls=1.2+1.3"
