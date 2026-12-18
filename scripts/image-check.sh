#!/usr/bin/env bash
# Runs the production image (deploy/docker/Dockerfile, the default stage) the
# way an operator would, and checks what it promises: only the two binaries, not
# root, and a node that works with a read-only root filesystem and no
# capabilities, stops when asked to, and finds its data again after a restart.
#
#   docker build -f deploy/docker/Dockerfile -t sentinel:release .
#   scripts/image-check.sh sentinel:release [EXPECTED_VERSION]
#
# Needs only Docker. The image has no shell and no curl, so everything goes
# through sentinel-cli, the way it would on a real host. CI runs this on every
# change, and the release workflow runs it before it pushes the image.
set -uo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash: do not rewrite /data/... arguments into Windows paths

IMAGE="${1:?usage: image-check.sh IMAGE [EXPECTED_VERSION]}"
cd "$(dirname "$0")/.."
VERSION="${2:-$(sed -n '/^\[workspace.package\]/,/^\[/ s/^version *= *"\(.*\)"/\1/p' Cargo.toml | tr -d '\r')}"
NAME="sentinel-image-check-$$"
PASSED=0; FAILED=0

check() { # name ok(0|1) [detail]
  if [ "$2" = 0 ]; then PASSED=$((PASSED + 1)); echo "[PASS] $1${3:+  ($3)}"
  else FAILED=$((FAILED + 1)); echo "[FAIL] $1${3:+  ($3)}"; fi
}
cleanup() {
  [ "$FAILED" = 0 ] || { echo "--- node log"; docker logs --tail 40 "$NAME" 2>&1; }
  docker rm -f "$NAME" > /dev/null 2>&1
  docker volume rm "$NAME" > /dev/null 2>&1
}
trap cleanup EXIT

HARDENED=(--read-only --cap-drop ALL --security-opt no-new-privileges)
# A one-off sentinel-cli on the data volume, as the image's own user.
cli() { docker run --rm -i "${HARDENED[@]}" -v "$NAME:/data" --entrypoint sentinel-cli "$IMAGE" "$@"; }
ADMIN=(--node https://127.0.0.1:8443 --cert /data/pki/alice-admin.crt --key /data/pki/alice-admin.key --ca /data/ca/ca.crt)
WRITER=(--node https://127.0.0.1:8443 --cert /data/pki/app-writer.crt --key /data/pki/app-writer.key --ca /data/ca/ca.crt)
in_node() { docker exec -i "$NAME" sentinel-cli "$@"; }
start_node() {
  docker run -d --name "$NAME" "${HARDENED[@]}" -v "$NAME:/data" \
    -e SENTINEL__NODE_ID=1 -e SENTINEL__API_BIND_ADDR=0.0.0.0:8443 \
    -e SENTINEL__STORAGE_PATH=/data/store \
    -e SENTINEL__TLS_CERT_PATH=/data/pki/node1.crt -e SENTINEL__TLS_KEY_PATH=/data/pki/node1.key \
    -e SENTINEL__CA_CERT_PATH=/data/ca/ca.crt -e SENTINEL__CANARY_FILE=/data/vault/canary.bin \
    -e SENTINEL__UNSEAL_THRESHOLD=2 -e SENTINEL__ADMIN_CNS=alice-admin \
    -e SENTINEL__WRITER_CNS=app-writer -e SENTINEL__READER_CNS=app-reader \
    -e SENTINEL__ANOMALY_MIN_BURST=100000 "$IMAGE" > /dev/null
}
wait_for() { local end=$((SECONDS + $1)); shift; until "$@"; do [ $SECONDS -ge $end ] && return 1; sleep 1; done; }
answers() { in_node crl status "${ADMIN[@]}" > /dev/null 2>&1; }
# The shares are read from the volume by docker, never by a shell in the image.
share() { docker cp "$NAME:/data/vault/share-$1.hex" - | tar -xO; }
unseal() { local h; for h in alice bob; do share $h | in_node submit-share "${ADMIN[@]}" --holder $h > /dev/null || return 1; done; }
counts() { in_node rewrap "${ADMIN[@]}" --dry-run 2>&1; }

docker image inspect "$IMAGE" > /dev/null || { echo "no such image, or Docker is not running: $IMAGE"; trap - EXIT; exit 1; }
echo "image $IMAGE, expecting version $VERSION"

# ---------------------------------------------------------------- contents
out=$(docker run --rm "$IMAGE" --version 2>&1)
check "the node reports the expected version" $([ "$out" = "sentinel-node $VERSION" ]; echo $?) "$out"
out=$(docker run --rm --entrypoint sentinel-cli "$IMAGE" --version 2>&1)
check "the CLI reports the expected version" $([ "$out" = "sentinel-cli $VERSION" ]; echo $?) "$out"
user=$(docker image inspect -f '{{.Config.User}}' "$IMAGE")
check "it does not run as root, and says so by number" $([[ "$user" =~ ^[1-9][0-9]*(:[0-9]+)?$ ]]; echo $?) "user $user"
docker create --name "$NAME" "$IMAGE" > /dev/null
files=$(docker export "$NAME" | tar -t); docker rm -f "$NAME" > /dev/null 2>&1
tools=$(grep -E '^(usr/)?(local/)?s?bin/(sh|bash|dash|busybox|curl|wget|apt|apt-get|dpkg|tc|iptables|su|mount|python3?|perl)$' <<< "$files")
# The node itself must be in the listing, or an empty listing would pass.
check "it has no shell, package manager or network tools" \
  $(grep -qx 'usr/local/bin/sentinel-node' <<< "$files" && [ -z "$tools" ]; echo $?) "${tools//$'\n'/ }"

# ---------------------------------------------------------------- a node
docker volume create "$NAME" > /dev/null
cli pki ca --out /data/ca > /dev/null \
  && cli pki issue --ca /data/ca --out /data/pki --cn node1 --kind node --san 127.0.0.1 > /dev/null \
  && cli pki issue --ca /data/ca --out /data/pki --cn alice-admin --kind client > /dev/null \
  && cli pki issue --ca /data/ca --out /data/pki --cn app-writer --kind client > /dev/null \
  && cli init --holder alice --holder bob --holder carol --threshold 2 --out /data/vault --format plain > /dev/null
check "the image provisions a vault on a new volume, as its own user" $?

start_node
wait_for 30 answers
check "a node starts with a read-only root filesystem and no capabilities" $?
unseal; check "two of three shares unseal it" $?
wait_for 20 in_node bench "${WRITER[@]}" --workers 1 --seconds 1 --keys 5 --prefix warm- --phases write > /dev/null 2>&1
out=$(in_node bench "${WRITER[@]}" --workers 2 --seconds 2 --keys 20 --prefix check- 2>&1)
check "it takes writes and serves reads" $?
before=$(counts); ok=$?
check "the stored secrets are counted" $([ $ok = 0 ] && grep -q '[1-9]' <<< "$before"; echo $?) "${before//$'\n'/; }"

# ---------------------------------------------------------------- stop and restart
t0=$SECONDS; docker stop -t 20 "$NAME" > /dev/null; took=$((SECONDS - t0))
code=$(docker inspect -f '{{.State.ExitCode}}' "$NAME")
check "docker stop ends it promptly and cleanly, not by a kill" $([ "$code" = 0 ] && [ "$took" -lt 10 ]; echo $?) "exit code $code after $took s"
check "it logged why it stopped" $(docker logs "$NAME" 2>&1 | grep -q '"stopping".*SIGTERM'; echo $?)
docker rm "$NAME" > /dev/null
start_node
wait_for 30 answers && unseal
check "a new container on the same volume starts and unseals" $?
same() { local now; now=$(counts) && [ "$now" = "$before" ]; }
wait_for 20 same; check "it holds the same secrets" $?
out=$(in_node verify /data/store.audit.jsonl 2>&1)
check "the audit chain verifies across the restart" $? "${out:0:60}"

echo; echo "$((PASSED + FAILED)) checks, $PASSED passed, $FAILED failed"
[ "$FAILED" = 0 ]
