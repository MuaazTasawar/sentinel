#!/usr/bin/env bash
# Multi-container cluster scenarios: three sentinel-node containers, each with
# its own IP address, network stack and data volume, talking over a Docker
# network that this script degrades on purpose (tc netem latency and loss,
# iptables partitions). Runs on Linux and on Windows (Git Bash + Docker Desktop).
#
#   scripts/docker-cluster-test.sh [--no-build] [--keep] [--bench-seconds N]
#
# Scenarios, in order:
#   smoke      the nodes start sealed; unseal; one leader; writes are on every node
#   bench      sentinel-cli bench against the leader, first on the plain network,
#              then with 20 ms of added delay on every node's interface
#   loss       10% packet loss on every node; every acknowledged write survives
#   partition  the leader is cut off from both followers: its writes and its
#              linearizable reads fail, the majority elects a new leader and takes
#              writes; after healing, the old leader follows and the write it could
#              not commit exists nowhere
#   restart    a follower is killed, writes continue, it restarts sealed, is
#              unsealed and catches up
# then every node's audit chain is verified and the logs are checked for panics.
#
# The exit code is 0 only if every check passed. Logs and benchmark numbers go
# to target/docker-cluster-test/. The containers and volumes are removed at the
# end unless --keep is given.

set -uo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash: do not rewrite /pki/... arguments into Windows paths

cd "$(dirname "$0")/.."
COMPOSE=(docker compose -f deploy/docker/compose.yml)
OUT=target/docker-cluster-test
BUILD=1
KEEP=0
BENCH_SECONDS=8
while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) BUILD=0 ;;
    --keep) KEEP=1 ;;
    --bench-seconds) BENCH_SECONDS="$2"; shift ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
  shift
done
mkdir -p "$OUT"
LOG="$OUT/harness.log"
: > "$LOG"

PASSED=0
FAILED=0
FAILURES=()
log() { echo "$*" | tee -a "$LOG"; }
check() { # name ok(0|1) [detail]
  if [ "$2" = 0 ]; then PASSED=$((PASSED + 1)); log "[PASS] $1${3:+  ($3)}"
  else FAILED=$((FAILED + 1)); FAILURES+=("$1${3:+  ($3)}"); log "[FAIL] $1${3:+  ($3)}"; fi
}
section() { log ""; log "=== $1 ==="; }
dc() { "${COMPOSE[@]}" "$@"; }
ip_of() { dc exec -T client getent hosts "node$1" | awk '{print $1}' | head -n1; }

# ---------------------------------------------------------------- talking to a node (from the client container)
# api NODE METHOD PATH [IDENTITY] [BODY] -> prints "<http code>\n<body>"; code 000 = no answer
api() {
  dc exec -T client sh -c '
    curl -sS -o /tmp/body -w "%{http_code}" --max-time "$5" --cacert /pki/ca.crt \
      --cert "/pki/$4.crt" --key "/pki/$4.key" -X "$2" ${6:+--data-binary "$6"} \
      "https://node$1:8443$3" 2>/dev/null || true
    echo; cat /tmp/body 2>/dev/null; rm -f /tmp/body' \
    sh "$1" "$2" "$3" "${4:-alice-admin}" "${TMO:-6}" "${5:-}"
}
code_of() { head -n1 <<< "$1"; }
body_of() { tail -n +2 <<< "$1"; }

role_of() { # node -> Leader/Follower/Candidate or "down"
  local r; r=$(api "$1" GET /cluster/status)
  if [ "$(code_of "$r")" != 200 ]; then echo down; return; fi
  body_of "$r" | grep -o '"role":"[A-Za-z]*"' | cut -d'"' -f4
}
term_of() { api "$1" GET /cluster/status | tail -n +2 | grep -o '"term":[0-9]*' | cut -d: -f2; }

# The leader with the highest term among the given nodes (default all), or 0.
find_leader() {
  local best=0 bestterm=-1 n t
  for n in "${@:-1 2 3}"; do
    for n2 in $n; do
      if [ "$(role_of "$n2")" = Leader ]; then
        t=$(term_of "$n2"); t=${t:-0}
        if [ "$t" -gt "$bestterm" ]; then best=$n2; bestterm=$t; fi
      fi
    done
  done
  echo "$best"
}
wait_for() { # seconds command...
  local deadline=$((SECONDS + $1)); shift
  until "$@"; do [ $SECONDS -ge $deadline ] && return 1; sleep 1; done
}
leader_among() { local l; l=$(find_leader "$@"); [ "$l" != 0 ]; }
ready() { [ "$(code_of "$(api "$1" GET /readyz)")" = 200 ]; }
answers() { [ "$(code_of "$(api "$1" GET /cluster/status)")" != 000 ]; }

unseal() { # node
  local h
  for h in alice bob; do
    dc exec -T client sh -c "sentinel-cli submit-share --node https://node$1:8443 --cert /pki/alice-admin.crt \
      --key /pki/alice-admin.key --ca /pki/ca.crt --holder $h < /pki/vault/share-$h.hex" >> "$LOG" 2>&1 || return 1
  done
  wait_for 15 ready "$1"
}

# bulk_write NODE PREFIX COUNT -> prints the keys that were acknowledged (2xx), one per line
bulk_write() {
  dc exec -T client sh -c '
    i=1
    while [ $i -le "$3" ]; do
      k="$2-$i"
      c=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 --cacert /pki/ca.crt \
        --cert /pki/app-writer.crt --key /pki/app-writer.key -X PUT --data-binary "value-of-$k" \
        "https://node$1:8443/secrets/$k" 2>/dev/null)
      case "$c" in 2??) echo "$k" ;; esac
      i=$((i + 1))
    done' sh "$1" "$2" "$3"
}

# missing_on NODE KEY... -> prints keys that are absent or hold the wrong value on that node
missing_on() {
  local n=$1; shift
  dc exec -T client sh -c '
    n=$1; shift
    for k in "$@"; do
      v=$(curl -sS --max-time 6 --cacert /pki/ca.crt --cert /pki/app-reader.crt --key /pki/app-reader.key \
        "https://node$n:8443/secrets/$k" 2>/dev/null)
      [ "$v" = "value-of-$k" ] || echo "$k"
    done' sh "$n" "$@"
}
all_present_on() { local n=$1; shift; [ -z "$(missing_on "$n" "$@")" ]; }

net() { dc exec -T -u 0 "node$1" sh -c "$2" >> "$LOG" 2>&1; }
netem_all() { local n; for n in 1 2 3; do net $n "tc qdisc replace dev eth0 root netem $1"; done; }
netem_clear() { local n; for n in 1 2 3; do net $n "tc qdisc del dev eth0 root 2>/dev/null || true"; done; }
isolate() { # node: drop everything between it and the other two nodes (the client still reaches it)
  local o ip
  for o in 1 2 3; do
    [ "$o" = "$1" ] && continue
    ip=$(ip_of "$o")
    log "  dropping traffic between node $1 and node $o ($ip)"
    net "$1" "iptables -A INPUT -s $ip -j DROP && iptables -A OUTPUT -d $ip -j DROP"
  done
}
heal() { net "$1" "iptables -F INPUT && iptables -F OUTPUT"; }

# ---------------------------------------------------------------- set-up
cleanup() {
  dc logs --no-color > "$OUT/nodes.log" 2>&1 || true
  if [ "$KEEP" = 0 ]; then dc down -v --remove-orphans > /dev/null 2>&1 || true; fi
}
trap cleanup EXIT

log "Sentinel multi-container cluster test  $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
log "docker $(docker version --format '{{.Server.Version}}' 2>/dev/null), $(docker info --format '{{.NCPU}} CPUs, {{.OperatingSystem}}' 2>/dev/null)"
dc down -v --remove-orphans > /dev/null 2>&1 || true
if [ "$BUILD" = 1 ]; then
  log "building the image (sentinel:local)..."
  docker build -f deploy/docker/Dockerfile --target harness -t sentinel:local . > "$OUT/build.log" 2>&1 \
    || { log "image build failed; see $OUT/build.log"; exit 1; }
fi

section "provisioning"
dc up -d client >> "$LOG" 2>&1 || { log "could not start the client container"; exit 1; }
dc exec -T client sh -ec '
  cd /pki
  sentinel-cli pki ca --out ca > /dev/null
  cp ca/ca.crt ca.crt
  for i in 1 2 3; do
    sentinel-cli pki issue --ca ca --out . --cn node$i --kind node --san node$i > /dev/null
  done
  for cn in alice-admin app-writer app-reader; do
    sentinel-cli pki issue --ca ca --out . --cn $cn --kind client > /dev/null
  done
  sentinel-cli init --holder alice --holder bob --holder carol --threshold 2 --out vault --format plain > /dev/null
  rm -rf ca/ca.key
  chown -R 10001 /pki' >> "$LOG" 2>&1
check "the vault and certificates were provisioned inside Docker" $? "CA key deleted after issuing"

dc up -d node1 node2 node3 >> "$LOG" 2>&1
up=0; for n in 1 2 3; do wait_for 40 answers $n || up=1; done
check "three node containers answer over mTLS on their own IPs" $up

# ---------------------------------------------------------------- smoke
section "smoke"
sealed=0; codes=""
for n in 1 2 3; do c=$(code_of "$(api $n GET /readyz)"); codes="$codes node$n:$c"; [ "$c" = 503 ] || sealed=1; done
check "every node starts sealed (readyz 503)" $sealed "$codes"
ok=0; for n in 1 2 3; do unseal $n || ok=1; done
check "every node unseals with two of three shares" $ok
wait_for 30 leader_among "1 2 3"; check "a leader is elected" $?
L=$(find_leader)
leaders=0; for n in 1 2 3; do [ "$(role_of $n)" = Leader ] && leaders=$((leaders + 1)); done
check "exactly one leader" $([ $leaders = 1 ]; echo $?) "node $L"
mapfile -t acked < <(bulk_write "$L" smoke 20)
check "writes through the leader are acknowledged" $([ ${#acked[@]} = 20 ]; echo $?) "${#acked[@]} of 20"
ok=0; for n in 1 2 3; do wait_for 20 all_present_on $n "${acked[@]}" || ok=1; done
check "every acknowledged write is on all three nodes" $ok
r=$(api $L PUT /secrets/smoke-reader app-reader x)
check "a reader certificate cannot write" $([ "$(code_of "$r")" = 403 ]; echo $?) "http $(code_of "$r")"

# ---------------------------------------------------------------- bench
section "bench"
run_bench() { # label
  L=$(find_leader)
  dc exec -T client sentinel-cli bench --node "https://node$L:8443" --cert /pki/app-writer.crt \
    --key /pki/app-writer.key --ca /pki/ca.crt --workers 8 --seconds "$BENCH_SECONDS" --json \
    > "$OUT/bench-$1.json" 2>> "$LOG"
  local rc=$?
  log "bench ($1, leader node $L): $(cat "$OUT/bench-$1.json" 2>/dev/null)"
  check "bench on the $1 network ran with no failed request" \
    $([ $rc = 0 ] && ! grep -q '"errors":{"' "$OUT/bench-$1.json"; echo $?)
}
run_bench plain
netem_all "delay 20ms 2ms"
log "added 20 ms (+/- 2 ms) of delay on every node's interface: about 40 ms between two nodes"
run_bench delayed
netem_clear

# ---------------------------------------------------------------- loss
section "loss"
netem_all "loss 10%"
log "10% packet loss on every node's interface"
L=$(find_leader); [ "$L" = 0 ] && { wait_for 30 leader_among "1 2 3"; L=$(find_leader); }
mapfile -t acked < <(bulk_write "$L" loss 40)
log "acknowledged under loss: ${#acked[@]} of 40 (leader node $L)"
check "writes are still acknowledged with 10% loss" $([ ${#acked[@]} -gt 0 ]; echo $?) "${#acked[@]} of 40"
netem_clear
ok=0; missing=""
for n in 1 2 3; do wait_for 30 all_present_on $n "${acked[@]}" || { ok=1; missing="$missing node$n:$(missing_on $n "${acked[@]}" | head -3 | tr '\n' ' ')"; }; done
check "every write acknowledged under loss is on all three nodes" $ok "$missing"

# ---------------------------------------------------------------- partition
section "partition"
wait_for 30 leader_among "1 2 3"
OLD=$(find_leader)
OLDTERM=$(term_of "$OLD")
isolate "$OLD"
log "node $OLD (leader, term $OLDTERM) cut off from both followers"
r=$(TMO=12 api "$OLD" PUT /secrets/part-minority app-writer value-of-part-minority)
check "the cut-off leader cannot commit a write" $([ "$(code_of "$r")" != 200 ] && [ "$(code_of "$r")" != 204 ]; echo $?) "http $(code_of "$r")"
r=$(TMO=12 api "$OLD" GET "/secrets/smoke-1?consistent=true" app-reader)
check "the cut-off leader refuses a linearizable read" $([ "$(code_of "$r")" != 200 ]; echo $?) "http $(code_of "$r")"
others=""; for n in 1 2 3; do [ "$n" != "$OLD" ] && others="$others $n"; done
wait_for 30 leader_among "$others"; check "the majority elects a new leader" $?
NEW=$(find_leader "$others")
log "new leader: node $NEW (term $(term_of "$NEW"))"
mapfile -t acked < <(bulk_write "$NEW" part-majority 10)
check "the majority side takes writes" $([ ${#acked[@]} = 10 ]; echo $?) "${#acked[@]} of 10"
heal "$OLD"
log "partition healed"
follows() { [ "$(role_of "$OLD")" != Leader ] || [ "$(find_leader)" != "$OLD" ]; }
wait_for 30 follows; check "the old leader steps down after healing" $? "role $(role_of "$OLD")"
wait_for 30 leader_among "1 2 3"
leaders=0; for n in 1 2 3; do [ "$(role_of $n)" = Leader ] && leaders=$((leaders + 1)); done
check "exactly one leader after healing" $([ $leaders = 1 ]; echo $?)
ok=0; for n in 1 2 3; do wait_for 30 all_present_on $n "${acked[@]}" || ok=1; done
check "the majority's writes reach every node, the old leader included" $ok
ghost=0; for n in 1 2 3; do [ "$(code_of "$(api $n GET /secrets/part-minority app-reader)")" = 404 ] || ghost=1; done
check "the write the cut-off leader could not commit exists on no node" $ghost

# ---------------------------------------------------------------- restart
section "restart"
L=$(find_leader)
F=0; for n in 1 2 3; do [ "$n" != "$L" ] && { F=$n; break; }; done
dc kill "node$F" >> "$LOG" 2>&1
log "node $F (follower) killed"
mapfile -t acked < <(bulk_write "$L" restart 30)
check "two nodes keep taking writes" $([ ${#acked[@]} = 30 ]; echo $?) "${#acked[@]} of 30"
dc start "node$F" >> "$LOG" 2>&1
wait_for 40 answers "$F"; check "the killed node starts again from its volume" $?
check "it comes back sealed" $([ "$(code_of "$(api "$F" GET /readyz)")" = 503 ]; echo $?)
unseal "$F"; check "it can be unsealed" $?
wait_for 40 all_present_on "$F" "${acked[@]}"; check "it catches up on the writes it missed" $?

# ---------------------------------------------------------------- final checks
section "final checks"
for n in 1 2 3; do
  v=$(dc exec -T "node$n" sentinel-cli verify /data/store.audit.jsonl 2>&1); rc=$?
  check "node $n audit hash chain verifies" $rc "$(tail -n1 <<< "$v" | tr -d '\r')"
done
dc logs --no-color node1 node2 node3 > "$OUT/nodes.log" 2>&1
check "no node logged a panic" $(! grep -q 'panicked at' "$OUT/nodes.log"; echo $?)

log ""
log "$((PASSED + FAILED)) checks, $PASSED passed, $FAILED failed"
for f in "${FAILURES[@]}"; do log "  FAILED: $f"; done
log "logs and benchmark numbers: $OUT"
[ "$FAILED" = 0 ] && [ "$PASSED" -gt 0 ]
