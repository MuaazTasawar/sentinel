#!/usr/bin/env bash
# Sentinel on three EC2 instances, one per availability zone, with auto-unseal
# through real AWS KMS (docs/testing.md 11.11; the infrastructure is
# deploy/aws/). Runs on Linux, macOS, or Windows in Git Bash.
#
#   bash scripts/aws-cluster-test.sh up          create everything (terraform apply; asks first)
#   bash scripts/aws-cluster-test.sh setup       certificates, vault, node configuration; start the nodes
#                                                (again: wipes and rebuilds the vault)
#   bash scripts/aws-cluster-test.sh run         the scenarios below; exit code 0 only if every check
#                                                passed; SCENARIOS="seal lostlog" runs only those
#   bash scripts/aws-cluster-test.sh logs        fetch every node's journal and audit log
#   bash scripts/aws-cluster-test.sh cloudtrail  the KMS calls CloudTrail recorded for the key (it lags by minutes)
#   bash scripts/aws-cluster-test.sh down        destroy everything (terraform destroy; asks first)
#
# Needs: terraform, the AWS CLI with credentials for the account, ssh, python,
# gh (to check the release's signature), and a sentinel-cli built from the same
# commit as the release (cargo build -p sentinel-cli; or set SENTINEL_CLI).
#
# Where things are. Everything is written to target/aws-cluster-test/: the SSH
# key, the PKI, the vault's unseal shares (plain format: test only), the
# harness log, benchmark numbers, fetched logs. The shares and the admin
# certificate never leave this machine: admin work (unseal, arming, audit)
# runs here with sentinel-cli over the nodes' public addresses. Reads and
# writes of secrets run on node 1 with curl, with the application
# certificates, as on an application host; node 1 reaches the others over the
# VPC. The nodes get AWS credentials only from their instance role (IMDSv2).
#
# Scenarios (run):
#   release     every node runs the release; its archive is the one whose
#               signature gh verified here
#   smoke       the nodes start sealed; unsealed with shares; one leader; writes
#               reach every node across the zones
#   replicas    every node holds copies of the other two nodes' audit logs
#   kms         arm auto-unseal; a follower killed with SIGKILL comes back and
#               unseals itself through KMS
#   reboot      all three instances rebooted at once come back unsealed, with
#               a leader and every secret
#   seal        a cluster-wide seal disarms it: a restarted node stays sealed
#               until the shares are used and it is armed again
#   disabled    with the KMS key disabled a restarted node stays sealed and
#               reports it; enabled again, it unseals itself
#   cutoff      a node cut off from both others by its firewall and restarted
#               does not unseal itself (it cannot confirm it has caught up);
#               reconnected, it does
#   lostlog     a node's audit log is deleted; it is put back from another
#               node's copy, fetched from another host, and checks out
#   partition   the leader is cut off: the other two elect a leader and take
#               writes; reconnected, the old leader catches up
#   bench       sentinel-cli bench on node 1 against the leader across zones
#   large       a 1 MiB secret; a follower catches up on 80 values of 100 kB
#   replace     node 3's instance is destroyed and made anew: removed, added
#               back empty at its new address, caught up by a snapshot
# then every node's audit chain is verified, no node panicked, and every log is
# checked against the checkpoints taken during the run (audit merge).

set -uo pipefail
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/.." || exit 2
TF=(terraform -chdir=deploy/aws)
OUT=target/aws-cluster-test
PKI=$OUT/pki
VAULT=$OUT/vault
KEY=$OUT/id_ed25519
mkdir -p "$OUT"
LOG="$OUT/harness.log"

CLI=${SENTINEL_CLI:-}
if [ -z "$CLI" ]; then
  for c in target/release/sentinel-cli target/release/sentinel-cli.exe target/debug/sentinel-cli target/debug/sentinel-cli.exe; do
    if [ -x "$c" ]; then CLI=$c; break; fi
  done
fi

PASSED=0
FAILED=0
FAILURES=()
log() { echo "$*" | tee -a "$LOG"; }
check() { # name ok(0|1) [detail]
  if [ "$2" = 0 ]; then PASSED=$((PASSED + 1)); log "[PASS] $1${3:+  ($3)}"
  else FAILED=$((FAILED + 1)); FAILURES+=("$1${3:+  ($3)}"); log "[FAIL] $1${3:+  ($3)}"; fi
}
section() { log ""; log "=== $1 ==="; }
die() { echo "error: $*" >&2; exit 2; }
wait_for() { # seconds command...
  local deadline=$((SECONDS + $1)); shift
  until "$@"; do [ $SECONDS -ge $deadline ] && return 1; sleep 2; done
}
json() { python -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }

# ---------------------------------------------------------------- what terraform made
load_outputs() {
  local o
  o=$("${TF[@]}" output -json 2>/dev/null) || die "no terraform outputs: run '$0 up' first"
  [ -n "$o" ] && [ "$o" != "{}" ] || die "no terraform outputs: run '$0 up' first"
  printf '%s' "$o" > "$OUT/outputs.json"
  for i in 1 2 3; do
    PUB[$i]=$(json "d['nodes']['value']['$i']['public_ip']" < "$OUT/outputs.json")
    PRIV[$i]=$(json "d['nodes']['value']['$i']['private_ip']" < "$OUT/outputs.json")
    IID[$i]=$(json "d['nodes']['value']['$i']['id']" < "$OUT/outputs.json")
    AZ[$i]=$(json "d['nodes']['value']['$i']['az']" < "$OUT/outputs.json")
  done
  KEY_ARN=$(json "d['kms_key_arn']['value']" < "$OUT/outputs.json")
  KEY_ID=$(json "d['kms_key_id']['value']" < "$OUT/outputs.json")
  REGION=$(json "d['region']['value']" < "$OUT/outputs.json")
  TAG=$(json "d['release_tag']['value']" < "$OUT/outputs.json")
  PORT=$(json "d['api_port']['value']" < "$OUT/outputs.json")
}
declare -a PUB PRIV IID AZ

# ---------------------------------------------------------------- reaching the nodes
SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$OUT/known_hosts"
  -o ConnectTimeout=10 -o ServerAliveInterval=10 -o BatchMode=yes -o LogLevel=ERROR)
on() { local n=$1; shift; ssh "${SSH_OPTS[@]}" "ubuntu@${PUB[$n]}" "$@"; }
put_file() { scp -q "${SSH_OPTS[@]}" "$2" "ubuntu@${PUB[$1]}:$3"; } # node local remote

# Admin work, from here: cli NODE args...
cli() {
  local n=$1; shift
  "$CLI" "$@" --node "https://${PUB[$n]}:$PORT" --cert "$PKI/alice-admin.crt" --key "$PKI/alice-admin.key" --ca "$PKI/ca.crt"
}

# api NODE METHOD PATH IDENTITY [BODY]: run on node 1 against NODE's private
# address -> "<http code>\n<body>"; code 000 = no answer
api() {
  # ssh hands the remote shell one string, which it splits again: quote each
  # argument for it, or a JSON body loses its quotes and breaks at its spaces.
  on 1 bash -s -- "$(printf '%q ' "${PRIV[$1]}" "$PORT" "$2" "$3" "$4" "${5:-}")" 2>/dev/null <<'EOF'
ip=$1; port=$2; method=$3; path=$4; who=$5; body=$6
c=/home/ubuntu/client
if [ "$who" = node1 ]; then cert=(sudo curl --cert /etc/sentinel/node.crt --key /etc/sentinel/node.key)
else cert=(curl --cert "$c/$who.crt" --key "$c/$who.key"); fi
# A directory of its own, not /tmp: a response written there by the sudo curl
# above would belong to root, and no later call could replace or remove it.
t=$(mktemp -d -p "$HOME")
code=$("${cert[@]}" -sS -o "$t/body" -w "%{http_code}" --max-time 8 --cacert "$c/ca.crt" -X "$method" \
  ${body:+-H "content-type: application/json" --data-binary "$body"} "https://$ip:$port$path" 2>/dev/null) || code=000
echo "$code"; cat "$t/body" 2>/dev/null; rm -rf "$t"
EOF
}
code_of() { head -n1 <<< "$1"; }
body_of() { tail -n +2 <<< "$1"; }
metric() { # node name -> value or empty
  body_of "$(api "$1" GET /metrics ops-monitor)" | awk -v m="$2" '$1 == m { print $2 }' | head -n1
}
sealed() { [ "$(metric "$1" sentinel_sealed)" = 1 ]; }
unsealed() { [ "$(metric "$1" sentinel_sealed)" = 0 ]; }
problem_reported() { [ "$(metric "$1" sentinel_auto_unseal_problem)" = 1 ]; }
# A node's own metric, read on that node (when the others cannot reach it).
own_metric() {
  on "$1" "curl -sS --max-time 5 --cacert client/ca.crt --cert client/ops-monitor.crt --key client/ops-monitor.key \
    https://${PRIV[$1]}:$PORT/metrics" 2>/dev/null | awk -v m="$2" '$1 == m { print $2 }' | head -n1
}
# Moves the leadership off node 1, where the harness runs (cutting the leader
# off would otherwise cut the harness off too). Auto-unseal must be armed.
leader_not_on_1() {
  local _
  for _ in 1 2 3; do
    [ "$(find_leader)" != 1 ] && return 0
    restart_node 1
    wait_for 90 unsealed 1
    wait_for 30 has_leader
  done
  [ "$(find_leader)" != 1 ]
}
answers() { [ "$(code_of "$(api "$1" GET /cluster/status app-reader)")" != 000 ]; }
role_of() {
  local r; r=$(api "$1" GET /cluster/status app-reader)
  [ "$(code_of "$r")" = 200 ] || { echo down; return; }
  body_of "$r" | grep -o '"role":"[A-Za-z]*"' | cut -d'"' -f4
}
term_of() { body_of "$(api "$1" GET /cluster/status app-reader)" | grep -o '"term":[0-9]*' | cut -d: -f2; }
find_leader() { # among the given nodes (default all) -> node or 0
  local best=0 bestterm=-1 n t nodes=("$@")
  [ $# -gt 0 ] || nodes=(1 2 3)
  for n in "${nodes[@]}"; do
    if [ "$(role_of "$n")" = Leader ]; then
      t=$(term_of "$n"); t=${t:-0}
      if [ "$t" -gt "$bestterm" ]; then best=$n; bestterm=$t; fi
    fi
  done
  echo "$best"
}
has_leader() { [ "$(find_leader "$@")" != 0 ]; }
a_follower_of() { local n; for n in 1 2 3; do [ "$n" != "$1" ] && { echo "$n"; return; }; done; }

unseal() { # node
  local h
  for h in alice bob; do
    cli "$1" submit-share --holder "$h" < "$VAULT/share-$h.hex" >> "$LOG" 2>&1 || return 1
  done
  wait_for 20 unsealed "$1"
}

# bulk_write NODE PREFIX COUNT -> the keys acknowledged (2xx), one per line
bulk_write() {
  on 1 bash -s -- "${PRIV[$1]}" "$PORT" "$2" "$3" 2>/dev/null <<'EOF'
c=/home/ubuntu/client
for i in $(seq 1 "$4"); do
  k="$3-$i"
  code=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 --cacert $c/ca.crt --cert $c/app-writer.crt \
    --key $c/app-writer.key -X PUT --data-binary "value-of-$k" "https://$1:$2/secrets/$k" 2>/dev/null)
  case "$code" in 2??) echo "$k" ;; esac
done
EOF
}
# missing_on NODE KEY... -> the keys absent or wrong on that node
missing_on() {
  local n=$1; shift
  on 1 bash -s -- "${PRIV[$n]}" "$PORT" "$@" 2>/dev/null <<'EOF'
c=/home/ubuntu/client; ip=$1; port=$2; shift 2
for k in "$@"; do
  v=$(curl -sS --max-time 8 --cacert $c/ca.crt --cert $c/app-reader.crt --key $c/app-reader.key \
    "https://$ip:$port/secrets/$k" 2>/dev/null)
  [ "$v" = "value-of-$k" ] || echo "$k"
done
EOF
}
# Large values: "KEY-KEY-...", cut to BYTES, so that they can be made again to
# compare. big_write NODE PREFIX COUNT BYTES -> the keys acknowledged
big_write() {
  on 1 bash -s -- "${PRIV[$1]}" "$PORT" "$2" "$3" "$4" 2>/dev/null <<'EOF'
c=/home/ubuntu/client
for i in $(seq 1 "$4"); do
  k="$3-$i"
  code=$(yes "$k-" | tr -d '\n' | head -c "$5" | curl -sS -o /dev/null -w "%{http_code}" --max-time 20 --cacert $c/ca.crt \
    --cert $c/app-writer.crt --key $c/app-writer.key -X PUT --data-binary @- "https://$1:$2/secrets/$k" 2>/dev/null)
  case "$code" in 2??) echo "$k" ;; esac
done
EOF
}
# big_wrong_on NODE PREFIX COUNT BYTES -> the keys absent or wrong there, then "done"
big_wrong_on() {
  on 1 bash -s -- "${PRIV[$1]}" "$PORT" "$2" "$3" "$4" 2>/dev/null <<'EOF'
c=/home/ubuntu/client
for i in $(seq 1 "$4"); do
  k="$3-$i"
  want=$(yes "$k-" | tr -d '\n' | head -c "$5" | sha256sum)
  got=$(curl -sS --max-time 20 --cacert $c/ca.crt --cert $c/app-reader.crt --key $c/app-reader.key \
    "https://$1:$2/secrets/$k" 2>/dev/null | sha256sum)
  [ "$got" = "$want" ] || echo "$k"
done
echo done
EOF
}
big_on() { [ "$(big_wrong_on "$@")" = "done" ]; } # "done" shows that the check itself ran
present_everywhere() { local n; for n in 1 2 3; do [ -z "$(missing_on "$n" "$@")" ] || return 1; done; }

restart_node() { on "$1" 'sudo systemctl restart sentinel-node'; }
kill_node() { on "$1" 'sudo systemctl kill -s KILL sentinel-node'; } # Restart=on-failure starts it again
audit_has() { on "$1" "sudo grep -c -- \"$2\" /var/lib/sentinel/data.audit.jsonl" 2>/dev/null | awk '{s+=$1} END {exit !(s>0)}'; }
# Drop the API traffic between node $1 and the nodes after it; heal with "heal".
cut_off() {
  local n=$1 o rules=""; shift
  for o in "$@"; do rules+="sudo iptables -I INPUT -s ${PRIV[$o]} -p tcp --dport $PORT -j DROP; sudo iptables -I OUTPUT -d ${PRIV[$o]} -p tcp --dport $PORT -j DROP; "; done
  on "$n" "$rules"
}
heal() { on "$1" 'sudo iptables -F INPUT; sudo iptables -F OUTPUT'; }
ensure_ready() { # every node answers, is unsealed, and there is a leader
  local n
  for n in 1 2 3; do
    on "$n" 'sudo iptables -F INPUT; sudo iptables -F OUTPUT; sudo systemctl start sentinel-node' >/dev/null 2>&1
    wait_for 60 answers "$n" || return 1
    unsealed "$n" || unseal "$n" || return 1
  done
  wait_for 30 has_leader
}

# ---------------------------------------------------------------- up / down
operator_ip() {
  [ -n "${OPERATOR_IP:-}" ] && { echo "$OPERATOR_IP"; return; }
  curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]' || die "cannot find this machine's public address: set OPERATOR_IP"
}
cmd_up() {
  command -v terraform >/dev/null || die "terraform is needed"
  [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -C sentinel-aws-test -f "$KEY"
  local ip; ip=$(operator_ip) || exit 2
  echo "operator address: $ip (only it can reach the nodes' API and SSH)"
  "${TF[@]}" init -input=false || exit 1
  "${TF[@]}" apply -var "operator_cidr=$ip/32" -var "ssh_public_key=$(cat "$KEY.pub")" "$@"
}
cmd_down() {
  [ -f "$KEY.pub" ] || die "no $KEY.pub: was '$0 up' run from this checkout?"
  "${TF[@]}" destroy -var "operator_cidr=${OPERATOR_IP:-192.0.2.1}/32" -var "ssh_public_key=$(cat "$KEY.pub")" "$@"
}

# ---------------------------------------------------------------- setup
# The certificate naming node $1's addresses.
issue_node_cert() {
  rm -f "$PKI/node$1.crt" "$PKI/node$1.key" # a replaced node's: pki does not overwrite
  "$CLI" pki issue --ca "$PKI" --out "$PKI" --cn "node$1" --kind node --san "${PRIV[$1]}" --san "${PUB[$1]}" >> "$LOG" || die "pki node$1"
}
# Installs node $1's configuration on an empty data folder and starts it.
# $2: true for a node that joins a running cluster.
install_node() {
  local i=$1 join=${2:-false} j peers=() peers_toml
  for j in 1 2 3; do [ "$j" != "$i" ] && peers+=("'$j=https://${PRIV[$j]}:$PORT'"); done
  peers_toml=$(IFS=,; echo "${peers[*]}")
  cat > "$OUT/node$i.toml" <<EOF
node_id = $i
api_bind_addr = '0.0.0.0:$PORT'
storage_path = '/var/lib/sentinel/data'
tls_cert_path = '/etc/sentinel/node.crt'
tls_key_path = '/etc/sentinel/node.key'
ca_cert_path = '/etc/sentinel/ca.crt'
canary_file = '/etc/sentinel/canary.bin'
unseal_threshold = 2
admin_cns = ['alice-admin']
writer_cns = ['app-writer']
reader_cns = ['app-reader']
monitor_cns = ['ops-monitor']
peers = [$peers_toml]
peer_cns = ['node1', 'node2', 'node3']
join = $join
snapshot_threshold = 1000
anomaly_min_burst = 100000
audit_anchor_interval_secs = 5
audit_replication_interval_secs = 5
auto_unseal_kms_key_id = '$KEY_ARN'
EOF
  # No aws_region: the node takes it from the instance metadata service.
  on "$i" 'mkdir -p /tmp/sentinel-setup' || die "ssh node $i"
  put_file "$i" "$OUT/node$i.toml" /tmp/sentinel-setup/.env.toml
  put_file "$i" "$PKI/node$i.crt" /tmp/sentinel-setup/node.crt
  put_file "$i" "$PKI/node$i.key" /tmp/sentinel-setup/node.key
  put_file "$i" "$PKI/ca.crt" /tmp/sentinel-setup/ca.crt
  put_file "$i" "$VAULT/canary.bin" /tmp/sentinel-setup/canary.bin
  on "$i" 'set -e
    sudo systemctl stop sentinel-node 2>/dev/null || true
    sudo sh -c "rm -rf /var/lib/sentinel/data*" # expanded by root: the folder is not readable for ubuntu
    cd /tmp/sentinel-setup
    sudo install -o root -g sentinel -m 0640 .env.toml node.crt node.key ca.crt canary.bin /etc/sentinel/
    rm -rf /tmp/sentinel-setup
    command -v iptables >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q iptables
    sudo systemctl enable --now sentinel-node' >> "$LOG" 2>&1 || die "node $i: could not install the configuration"
}
# The monitoring certificate, on every node: a node cut off from the others can
# still be asked about itself.
install_monitor() {
  on "$1" 'mkdir -p /home/ubuntu/client && chmod 700 /home/ubuntu/client'
  put_file "$1" "$PKI/ops-monitor.crt" /home/ubuntu/client/ops-monitor.crt
  put_file "$1" "$PKI/ops-monitor.key" /home/ubuntu/client/ops-monitor.key
  put_file "$1" "$PKI/ca.crt" /home/ubuntu/client/ca.crt
}
release_installed() { on "$1" 'test -f /usr/local/share/sentinel-installed'; }

cmd_setup() {
  [ -n "$CLI" ] || die "no sentinel-cli: cargo build -p sentinel-cli, or set SENTINEL_CLI"
  load_outputs
  : > "$LOG"
  local i
  for i in 1 2 3; do
    log "node $i: ${IID[$i]} in ${AZ[$i]}, ${PUB[$i]} / ${PRIV[$i]}"
    wait_for 600 on "$i" 'test -f /usr/local/share/sentinel-installed' || die "node $i: the release is not installed; see /var/log/sentinel-install.log there"
  done

  rm -rf "$PKI" "$VAULT" "$OUT/checkpoints.jsonl" # checkpoints of an earlier vault's logs would not match
  "$CLI" pki ca --out "$PKI" --cn "sentinel-aws-test-ca" >> "$LOG" || die "pki ca"
  for i in 1 2 3; do
    issue_node_cert "$i"
  done
  for who in alice-admin app-writer app-reader ops-monitor; do
    "$CLI" pki issue --ca "$PKI" --out "$PKI" --cn "$who" --kind client >> "$LOG" || die "pki $who"
  done
  "$CLI" init --holder alice --holder bob --holder carol --threshold 2 --out "$VAULT" --format plain >> "$LOG" || die "init"

  for i in 1 2 3; do install_node "$i"; done
  # The application certificates go to node 1 only, where the harness reads and
  # writes secrets.
  for i in 1 2 3; do install_monitor "$i"; done
  for who in app-writer app-reader; do
    put_file 1 "$PKI/$who.crt" "/home/ubuntu/client/$who.crt"
    put_file 1 "$PKI/$who.key" "/home/ubuntu/client/$who.key"
  done
  for i in 1 2 3; do
    wait_for 60 answers "$i" || die "node $i does not answer; see 'journalctl -u sentinel-node' there"
  done
  log "set up: three nodes running, sealed. Next: $0 run"
}

# ---------------------------------------------------------------- scenarios
scenario_release() {
  section "release: every node runs the signed release"
  local ver=${TAG#v} name="sentinel-$TAG-x86_64-unknown-linux-gnu.tar.gz" i ok=0 detail=""
  for i in 1 2 3; do
    local v; v=$(on "$i" 'cat /usr/local/share/sentinel-installed')
    [[ "$v" == *"$ver"* ]] || { ok=1; detail+=" node $i: $v"; }
  done
  check "every node runs sentinel-node $ver" "$ok" "${detail# }"
  if command -v gh >/dev/null; then
    rm -rf "$OUT/release" && mkdir -p "$OUT/release"
    if gh release download "$TAG" -R "${REPO:-MuaazTasawar/sentinel}" -p "$name" -D "$OUT/release" >> "$LOG" 2>&1 &&
      gh attestation verify "$OUT/release/$name" -R "${REPO:-MuaazTasawar/sentinel}" >> "$LOG" 2>&1; then
      local here; here=$(sha256sum "$OUT/release/$name" | cut -d' ' -f1)
      ok=0; detail=""
      for i in 1 2 3; do
        local there; there=$(on "$i" 'cut -d" " -f1 /usr/local/share/sentinel-release.sha256')
        [ "$there" = "$here" ] || { ok=1; detail+=" node $i: $there"; }
      done
      check "every node installed the archive whose signature verified here (sha256 ${here:0:16}...)" "$ok" "${detail# }"
    else
      check "the release archive's signature verifies (gh attestation verify)" 1 "see $LOG"
    fi
  else
    log "(gh not found: the signature check is skipped)"
  fi
}

scenario_smoke() {
  section "smoke: sealed at start, unsealed with shares, writes reach every zone"
  local i ok=0
  for i in 1 2 3; do sealed "$i" || ok=1; done
  check "every node starts sealed" "$ok"
  ok=0
  for i in 1 2 3; do unseal "$i" || ok=1; done
  check "two of three shares unseal every node" "$ok"
  wait_for 30 has_leader
  local leader; leader=$(find_leader)
  check "one leader (node $leader, ${AZ[$leader]:-})" "$([ "$leader" != 0 ] && echo 0 || echo 1)"
  mapfile -t KEYS < <(bulk_write "$leader" smoke 20)
  check "20 writes acknowledged by the leader" "$([ "${#KEYS[@]}" = 20 ] && echo 0 || echo 1)" "${#KEYS[@]}"
  wait_for 20 present_everywhere "${KEYS[@]}"
  check "every write is on all three nodes, in three zones" $?
}

replica_count() { cli "$1" audit replicas 2>/dev/null | grep -c 'node [0-9]: [0-9]* entries'; }
replicas_everywhere() { local n; for n in 1 2 3; do [ "$(replica_count "$n")" = 2 ] || return 1; done; }
scenario_replicas() {
  section "replicas: every node keeps copies of the other two nodes' audit logs"
  wait_for 60 replicas_everywhere
  check "every node holds two copies, across hosts and zones" $?
  local i ok=0
  for i in 1 2 3; do cli "$i" audit replicas >> "$LOG" 2>&1 || ok=1; done
  check "no copy reports a problem" "$ok"
}

scenario_kms() {
  section "kms: arm auto-unseal; a killed follower unseals itself through AWS KMS"
  local s; s=$(cli 1 auto-unseal status 2>&1)
  check "configured with the key, not armed yet" "$([[ "$s" == *"$KEY_ARN"* && "$s" == *"not armed"* ]] && echo 0 || echo 1)" "$s"
  s=$(cli 1 auto-unseal arm 2>&1)
  check "sentinel-cli auto-unseal arm: KMS encrypted and decrypted the root key" $? "$s"
  local f; f=$(a_follower_of "$(find_leader)")
  kill_node "$f"
  wait_for 90 unsealed "$f"
  check "node $f, killed with SIGKILL and restarted by systemd, unseals itself" $? "sentinel_auto_unseals_total $(metric "$f" sentinel_auto_unseals_total)"
  check "and records it in its audit log" "$(audit_has "$f" 'UNSEALED automatically through KMS key' && echo 0 || echo 1)"
  check "no auto-unseal problem is reported" "$([ "$(metric "$f" sentinel_auto_unseal_problem)" = 0 ] && echo 0 || echo 1)"
}

all_unsealed() { local n; for n in 1 2 3; do unsealed "$n" || return 1; done; }
scenario_reboot() {
  section "reboot: all three instances rebooted at once come back unsealed"
  local i
  for i in 1 2 3; do on "$i" 'sudo systemctl reboot' >/dev/null 2>&1; done
  sleep 20
  wait_for 300 all_unsealed
  check "every node, after a reboot of all three, unsealed itself (nobody submitted a share)" $?
  wait_for 30 has_leader
  check "a leader was elected" $?
  wait_for 30 present_everywhere "${KEYS[@]}"
  check "every secret is on every node" $?
}

scenario_seal() {
  section "seal: a cluster-wide seal disarms auto-unseal"
  local leader f r s
  leader=$(find_leader)
  r=$(api "$leader" POST /raft/seal-request node1 '{"reason":"aws-cluster-test: a seal disarms auto-unseal"}')
  local i ok=0
  for i in 1 2 3; do wait_for 20 sealed "$i" || ok=1; done
  check "a node certificate asks the leader to seal the cluster; every node seals" "$ok" "http $(code_of "$r")"
  f=$(a_follower_of "$leader")
  restart_node "$f"
  wait_for 60 answers "$f"
  sleep 25
  s=$(cli "$f" auto-unseal status 2>&1)
  check "node $f restarted after the seal stays sealed: the seal disarmed it" "$(sealed "$f" && [[ "$s" == *DISARMED* ]] && echo 0 || echo 1)" "$s"
  for i in 1 2 3; do unseal "$i" >/dev/null || true; done
  wait_for 30 has_leader
  s=$(cli 1 auto-unseal arm 2>&1)
  restart_node "$f"
  wait_for 90 unsealed "$f"
  check "unsealed with shares and armed again, node $f restarted unseals itself" $? "$s"
}

scenario_disabled() {
  section "disabled: with the KMS key disabled a restarted node stays sealed"
  local f; f=$(a_follower_of "$(find_leader)")
  aws kms disable-key --region "$REGION" --key-id "$KEY_ID" >> "$LOG" 2>&1
  check "the KMS key is disabled (aws kms disable-key)" $?
  restart_node "$f"
  local got=1
  wait_for 90 problem_reported "$f" && got=0
  check "node $f stays sealed and reports the problem" "$(sealed "$f" && [ $got = 0 ] && echo 0 || echo 1)" "$(cli "$f" auto-unseal status 2>&1 | tr '\n' ' ')"
  check "and records the failure in its audit log" "$(audit_has "$f" 'auto-unseal FAILED' && echo 0 || echo 1)"
  aws kms enable-key --region "$REGION" --key-id "$KEY_ID" >> "$LOG" 2>&1
  wait_for 120 unsealed "$f"
  check "with the key enabled again, it unseals itself on a later try" $?
}

scenario_cutoff() {
  section "cutoff: a node that cannot reach the others does not unseal itself"
  local leader f o1 o2
  leader=$(find_leader)
  # Not node 1 (the harness runs there), and not the leader.
  f=$(for n in 2 3; do [ "$n" != "$leader" ] && echo "$n"; done | head -n1)
  read -r o1 o2 <<< "$(for n in 1 2 3; do [ "$n" != "$f" ] && printf '%s ' "$n"; done)"
  cut_off "$f" "$o1" "$o2"
  restart_node "$f"
  sleep 45
  local sealed_now problem
  sealed_now=$(own_metric "$f" sentinel_sealed); problem=$(own_metric "$f" sentinel_auto_unseal_problem)
  check "node $f, restarted while cut off from both others, is still sealed after 45 s" "$([ "$sealed_now" = 1 ] && echo 0 || echo 1)" "sentinel_sealed $sealed_now"
  check "and reports no problem: it is waiting to catch up, not failing" "$([ "$problem" = 0 ] && echo 0 || echo 1)" "sentinel_auto_unseal_problem $problem"
  heal "$f"
  wait_for 90 unsealed "$f"
  check "reconnected, it catches up and unseals itself" $?
}

copy_lines() { on "$1" "sudo cat /var/lib/sentinel/data.audit.jsonl.replicas/node-$2.jsonl 2>/dev/null | wc -l"; }
own_lines() { on "$1" 'sudo cat /var/lib/sentinel/data.audit.jsonl | wc -l'; }
copy_caught_up() { [ "$(copy_lines "$1" "$2")" = "$(own_lines "$2")" ]; }

scenario_lostlog() {
  section "lostlog: a node's lost audit log is put back from another node's copy"
  local leader f o
  leader=$(find_leader); f=$(a_follower_of "$leader"); o=$leader
  # Stop it once the copy holds all of it, so that nothing the checkpoints
  # recorded is missing from what is put back.
  wait_for 60 copy_caught_up "$o" "$f"
  on "$f" 'sudo systemctl stop sentinel-node'
  on "$o" "sudo cat /var/lib/sentinel/data.audit.jsonl.replicas/node-$f.jsonl" > "$OUT/copy-of-node$f.jsonl"
  # Read by root: the redirect would otherwise be opened by ubuntu, who cannot.
  local own; own=$(on "$f" 'sudo sh -c "wc -l < /var/lib/sentinel/data.audit.jsonl"')
  local copy; copy=$(wc -l < "$OUT/copy-of-node$f.jsonl")
  "$CLI" verify "$OUT/copy-of-node$f.jsonl" >> "$LOG" 2>&1 && [ -n "$own" ] && [ "$copy" = "$own" ]
  check "node $o's copy of node $f's log verifies and holds all of it" $? "$copy of $own lines"
  put_file "$f" "$OUT/copy-of-node$f.jsonl" /tmp/restored.jsonl
  on "$f" 'sudo mv /var/lib/sentinel/data.audit.jsonl /var/lib/sentinel/data.audit.jsonl.lost &&
    sudo install -o sentinel -g sentinel -m 0600 /tmp/restored.jsonl /var/lib/sentinel/data.audit.jsonl && rm /tmp/restored.jsonl &&
    sudo systemctl start sentinel-node'
  wait_for 90 unsealed "$f"
  check "node $f starts on the restored log and unseals itself" $?
  local cp="$OUT/checkpoints-lostlog.jsonl"; rm -f "$cp"
  wait_for 30 cli "$f" audit checkpoint --out "$cp" >> "$LOG" 2>&1
  check "its log matches the tip the cluster anchored for it (audit checkpoint is not refused)" $?
}

scenario_partition() {
  section "partition: the leader is cut off; the other two carry on"
  local old a b
  leader_not_on_1
  check "the leader is not node 1, where the harness runs" $?
  old=$(find_leader)
  read -r a b <<< "$(for n in 1 2 3; do [ "$n" != "$old" ] && printf '%s ' "$n"; done)"
  cut_off "$old" "$a" "$b"
  wait_for 60 has_leader "$a" "$b"
  local new; new=$(find_leader "$a" "$b")
  check "the two others elect a new leader (node $new)" "$([ "$new" != 0 ] && echo 0 || echo 1)"
  local api_node=$new
  [ "$new" = 0 ] && api_node=$a
  mapfile -t PART < <(bulk_write "$api_node" partition 10)
  check "the majority takes writes" "$([ "${#PART[@]}" = 10 ] && echo 0 || echo 1)" "${#PART[@]} of 10"
  heal "$old"
  wait_for 60 present_everywhere "${PART[@]}"
  check "reconnected, the old leader has every write made without it" $?
  KEYS+=("${PART[@]}")
}

scenario_bench() {
  section "bench: throughput and latency across zones"
  local leader; leader=$(find_leader)
  on 1 "sentinel-cli bench --workers 16 --seconds 15 --phases write,read,read-consistent --json \
    --node https://${PRIV[$leader]}:$PORT --cert client/app-writer.crt --key client/app-writer.key --ca client/ca.crt" \
    > "$OUT/bench.json" 2>> "$LOG"
  check "sentinel-cli bench from node 1 against the leader (node $leader) ran" $? "$OUT/bench.json"
}

scenario_large() {
  section "large: a 1 MiB secret, and a follower far behind on 100 kB values"
  local leader f n i ok=0
  leader=$(find_leader)
  n=$(big_write "$leader" lgone 1 1048576 | grep -c .)
  check "a 1 MiB secret is acknowledged" "$([ "$n" = 1 ] && echo 0 || echo 1)"
  mapfile -t LARGE < <(bulk_write "$(find_leader)" lgafter 5)
  check "small writes after it are acknowledged" "$([ "${#LARGE[@]}" = 5 ] && echo 0 || echo 1)" "${#LARGE[@]} of 5"
  for i in 1 2 3; do wait_for 30 big_on "$i" lgone 1 1048576 || ok=1; done
  check "it is on all three nodes, in three zones" "$ok"

  leader_not_on_1
  leader=$(find_leader); f=$([ "$leader" = 2 ] && echo 3 || echo 2)
  on "$f" 'sudo systemctl stop sentinel-node'
  n=$(big_write "$leader" lg 80 100000 | grep -c .)
  check "80 values of 100 kB acknowledged while node $f is down" "$([ "$n" = 80 ] && echo 0 || echo 1)" "$n of 80"
  on "$f" 'sudo systemctl start sentinel-node'
  wait_for 90 unsealed "$f"
  check "node $f comes back and unseals itself" $?
  wait_for 60 big_on "$f" lg 80 100000
  check "and catches up on all 80" $? "snapshots installed since it started: $(metric "$f" sentinel_raft_snapshots_installed_total)"
}

log_trimmed_past() { # INDEX (none given: not known, so no)
  [ -n "$1" ] || return 1
  local v; v=$(metric "$(find_leader)" sentinel_raft_snapshot_index)
  [ "${v:-0}" -gt "$1" ]
}
voter_ids() { # NODE -> "1,2,3"
  cli "$1" members list 2>/dev/null | sed -n '/^voters:/,$p' | grep -oE '^ +(node )?[0-9]+' | grep -oE '[0-9]+' | sort -n | paste -sd, -
}
scenario_replace() {
  section "replace: an instance is destroyed; a new, empty one takes its id"
  # Node 1 is where the harness reads and writes, so the victim is node 3, leader or not.
  local v=3 i n out last t0 round old_iid=${IID[3]} old_priv=${PRIV[3]} keep1=${IID[1]} keep2=${IID[2]}
  n=$(big_write "$(find_leader)" rp 280 100000 | grep -c .)
  check "280 values of 100 kB acknowledged" "$([ "$n" = 280 ] && echo 0 || echo 1)" "$n of 280"
  last=$(metric "$(find_leader)" sentinel_raft_commit_index)
  for round in 1 2 3 4 5 6; do
    log "filler writes, round $round"
    on 1 "sentinel-cli bench --workers 16 --seconds 5 --phases write --keys 50 --prefix filler- --json --node https://${PRIV[$(find_leader)]}:$PORT \
      --cert client/app-writer.crt --key client/app-writer.key --ca client/ca.crt" >> "$LOG" 2>&1
    log_trimmed_past "$last" && break
  done
  check "the log is trimmed past them all, at the default threshold" "$(log_trimmed_past "$last" && echo 0 || echo 1)" "they end at index $last"

  "${TF[@]}" apply -auto-approve -no-color -input=false -replace="aws_instance.node[\"$v\"]" \
    -var "operator_cidr=$(operator_ip)/32" -var "ssh_public_key=$(cat "$KEY.pub")" >> "$LOG" 2>&1
  check "terraform destroyed node $v's instance and made another" $?
  load_outputs
  check "and left the other two alone" "$([ "${IID[$v]}" != "$old_iid" ] && [ "${IID[1]}" = "$keep1" ] && [ "${IID[2]}" = "$keep2" ] && echo 0 || echo 1)" "$old_iid -> ${IID[$v]}, $old_priv -> ${PRIV[$v]}"
  # AWS may hand the new instance the old public address, with a new host key.
  ssh-keygen -R "${PUB[$v]}" -f "$OUT/known_hosts" >> "$LOG" 2>&1
  wait_for 60 has_leader 1 2
  out=$(cli "$(find_leader 1 2)" members remove --id "$v" 2>&1)
  check "the lost node is removed" $? "$out"

  wait_for 600 release_installed "$v"
  check "the new instance downloaded, checked and installed the release by itself" $?
  issue_node_cert "$v"
  install_monitor "$v"
  install_node "$v" true
  wait_for 60 answers "$v"
  check "it starts, empty, with join = true" $?
  t0=$SECONDS
  out=$(cli "$(find_leader 1 2)" members add --id "$v" --addr "https://${PRIV[$v]}:$PORT" 2>&1)
  check "and is added back under the same id" $? "$((SECONDS - t0)) s; $out"
  n=$(metric "$v" sentinel_raft_snapshots_installed_total)
  check "it got the state as a snapshot, from another host" "$([ "${n:-0}" -ge 1 ] && echo 0 || echo 1)" "installed ${n:-?}"
  wait_for 90 unsealed "$v"
  check "it unsealed itself through KMS: nobody submitted a share" $?
  wait_for 120 big_on "$v" rp 280 100000
  check "it serves all 280 values" $?
  check "every node lists voters 1, 2 and 3" "$([ "$(voter_ids 1)$(voter_ids 2)$(voter_ids 3)" = "1,2,31,2,31,2,3" ] && echo 0 || echo 1)" "$(voter_ids 1) / $(voter_ids 2) / $(voter_ids 3)"

  # Nodes 1 and 2 still have the old address in their files: after a restart
  # they must use the one from the log. Then node 3's vote has to count.
  for i in 1 2; do restart_node "$i"; wait_for 90 unsealed "$i"; wait_for 30 has_leader; done
  on 2 'sudo systemctl stop sentinel-node'
  wait_for 60 has_leader 1 3
  mapfile -t PAIR < <(bulk_write "$(find_leader 1 3)" pair 5)
  check "nodes 1 and 3 alone take writes" "$([ "${#PAIR[@]}" = 5 ] && echo 0 || echo 1)" "${#PAIR[@]} of 5"
  on 2 'sudo systemctl start sentinel-node'
  wait_for 90 unsealed 2
  wait_for 30 present_everywhere "${PAIR[@]}"
  check "and node 2, back, has them too" $?
  wait_for 40 audit_has 1 "audit log of node $v started over"
  check "the others record that node $v's audit log started over" $?
  # The checkpoints so far name the log that is gone; the final checks take new ones.
  mv "$OUT/checkpoints.jsonl" "$OUT/checkpoints-before-replace.jsonl"
}

final_checks() {
  section "final checks"
  local i ok
  for i in 1 2 3; do
    on "$i" 'sudo sentinel-cli verify /var/lib/sentinel/data.audit.jsonl' >> "$LOG" 2>&1
    check "node $i audit hash chain verifies" $?
  done
  ok=0
  # grep on the node: here, under pipefail, grep -q stopping at the first match
  # can fail the pipeline through journalctl's SIGPIPE, and hide the panic.
  for i in 1 2 3; do on "$i" 'sudo journalctl -u sentinel-node --no-pager | grep -q panicked' && ok=1; done
  check "no node logged a panic" "$ok"
  cli 1 audit checkpoint --out "$OUT/checkpoints.jsonl" >> "$LOG" 2>&1
  local logs=()
  for i in 1 2 3; do
    on "$i" 'sudo cat /var/lib/sentinel/data.audit.jsonl' > "$OUT/node$i.audit.jsonl"
    logs+=(--log "$i=$OUT/node$i.audit.jsonl")
  done
  "$CLI" audit merge "${logs[@]}" --checkpoints "$OUT/checkpoints.jsonl" --allow-torn-tail --out "$OUT/merged.jsonl" >> "$LOG" 2>&1
  check "every node's log agrees with the checkpoints, and merges into one view" $?
}

cmd_run() {
  [ -n "$CLI" ] || die "no sentinel-cli: cargo build -p sentinel-cli, or set SENTINEL_CLI"
  load_outputs
  : > "$LOG"
  log "run against ${IID[*]} in ${AZ[*]} ($REGION), release $TAG"
  KEYS=()
  local s
  for s in ${SCENARIOS:-release smoke replicas kms reboot seal disabled cutoff lostlog partition bench large replace}; do
    if [ "$s" != release ] && [ "$s" != smoke ]; then
      ensure_ready || { check "the cluster is ready before $s" 1; continue; }
    fi
    cli 1 audit checkpoint --out "$OUT/checkpoints.jsonl" >> "$LOG" 2>&1 || true
    "scenario_$s"
  done
  final_checks
  log ""
  log "$((PASSED + FAILED)) checks, $PASSED passed, $FAILED failed"
  for f in "${FAILURES[@]}"; do log "  FAILED: $f"; done
  log "everything is kept in $OUT"
  [ "$FAILED" = 0 ]
}

cmd_logs() {
  load_outputs
  local i
  mkdir -p "$OUT/logs"
  for i in 1 2 3; do
    on "$i" 'sudo journalctl -u sentinel-node --no-pager' > "$OUT/logs/node$i.journal.log" 2>&1
    on "$i" 'sudo cat /var/lib/sentinel/data.audit.jsonl' > "$OUT/logs/node$i.audit.jsonl" 2>&1
    on "$i" 'sudo cat /var/log/sentinel-install.log' > "$OUT/logs/node$i.install.log" 2>&1
  done
  echo "fetched into $OUT/logs"
}

cmd_cloudtrail() {
  load_outputs
  aws cloudtrail lookup-events --region "$REGION" --max-results 200 \
    --lookup-attributes "AttributeKey=ResourceName,AttributeValue=$KEY_ARN" \
    --query 'Events[].[EventTime,EventName,Username]' --output text
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  setup) cmd_setup ;;
  run) cmd_run ;;
  logs) cmd_logs ;;
  cloudtrail) cmd_cloudtrail ;;
  down) shift; cmd_down "$@" ;;
  *) sed -n '2,14p' "$0"; exit 2 ;;
esac
