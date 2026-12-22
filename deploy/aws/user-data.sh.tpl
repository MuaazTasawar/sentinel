#!/bin/bash
# Installs the Sentinel release on first boot, after checking it against the
# release's SHA256SUMS.txt. The node is configured and started later, by
# scripts/aws-cluster-test.sh (it needs certificates that name this host).
set -euo pipefail
exec > /var/log/sentinel-install.log 2>&1

tag='${release_tag}'
name="sentinel-$tag-x86_64-unknown-linux-gnu"
base="https://github.com/${repository}/releases/download/$tag"

work=$(mktemp -d)
cd "$work"
# A cluster created right after tagging can come up before the release is
# published: wait for it, for up to two hours.
for f in "$name.tar.gz" SHA256SUMS.txt; do
  until curl -fsSL --retry 3 --retry-delay 3 -o "$f" "$base/$f"; do
    [ "$SECONDS" -lt 7200 ] || { echo "the release $tag did not appear in two hours"; exit 1; }
    echo "waiting for the release $tag to be published"
    sleep 30
  done
done
sha256sum -c SHA256SUMS.txt --ignore-missing --strict
grep -q " $name.tar.gz\$" SHA256SUMS.txt || grep -q "\*$name.tar.gz\$" SHA256SUMS.txt
tar -xzf "$name.tar.gz"
install -m 0755 "$name/sentinel-node" "$name/sentinel-cli" /usr/local/bin/
sha256sum "$name.tar.gz" > /usr/local/share/sentinel-release.sha256

useradd --system --home-dir /var/lib/sentinel --shell /usr/sbin/nologin sentinel || true
install -d -o sentinel -g sentinel -m 0700 /var/lib/sentinel
install -d -o root -g sentinel -m 0750 /etc/sentinel

cat > /etc/systemd/system/sentinel-node.service <<'UNIT'
[Unit]
Description=Sentinel node
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/sentinel/.env.toml

[Service]
User=sentinel
Group=sentinel
WorkingDirectory=/etc/sentinel
ExecStart=/usr/local/bin/sentinel-node
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/sentinel
ReadOnlyPaths=/etc/sentinel
CapabilityBoundingSet=
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
/usr/local/bin/sentinel-node --version > /usr/local/share/sentinel-installed
