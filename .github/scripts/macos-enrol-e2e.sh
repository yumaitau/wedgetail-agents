#!/usr/bin/env bash
# End-to-end test of enrolment across an upgrade on macOS, on a machine that is thrown away
# (passwordless sudo). Never run it on a real Mac: it trusts a test root certificate and installs
# and purges the agent.
#
#   .github/scripts/macos-enrol-e2e.sh <published 0.1.0 .pkg> <new .pkg>
#
# 1. A mock ingest endpoint (mock-ingest.py) on https://localhost:8443.
# 2. 0.1.0 is installed and enrolled, and sends.
# 3. After the upgrade the agent can read its credential, or says why it cannot and what to do.
# 4. `enrol --force` works, and the new agent sends.
set -euxo pipefail

old=$(realpath "$1")
new=$(realpath "$2")
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
printf '[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = v3_ca\n[dn]\nCN = Wedgetail CI test root (macOS)\n[v3_ca]\nbasicConstraints = critical, CA:TRUE\nkeyUsage = critical, keyCertSign, cRLSign\nsubjectKeyIdentifier = hash\n' > "$work/ca.cnf"
printf '[req]\nprompt = no\ndistinguished_name = dn\n[dn]\nCN = localhost\n[ext]\nbasicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectAltName = DNS:localhost\nauthorityKeyIdentifier = keyid\n' > "$work/leaf.cnf"
openssl req -x509 -new -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.pem" -days 2 -config "$work/ca.cnf"
openssl req -new -newkey rsa:2048 -nodes -keyout "$work/leaf.key" -out "$work/leaf.csr" -config "$work/leaf.cnf"
openssl x509 -req -in "$work/leaf.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -out "$work/leaf.pem" -days 2 -extfile "$work/leaf.cnf" -extensions ext
# The machine is thrown away: trust the test root, for everyone or else for root, which the
# agent runs as. There is no one to answer a prompt, so do not wait for long.
trust() { sudo -H perl -e 'alarm 60; exec @ARGV' security add-trusted-cert "$@" -r trustRoot -k /Library/Keychains/System.keychain "$work/ca.pem"; }
sudo security authorizationdb write com.apple.trust-settings.admin allow || true
trust -d || trust
: > "$work/received"
python3 "$root/.github/scripts/mock-ingest.py" 8443 "$work/leaf.pem" "$work/leaf.key" "$work/received" 2> "$work/mock.log" &
mock=$!
trap 'kill "$mock"' EXIT
for _ in $(seq 60); do nc -z localhost 8443 && break; sleep 0.5; done
wait_received() {
  : > "$work/received"
  for _ in $(seq 75); do [ -s "$work/received" ] && return; sleep 2; done
  sudo wedgetail-agent status; cat "$work/mock.log"; echo "nothing received: $1"; exit 1
}
# Not a real token: the mock accepts any wge_ bearer.
token="wge_0123456789az_$(printf 'A%.0s' $(seq 43))"
sudo installer -pkg "$old" -target /
printf '[agent]\nendpoint = "https://localhost:8443"\npresets = []\n' | sudo tee "/Library/Application Support/Wedgetail/agent.toml" >/dev/null
printf '%s' "$token" | sudo wedgetail-agent enrol --token-stdin
sudo launchctl bootstrap system /Library/LaunchDaemons/au.com.yumait.wedgetail-agent.plist
wait_received 'from 0.1.0'
sudo installer -pkg "$new" -target /
sleep 10
# To macOS an unsigned upgrade is another program, which may not read the credential. The
# agent has to say so, and enrolling again has to work.
sudo wedgetail-agent status | tee "$work/status"
if ! grep -Eq '^credential: +stored in ' "$work/status"; then
  grep -q 'stored by another build' "$work/status"
  grep -q 'enrol --force' "$work/status"
fi
printf '%s' "$token" | sudo wedgetail-agent enrol --force --token-stdin
sudo wedgetail-agent status | grep -E '^credential: +stored in '
wait_received 'after enrolling again'
sudo "$root/packaging/macos/uninstall.sh" --purge
