#!/usr/bin/env bash
# The wedgetail_agent Ansible role against this Ubuntu machine, for CI only: it installs, upgrades and
# purges the agent. Nothing is enrolled or sent, as there is no server; ansible-e2e.sh has that part.
#
#   .github/scripts/ansible-role.sh <dir with the .deb>
#
# Needs ansible-playbook, and cosign where root finds it.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
deb=$(realpath "$1"/wedgetail-agent_*.deb)
cd "$root/ansible"
section() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# The published 0.1.0, unless other variables say otherwise.
playbook() {
  ansible-playbook tests/test.yml -e wedgetail_agent_version=0.1.0 \
    -e wedgetail_agent_cosign_verify=always \
    -e wedgetail_agent_endpoint=https://ingest.example.invalid "$@"
}
# Fails unless the play recap shows changed=0.
unchanged() {
  playbook "$@" | tee "$work/run.log"
  grep -Eq 'localhost +: ok=[0-9]+ +changed=0 +unreachable=0 +failed=0' "$work/run.log" \
    || fail "the run with ${*:-no other variables} changed something"
}
# refused <what the output has to say> <variables>
refused() {
  local says=$1
  shift
  if playbook "$@" > "$work/refused.log" 2>&1; then
    cat "$work/refused.log"; fail "accepted with $*"
  fi
  grep -Eq "$says" "$work/refused.log" || { cat "$work/refused.log"; fail "refused for another reason: $*"; }
  if dpkg -s wedgetail-agent >/dev/null 2>&1; then fail "installed with $*"; fi
}
agent_pid() { systemctl show -p MainPID --value wedgetail-agent; }

section 'A package with another checksum or signer is refused'
refused 'did not match|does not match its SHA-256' -e wedgetail_agent_sha256="$(printf '0%.0s' $(seq 64))"
refused 'failed to verify certificate identity|none of the expected identities' \
  -e '{"wedgetail_agent_cosign_identity_regexp": "^https://github\\.com/yumaitau/wedgetail-agents/\\.github/workflows/release\\.yml@refs/tags/v9\\.9\\.9$"}'

section 'Install the published 0.1.0, with its checksum and signature'
playbook
test "$(dpkg-query -W -f '${Version}' wedgetail-agent)" = 0.1.0-1
systemctl is-active wedgetail-agent
systemctl is-enabled wedgetail-agent
for file in agent.toml rules.d/ci-errors.toml; do
  test "$(sudo stat -c '%a %U %G' "/etc/wedgetail-agent/$file")" = '640 root wedgetail-agent'
done
section 'The same again changes nothing'
unchanged

section 'A configuration that only 0.1.0 accepts'
playbook -e '{"wedgetail_agent_settings": {"state_dir": "/var/lib/wedgetail-agent/../wedgetail-agent"}}'
systemctl is-active wedgetail-agent

section 'Upgrade to this package'
# The package does not replace the running agent, as the new one refuses that configuration. The role
# then corrects it, and has to see to the restart.
# With a version that is newer whatever the workspace says.
dpkg-deb -R "$deb" "$work/repack"
sed -i 's/^Version: .*/Version: 999.0.0-1/' "$work/repack/DEBIAN/control"
dpkg-deb --root-owner-group -b "$work/repack" "$work/new.deb"
new=(-e wedgetail_agent_package_src="$work/new.deb" -e wedgetail_agent_cosign_verify=never
  -e wedgetail_agent_sha256="$(sha256sum "$work/new.deb" | cut -d' ' -f1)")
playbook "${new[@]}"
test "$(dpkg-query -W -f '${Version}' wedgetail-agent)" = 999.0.0-1
systemctl is-active wedgetail-agent
sudo cmp "/proc/$(agent_pid)/exe" "$work/repack/usr/bin/wedgetail-agent"
unchanged "${new[@]}"
section 'A dry run of what is there changes nothing either'
unchanged "${new[@]}" --check

section 'A changed setting reloads the agent and does not restart it'
before=$(agent_pid)
sleep 8
playbook "${new[@]}" -e '{"wedgetail_agent_rules": [{"id": "ci-added", "type": "journald", "units": ["cron.service"]}]}'
sleep 8
test "$(agent_pid)" = "$before" || fail 'the agent was restarted'
sudo wedgetail-agent status | tee "$work/status.log"
grep -Eq '^ +ci-added +running' "$work/status.log" || fail 'the new rule does not run'
if grep -q '^ *ci-journal ' "$work/status.log"; then fail 'the removed rule still runs'; fi

section 'Remove and purge'
gone=(-e wedgetail_agent_state=absent -e wedgetail_agent_purge=true)
playbook "${gone[@]}"
if dpkg -s wedgetail-agent >/dev/null 2>&1; then fail 'the package is still installed'; fi
if id wedgetail-agent >/dev/null 2>&1; then fail 'the user is still there'; fi
for path in /etc/wedgetail-agent /var/lib/wedgetail-agent /usr/bin/wedgetail-agent /var/cache/wedgetail-agent-install; do
  test ! -e "$path" || fail "$path is still there"
done
unchanged "${gone[@]}"
sudo rm -r "$work"
echo PASS
