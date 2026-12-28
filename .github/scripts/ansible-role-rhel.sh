#!/usr/bin/env bash
# The wedgetail_agent Ansible role against a RHEL container with systemd, over SSH, for CI only. It has
# a user `ci` with sudo, sshd, and an agent already.
#
#   .github/scripts/ansible-role-rhel.sh <container> <newer .rpm>
set -euo pipefail
box=$1
rpm=$(realpath "$2")
cd "$(dirname "$0")/../../ansible"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
section() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
on_box() { docker exec "$box" "$@"; }

ssh-keygen -q -t ed25519 -N '' -f "$work/key"
on_box install -d -m 700 -o ci -g ci /home/ci/.ssh
docker cp -q "$work/key.pub" "$box:/home/ci/.ssh/authorized_keys"
on_box sh -c 'chown ci:ci /home/ci/.ssh/authorized_keys && chmod 600 /home/ci/.ssh/authorized_keys && systemctl start sshd && rm -f /run/nologin'
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$box")
export ANSIBLE_HOST_KEY_CHECKING=False
playbook() {
  ansible-playbook -i "$address," -u ci --private-key "$work/key" tests/test.yml \
    -e wedgetail_agent_version=0.1.0 -e wedgetail_agent_endpoint=https://ingest.example.invalid "$@"
}
unchanged() {
  playbook "$@" | tee "$work/run.log"
  grep -Eq "$address +: ok=[0-9]+ +changed=0 +unreachable=0 +failed=0" "$work/run.log" \
    || fail "the run with ${*:-no other variables} changed something"
}
version() { on_box rpm -q --qf '%{VERSION}' wedgetail-agent; }

gone=(-e wedgetail_agent_state=absent -e wedgetail_agent_purge=true)
removed() {
  if version >/dev/null; then fail 'the package is still installed'; fi
  if on_box id wedgetail-agent >/dev/null 2>&1; then fail 'the user is still there'; fi
  on_box sh -c 'test ! -e /etc/wedgetail-agent && test ! -e /var/lib/wedgetail-agent' || fail 'files are left'
}
section 'Remove and purge what is there'
playbook "${gone[@]}"
removed

section 'Install the published 0.1.0'
playbook
test "$(version)" = 0.1.0
on_box systemctl is-active wedgetail-agent
on_box systemctl is-enabled wedgetail-agent
test "$(on_box stat -c '%a %U %G' /etc/wedgetail-agent/agent.toml)" = '640 root wedgetail-agent'
unchanged

section 'Upgrade to this package'
new=(-e wedgetail_agent_package_src="$rpm" -e wedgetail_agent_sha256="$(sha256sum "$rpm" | cut -d' ' -f1)")
playbook "${new[@]}"
test "$(version)" = 999.0.0
on_box systemctl is-active wedgetail-agent
sleep 8
on_box wedgetail-agent status | tee "$work/status.log"
grep -Eq '^ +ci-journal +running' "$work/status.log" || fail 'a rule of the role does not run'
unchanged "${new[@]}"

section 'Remove and purge again'
playbook "${gone[@]}"
removed
unchanged "${gone[@]}"
echo PASS
