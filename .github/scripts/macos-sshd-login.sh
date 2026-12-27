#!/bin/bash
# Log in to an sshd of our own, for CI: on the loopback interface, as the current user, with keys
# made for it. One login succeeds, one names a user there is not. What the system's own sshd does
# is not touched.
set -euo pipefail
dir=$(mktemp -d)
trap 'kill "$(cat "$dir/pid" 2>/dev/null)" 2>/dev/null || true; rm -rf "$dir"' EXIT
for key in host user; do ssh-keygen -q -t ed25519 -N '' -f "$dir/$key"; done
cat > "$dir/config" <<CONFIG
Port 52899
ListenAddress 127.0.0.1
HostKey $dir/host
AuthorizedKeysFile $dir/user.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile $dir/pid
ForceCommand /usr/bin/true
CONFIG
/usr/sbin/sshd -f "$dir/config"
sleep 1
login() {
  ssh -F /dev/null -p 52899 -i "$dir/user" -o IdentitiesOnly=yes -o IdentityAgent=none \
    -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "$1@127.0.0.1" true
}
login "$(id -un)"
if login wt-nobody 2>/dev/null; then echo "a user there is not could log in"; exit 1; fi
sleep 1
