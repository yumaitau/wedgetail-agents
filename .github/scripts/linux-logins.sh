#!/bin/bash
# Log in, use sudo, and add and delete a user on this Linux host, and look for each in the buffer of
# the agent that runs here with the linux-core preset. For CI.
#
#   linux-logins.sh file       # the messages are read from /var/log/auth.log (or secure)
#   linux-logins.sh journald   # ... from the journal
#   linux-logins.sh messages   # ... from busybox's /var/log/messages (Alpine)
set -euxo pipefail
here=$(dirname "$0")
case "$1" in file) suffix= ;; journald | messages) suffix=.$1 ;; *) exit 2 ;; esac
for rule in sshd auth; do
  sudo wedgetail-agent status | grep -E "linux-core\.$rule$suffix +running"
done
token="wt-login-$RANDOM"
"$here/sshd-login.sh"
sudo /usr/bin/env echo "$token"
sudo useradd "$token"
sudo userdel "$token"
buffer() { sudo sh -c 'cat /var/lib/wedgetail-agent/buffer/*.seg'; }
for waited in $(seq 0 30); do
  if buffer | grep -a "delete user '$token'" >/dev/null; then break; fi
  sleep 1
done
echo "the last message was buffered within $((waited + 1)) s"
buffer > buffer.bin
python3 - "$token" "$suffix" <<'PY'
import collections, json, sys
token, suffix = sys.argv[1:]
data = open("buffer.bin", "rb").read().decode("utf-8", "replace")
decoder, messages, at = json.JSONDecoder(), collections.defaultdict(list), 0
while (at := data.find('{"v":1,', at)) >= 0:
    try:
        event, at = decoder.raw_decode(data, at)
    except ValueError:
        at += 1
        continue
    fields = event["fields"]
    if event["rule_id"].startswith(("linux-core.sshd", "linux-core.auth")):
        assert "parse_error" not in event["attrs"], event
        messages[event["rule_id"]].append(str(fields.get("message", fields.get("MESSAGE"))))
for rule, texts in messages.items():
    print(rule, collections.Counter(" ".join(t.split()[:2]) for t in texts).most_common(12))
assert set(messages) == {"linux-core.sshd" + suffix, "linux-core.auth" + suffix}, set(messages)
for rule, wanted in [
    ("sshd", "Accepted publickey for "),
    ("sshd", "Invalid user wt-nobody "),
    ("auth", f"COMMAND=/usr/bin/env echo {token}"),
    ("auth", f"new user: name={token},"),
    ("auth", f"delete user '{token}'"),
]:
    found = sum(wanted in text for text in messages[f"linux-core.{rule}{suffix}"])
    assert found == 1, f"{wanted!r} is there {found} times"
PY
rm buffer.bin
