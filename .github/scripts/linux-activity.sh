#!/bin/bash
# Edit a crontab, run something from a timer, make the kernel log a crash, and install and remove a
# package on this Debian or Ubuntu host, and look for each in the buffer of the agent that runs here
# with the linux-core preset. For CI.
set -euxo pipefail
token="wt-activity-$RANDOM"
echo "0 0 1 1 * echo $token" | crontab -
crontab -r
unit=$(sudo systemd-run --on-active=1 true 2>&1 | grep -oE 'run-[A-Za-z0-9-]+\.timer' | head -n 1)
if [ "$(uname -m)" = x86_64 ]; then
  sysctl debug.exception-trace kernel.printk
  sudo sysctl -w debug.exception-trace=1
  crash="wtcrash$RANDOM"
  dir=$(mktemp -d)
  echo 'int main(void) { *(volatile int *)0 = 1; }' | gcc -x c -o "$dir/$crash" -
  "$dir/$crash" || true
  rm -r "$dir"
  crash="$crash["
else
  # The kernel logs no crash by default on ARM. The journal takes what is before the colon for the
  # name of the program.
  crash=$token
  echo "wt: segfault at 0 $crash" | sudo tee /dev/kmsg
fi
sudo apt-get install -y hello
sudo apt-get purge -y hello
python3 - "$crash" "$unit" "$(id -un)" <<'PY'
import json, subprocess, sys, time
crash, unit, user = sys.argv[1:]
def events():
    data = subprocess.run(["sudo", "sh", "-c", "cat /var/lib/wedgetail-agent/buffer/*.seg"], capture_output=True, check=True).stdout.decode("utf-8", "replace")
    decoder, at = json.JSONDecoder(), 0
    while (at := data.find('{"v":1,', at)) >= 0:
        try:
            event, at = decoder.raw_decode(data, at)
            yield event
        except ValueError:
            at += 1
wanted = {
    "a crontab that was replaced": ("linux-core.cron.journald", lambda f: f"({user}) REPLACE ({user})" in str(f.get("MESSAGE"))),
    "a transient timer": ("linux-core.timers", lambda f: unit in str(f.get("MESSAGE"))),
    "a crash the kernel logged": ("linux-core.kernel", lambda f: crash in str(f.get("MESSAGE")) and "segfault at " in str(f.get("MESSAGE"))),
    "a package installed, by dpkg": ("linux-core.dpkg", lambda f: (f["action"], f["package"]) == ("install", "hello")),
    "a package removed, by dpkg": ("linux-core.dpkg", lambda f: (f["action"], f["package"]) in [("remove", "hello"), ("purge", "hello")]),
    "a package installed, by apt": ("linux-core.apt", lambda f: "hello" in f.get("install", "") and "apt-get install -y hello" in f["command_line"]),
    "a package purged, by apt": ("linux-core.apt", lambda f: "hello" in f.get("purge", "") and "apt-get purge -y hello" in f["command_line"]),
}
started = time.time()
while True:
    found, bad = {}, []
    for event in events():
        if not event["rule_id"].startswith("linux-core."):
            continue
        if "parse_error" in event["attrs"]:
            bad.append(event)
            continue
        for name, (rule, matches) in wanted.items():
            if event["rule_id"] == rule and matches(event["fields"]):
                found[name] = found.get(name, 0) + 1
    missing = [name for name in wanted if name not in found]
    if not missing or time.time() - started > 60:
        break
    time.sleep(2)
print(f"after {time.time() - started:.0f} s:", found)
if "a crash the kernel logged" in missing:
    for command in ["dmesg", "journalctl -k -o json --no-pager"]:
        lines = subprocess.run(["sudo", *command.split()], capture_output=True).stdout.decode("utf-8", "replace").splitlines()
        print(command, len(lines), [line for line in lines if crash in line][:2])
assert not bad, bad[:3]
assert not missing, missing
PY
