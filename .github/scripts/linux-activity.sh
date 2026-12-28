#!/bin/bash
# Edit a crontab, run something from a timer, write to the kernel log, install and remove a package,
# and make a container on this Debian or Ubuntu host with Docker and Podman, and look for each in the
# buffer of the agent that runs here. For CI: it adds the container preset to the agent's configuration.
set -euxo pipefail
token="wt-activity-$RANDOM"
printf '[agent]\nendpoint = "https://ingest.example.invalid"\npresets = ["auto", "linux-containers"]\n' \
    | sudo tee /etc/wedgetail-agent/agent.toml
sudo systemctl reload wedgetail-agent
sleep 8
sudo wedgetail-agent status | grep -E 'linux-containers\.podman +running'
echo "0 0 1 1 * echo $token" | crontab -
crontab -r
unit=$(sudo systemd-run --on-active=1 true 2>&1 | grep -oE 'run-[A-Za-z0-9-]+\.timer' | head -n 1)
# The same without root, in the systemd that a user has of their own.
sudo loginctl enable-linger "$(id -un)"
XDG_RUNTIME_DIR=/run/user/$(id -u)
export XDG_RUNTIME_DIR
for _ in $(seq 30); do [ -S "$XDG_RUNTIME_DIR/bus" ] && break; sleep 1; done
user_unit=$(systemd-run --user --on-active=1 true 2>&1 | grep -oE 'run-[A-Za-z0-9-]+\.timer' | head -n 1)
# As the kernel would. A program that really crashes is not logged on every runner. The journal takes
# what is before the colon for the name of the program.
echo "wt: segfault at 0 $token" | sudo tee /dev/kmsg
# Stopped, as by someone who wants to go unseen. Nothing reads its files here.
sudo systemctl start rsyslog
sudo systemctl stop syslog.socket rsyslog
sudo apt-get install -y hello
sudo apt-get purge -y hello
sudo systemctl reload docker
# An image with nothing in it: there is nothing to download, and the container never runs.
tar -cf - -T /dev/null | sudo podman --events-backend=journald import - "localhost/$token"
sudo podman --events-backend=journald create --name "$token" \
    --label "note=a container health_status label" "localhost/$token" true
sudo podman rm "$token"
sudo podman rmi "localhost/$token"
python3 - "$token" "$unit" "$user_unit" "$(id -un)" <<'PY'
import json, re, subprocess, sys, time
token, unit, user_unit, user = sys.argv[1:]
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
    "a transient timer": ("linux-core.timers", lambda f: f.get("UNIT") == unit),
    "a transient timer of a user": ("linux-core.timers", lambda f: f.get("USER_UNIT") == user_unit),
    "a crash the kernel logged": ("linux-core.kernel", lambda f: f"segfault at 0 {token}" in str(f.get("MESSAGE"))),
    "a security service that was stopped": ("linux-core.services", lambda f: re.match(r"Stopped (rsyslog|System Logging)", str(f.get("MESSAGE")))),
    "a package installed, by dpkg": ("linux-core.dpkg", lambda f: (f["action"], f["package"]) == ("install", "hello")),
    "a package removed, by dpkg": ("linux-core.dpkg", lambda f: (f["action"], f["package"]) in [("remove", "hello"), ("purge", "hello")]),
    "a package installed, by apt": ("linux-core.apt", lambda f: "hello" in f.get("install", "") and "apt-get install -y hello" in f["command_line"]),
    "a package purged, by apt": ("linux-core.apt", lambda f: "hello" in f.get("purge", "") and "apt-get purge -y hello" in f["command_line"]),
    "Docker reloaded": ("linux-containers.docker", lambda f: "reload" in str(f.get("MESSAGE")).lower()),
    "a Podman container": ("linux-containers.podman", lambda f: "container create " in str(f.get("MESSAGE")) and token in f["MESSAGE"]),
}
started = time.time()
while True:
    found, bad = {}, []
    for event in events():
        if not event["rule_id"].startswith(("linux-core.", "linux-containers.")):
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
assert not bad, bad[:3]
assert not missing, missing
PY
# What the agent uses, with the journalctl processes it runs, which share the limits of its unit.
cgroup=/sys/fs/cgroup$(systemctl show -p ControlGroup --value wedgetail-agent)
cpu() { systemctl show -p CPUUsageNSec --value wedgetail-agent; }
before=$(cpu)
sleep 30
echo "CPU over 30 s without much to do: $((($(cpu) - before) / 1000000)) ms"
systemctl show wedgetail-agent -p TasksCurrent -p MemoryCurrent -p MemoryPeak -p CPUUsageNSec -p ActiveEnterTimestamp
sudo grep -E '^(anon|file|kernel) ' "$cgroup/memory.stat"
ps -o rss,time,args -p "$(paste -sd, "$cgroup/cgroup.procs")" | cut -c1-150
cat "$cgroup/memory.events"
# Never at its limit, and nothing was killed for it.
awk '$1 == "max" || $1 ~ /^oom/ { bad += $2 } END { exit bad > 0 }' "$cgroup/memory.events"
