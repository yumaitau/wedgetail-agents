#!/bin/bash
# Rotate logs with the real logrotate in the ways it knows, while the agent runs and while it is
# stopped, and look for each line in the agent's buffer: all there, and none twice. For CI.
#
#   logrotate.sh <wedgetail-agent>
set -euo pipefail
agent=$(realpath "$1")
here=$(dirname "$(realpath "$0")")
dir=$(mktemp -d)
dir=$(realpath "$dir")
# The agent does not read logs in the directory of its configuration.
mkdir "$dir/etc" "$dir/log"
pid=
finish() {
  code=$?
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  if [ $code != 0 ]; then
    ls -li "$dir"/log/*/
    cat "$dir/agent.log"
  fi
  rm -r "${dir:?}"
  exit $code
}
trap finish EXIT
kinds="copy copy-glob copy-dated rename rename-glob"
{
  echo 'endpoint = "https://ingest.example.invalid"'
  echo "state_dir = \"$dir/state\""
  for kind in $kinds; do
    case $kind in *-*) paths="app.log*" ;; *) paths="app.log" ;; esac
    printf '[[rule]]\nid = "%s"\ntype = "file"\npaths = ["%s"]\nexclude = ["*.gz"]\n' "$kind" "$dir/log/$kind/$paths"
  done
} > "$dir/etc/agent.toml"
for kind in $kinds; do
  mkdir "$dir/log/$kind"
  touch "$dir/log/$kind/app.log"
  # Compressing what was rotated before frees its inode number for the next file.
  case $kind in
    copy) how="copytruncate" ;;
    copy-glob) how="copytruncate; compress; delaycompress" ;;
    copy-dated) how="copytruncate; dateext; dateformat -%Y%m%d-%s" ;;
    rename) how="create" ;;
    rename-glob) how="create; compress; delaycompress" ;;
  esac
  {
    printf '%s {\n  rotate 20\n' "$dir/log/$kind/app.log"
    echo "  $how" | tr ';' '\n'
    echo "}"
  } > "$dir/logrotate-$kind.conf"
done
cat "$dir"/logrotate-*.conf > "$dir/logrotate.conf"
# A file that is compressed before the agent sees it is lost to it, so these are not rotated twice.
rm "$dir"/logrotate-*-glob.conf
cat "$dir"/logrotate-*.conf > "$dir/logrotate-again.conf"
chmod 600 "$dir/etc/agent.toml" "$dir"/logrotate*.conf

start() {
  "$agent" --config "$dir/etc/agent.toml" run >> "$dir/agent.log" 2>&1 &
  pid=$!
  sleep 2
  kill -0 "$pid"
}
stop() {
  kill "$pid"
  wait "$pid" || true
}
n=0
burst() {
  for _ in 1 2 3; do
    n=$((n + 1))
    for kind in $kinds; do echo "line $n of $kind" >> "$dir/log/$kind/app.log"; done
  done
}
rotate() { logrotate --force --state "$dir/logrotate.state" "$dir/$1.conf"; }

start
for round in 1 2 3 4 5 6; do
  burst
  sleep 1
  if [ $((round % 2)) = 0 ]; then stop; fi
  # Not read yet when the file is rotated.
  burst
  rotate logrotate
  if [ $((round % 2)) = 0 ]; then
    # A file that comes and goes while the agent is stopped. The dated names have seconds.
    sleep 1.1
    burst
    rotate logrotate-again
  fi
  # More than was in it before, sometimes.
  for _ in $(seq $((round % 3 + 1))); do burst; done
  if [ $((round % 2)) = 0 ]; then start; fi
  # Globs are looked at every 5 seconds.
  sleep 6
done
stop
failed=
for kind in $kinds; do
  cat "$dir"/state/buffer/*.seg | python3 "$here/buffered.py" "$kind" | sort -k2n > "$dir/got"
  seq "$n" | sed "s/.*/line & of $kind/" > "$dir/want"
  if diff "$dir/want" "$dir/got" > "$dir/diff"; then
    echo "$kind: all $n lines, once each"
  else
    echo "$kind: these are missing (<) or there twice (>):"
    cat "$dir/diff"
    failed=1
  fi
done
test -z "$failed"
