#!/usr/bin/env python3
"""Print the `body` of every event of one rule in the agent's buffer, for CI.

    cat <state>/buffer/*.seg | buffered.py <rule id>
"""
import json
import sys

data = sys.stdin.buffer.read().decode("utf-8", "replace")
decoder, i = json.JSONDecoder(), 0
while (i := data.find('{"v":1,', i)) >= 0:
    try:
        event, i = decoder.raw_decode(data, i)
    except ValueError:
        i += 1
        continue
    if event["rule_id"] == sys.argv[1]:
        print(event["body"])
