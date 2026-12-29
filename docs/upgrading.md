# Upgrading from 0.1.0

Upgrade every Windows host, and every Mac on which `/usr/local/bin` does not belong to `root`, as
soon as you can: 0.1.0 has a security problem on both.

- **Windows:** any user of the host could add a rule file, and so stop the agent or change what
  it collects.
- **macOS:** the agent ran as root from `/usr/local/bin`. Homebrew gives that folder to a user on
  Intel Macs, and other software may as well. That user, or a program they run, could replace the
  agent.

On every system, 0.1.0 sent some secrets that a `redact` pattern should have removed:

- in log files written in UTF-16, as SQL Server and Windows PowerShell 5.1 do, patterns did not match;
- a secret that was escaped in the log, for example with `\"` or `\u0068` in JSON, was missed: in the
  line, in the `fields` a parser made of it, and in the names of those fields.

If you have a rule with `redact` for such logs, treat the secrets in them as sent: change
them, and look for them in the events you already have. Upgrading does not remove those.

`agent.toml`, `rules.d`, the disk buffer and the agent's position in every log are kept on all
systems, so events written during the upgrade are collected once. Linux and Windows hosts stay
enrolled. **Macs have to be enrolled again** (see [macOS](#macos)).

A `state_dir` that is not an absolute path, or has `.` or `..` in it, is no longer accepted. The
agent does not start with a configuration it refuses: if you set `state_dir`, look at it before you
upgrade. `wedgetail-agent check-config` names any problem. The packages run it first: if it finds
one, the old version goes on running. On Linux and macOS it does so until you correct the
configuration and restart the agent, and the output of the installer (on macOS
`/var/log/install.log`) says so.

Upgrade one host of each kind first, and look at `wedgetail-agent status`: the agent should be
`running`, the credential `stored`, and `last sent` recent.

## Linux

```sh
sudo dpkg -i wedgetail-agent_<v>_<arch>.deb        # Debian, Ubuntu
sudo dnf install ./wedgetail-agent-<v>.<arch>.rpm  # RHEL, Rocky, Alma
```

- The service is restarted if it was running and the new version accepts the configuration.
- The .deb no longer asks about `agent.toml`; the one it ships is
  `/usr/share/wedgetail-agent/agent.toml`. The .rpm leaves the new one next to yours as
  `agent.toml.rpmnew`.
- If you installed the recommended audit rules, copy
  [`presets/linux/audit.rules`](../presets/linux/audit.rules) again and load it (the commands are
  at its top). The old file stops loading at the first rule a host cannot have, for example on a
  host without `/etc/ssh`, which leaves out the program execution rules at its end. The new one also
  watches more places that start programs, and the configuration of syslog and of the agent.

## Windows

```powershell
msiexec /i wedgetail-agent-<v>-x86_64.msi /qn /l*v upgrade.log
```

- No property is needed. The service is started again, which the 0.1.0 installer did not do on an
  upgrade.
- If the new version refuses the configuration the upgrade fails with exit code 1603 and the old
  version is put back. `upgrade.log` has the reason, in lines starting `Wedgetail:`.
- Before you upgrade, look in `%ProgramData%\Wedgetail\rules.d` for files you did not put there.
  The installer closes the folder to other users and gives such files to Administrators, but does
  not delete them. Afterwards, search the log for `Wedgetail: warning:`, which names them.
- The install fails if `%ProgramData%\Wedgetail`, `rules.d` or a file in it is a link. Replace the
  link with what it leads to.

## macOS

```sh
ls -ld /usr/local/bin        # exposed if this does not belong to root
sudo installer -pkg wedgetail-agent-<v>-universal.pkg -target /
sudo wedgetail-agent enrol --force < token.txt
```

- **Enrol again.** Releases are not signed yet, and macOS lets only the build that stored the
  credential read it. Until then the agent goes on collecting and keeps what it cannot send, up to
  `buffer_max_mb`. The host gets a new entry in the console: revoke the old one. See
  [enrolment.md](enrolment.md#where-the-credential-is-kept).
- The agent now runs from `/Library/Application Support/Wedgetail/bin/wedgetail-agent`.
  `/usr/local/bin/wedgetail-agent` is a link to it for the command line.
- Full Disk Access has to be granted again, to the new path. The sample
  [profile](../packaging/macos/wedgetail-agent-pppc.mobileconfig) names it.

## What you will notice

- A rule that can read none of its files is shown as `error` in `status` and in the heartbeat. As
  installed that is usually `linux-core.btmp`, and `linux-auditd.audit` where auditd runs. Grant
  the access or disable the rule ([presets/linux.md](presets/linux.md#permissions)).
- An event over 256 KiB is cut to fit and marked `attrs.truncated`, not dropped.
- When redaction finds a secret in a parsed line that the raw line only held escaped, the raw line
  is left out: `body` is null and `attrs.body_removed` is set.
- A line in which redaction finds an escaped secret and that no parser reads is sent without its
  escapes.
- A log file that was truncated, or replaced, while the agent was stopped is read from its start even
  if it has grown past where the agent was up to.
- If a log was rotated more than once while the agent was stopped, the files in between are read too,
  unless they are compressed. At the first start of the new version that needs the file that 0.1.0 read
  last to be there still, not compressed either.
- The same goes for logs that were rotated more than once while the agent could not write to a full disk.
  A named log lost the files in between, although they were still there.
- Rules that match thousands of files, more than 4,096 over `max_open_files`, read as many as the agent can
  follow. They got no further than the first `max_open_files`.
- With logrotate's `copytruncate`, lines written just before the truncation are read from the copy.
  A glob that matches the copy (`app.log*`) no longer sends the whole of it again.
- A log file that is created while the agent is stopped, such as a new day's, is read from its start.
  With `start_at = "end"`, the default, what it held when the agent started was left out. This starts
  with the second start of the new version.
- On Linux hosts with systemd 252 or older, such as RHEL 8 and 9, a rule that reads the journal no
  longer misses its first event after a reboot if the journal is kept in memory.
- On Linux, a rule that reads the files of auditd, rsyslog or another syslog service is shown as
  `error` while that service is stopped, as nothing would arrive.
- With `multiline`, the lines of the last event before a `copytruncate` are no longer sent twice.
- An event of the Linux audit log that was sent just before a restart or reload is no longer sent a
  second time, in part or whole.
- A long argument of a program in the Linux audit log, such as a script given to `sh -c`, arrives whole
  as `a1`, not in pieces as `a1[0]`, `a1[1]` and so on.
- On Windows, a rule whose log was cleared or made anew while the agent was stopped reads all that
  is in it.
- On Windows, a channel that is switched on while the agent runs, such as Task Scheduler history, is
  read without a reload. One that is switched off is reported in `status` and in the heartbeat.
- `presets = ["auto"]` picks up auditd or Sysmon also if it is started or installed after the agent.
  When that happens the agent reloads its configuration.
- UTF-16 log files arrive as readable text, so filters and parsers for them start to match. The first
  line of a UTF-8 file that starts with a byte order mark arrives without it.
- Only one agent runs with a state directory. `wedgetail-agent run` by hand ends with `another agent
  is running` until the service is stopped.
- A `4xx` reply that is not JSON, such as a proxy's or firewall's error page, no longer makes the
  agent drop the batch. It keeps the events and tries again, and `status` shows the reason.
- A damaged file in the disk buffer no longer keeps the agent from starting, or from sending. The log says
  which, and events may be sent twice or, if they were in that file, be lost.
- **SSH logins to Macs were not collected before.** `sshd` logs them at a level that
  `macos-core.auth` did not ask for. They have a rule of their own now, `macos-core.sshd`, which also
  has the other `sshd` messages that were in `macos-core.auth`: add it if you list that rule in
  `disable_rules` or in searches.
- Your `agent.toml` is not changed, and three of the example rules in the one 0.1.0 came with read
  what the presets read as well: `ssh`, `win-rdp` and `mac-ssh`. If you switched one of them on,
  delete it: its events are sent twice.
- Two examples in the guides for 0.1.0 left out more than they said. If you copied
  `site-gatekeeper` or `site-gatekeeper-blocks` for macOS and switched `macos-core.gatekeeper` off,
  that host reports no XProtect malware detections. `site-windows-logon` lacks 4647 and the Kerberos
  events. Copy them again from [macOS](presets/macos.md#tuning) and
  [Windows](presets/windows.md#changing-a-preset).
- New rule `linux-core.services`: systemd's messages when a firewall, auditd, syslog or another
  security service is started, stopped or killed, or ends by itself.
- `linux-core.timers` now also finds timers and transient units (`systemd-run`) on RHEL 8 and 9, where
  systemd writes their description and not their name, and those that a user adds without root
  (`systemctl --user`). Journal events have two more fields, `UNIT` and `USER_UNIT`: the unit that a
  message of systemd is about.
- Lines of web access logs with spaces in the user name or path, or that were cut, have their fields. The
  parsers `nginx_combined` and `apache_combined` also read the `common` format.
- If files of the disk buffer, or all of it, are removed while the agent runs, only the unsent events in them
  are lost. What came later was lost too until now, and without its directory the agent could neither store
  nor send events until it was restarted.
- On Linux and macOS the agent starts again when it is ended with `kill`. Stop it with `systemctl stop` or
  `launchctl bootout`.
- New rules `windows-security.groups` and `windows-security.trusts`, and, in the preset for domain
  controllers, `windows-security-dc.computers`: security groups, domain trusts and computer accounts
  that are created, changed or deleted.
- New Windows events in the rules there were: SID history added to an account, the restore mode
  password of a domain controller set, logon and user rights granted, a full Security log, more
  changes of audit, Kerberos and firewall settings, packages loaded by LSA, and directory objects
  moved, undeleted and deleted. Services that crashed or were killed, scripts, COM objects and packaged
  apps blocked by App Control, and App Control policies loaded.
- New preset `windows-security-ca`, selected by `"auto"` on a certification authority (Active Directory
  Certificate Services): certificates requested and issued, and changes of the CA and its templates. It
  needs an audit policy and the CA's audit filter; see [the recommended
  policy](../presets/windows/recommended-audit-policy.md).
- New preset `windows-application`: Windows Installer packages installed and removed, programs that
  crashed, and from SQL Server failed logins and changed settings.
- New rule `windows-security.time`: the clock changed by something other than the Windows Time service.
- New rule `windows-defender.blocked`: what attack surface reduction, controlled folder access and
  network protection blocked.
- `windows-system.service-stopped` knows the names that Defender and the firewall have on Windows Server
  2016 and 2019.
- On Macs, events logged while the agent itself was suspended for more than three seconds, by someone or by a
  busy host, are read again from the system's log. They were lost without a word.
- On Macs whose clock was ahead and set back, a restart again reads what was logged while the agent was
  stopped.
- `macos-core.tcc` no longer sends requests in which a program only asks whether it may, and
  `macos-core.persistence` leaves out what is written each time an app starts. On Macs with such programs
  that was most of what the agent sent.
- `macos-core.install` parses programs with a space in their name, such as Software Update, and the lines
  written while macOS is upgraded: in one real file those were a fifth. Messages of several lines in
  `/var/log/system.log` arrive as one event.
- New setting for rules, [`exclude_group`](rules.md#rule-common-fields), which drops events that belong
  together.
- New rule `macos-core.accounts`: accounts and groups created, changed and deleted on Macs, and the
  program that did it. macOS hides their names.
- New preset `windows-openssh`, selected by `"auto"` where OpenSSH for Windows is installed: SSH logins,
  with the address they came from.
- New preset `windows-powershell-core`, selected by `"auto"` where PowerShell 7 has registered its log. If
  you have a rule of your own for `PowerShellCore/Operational`, as the guide advised, delete it: its
  events are sent twice.
- The preset `linux-containers` has new rules for CRI-O, Podman, k3s and RKE2, and reads the API server
  audit logs of the last two.
- The end of a longer apt run, and entries with a comment, have fields now (`end_date`, `error`,
  `comment`, `disappeared`), not a `parse_error`.
- New events: members removed from Windows security groups and renamed accounts (4729, 4733, 4757,
  4781), package changes from dnf 5, and from Sysmon and Defender what was left out so far, such as
  WMI persistence, tampering with either of them, and items put back from quarantine.
- `wedgetail-agent status` says when `agent.toml` or a rule file is invalid, as the agent would not start
  again with it.
- On Linux, a certificate authority that is added or replaced on the host is trusted without a restart of
  the agent. The packages recommend `ca-certificates`.
- The agent writes to the disk at most five times a second, not once or more for each rule that has
  something. A slow disk is no longer kept busy by a trickle of events.
- The Ansible role puts the files back as they were if the agent refuses the new configuration. They were
  left there before, and the agent would not have started again.
- In the agent's own log, further lines of a message are indented and control characters are written as
  escapes.
- A full batch gets through on a slow link too. It was given up after two minutes before, and sent again
  without end on links of less than about 70 kbit/s.
- Windows 11 is reported as Windows 11, and the addresses in the heartbeat follow the host.
