# Do what the Windows presets are for on this machine, and look for each event in the buffer of the
# installed agent. For CI only: it changes the audit policy and PowerShell logging, and makes and
# removes a service, a scheduled task, a firewall rule and a WMI subscription. Never run it on a real
# host: it clears its Security and System logs. Nothing is sent: there is no such endpoint.

$ErrorActionPreference = 'Stop'
$data = "$env:ProgramData\Wedgetail"
$run = "wtci$(Get-Random -Maximum 999999)"
$work = Join-Path $env:RUNNER_TEMP $run
New-Item -ItemType Directory -Force $work | Out-Null

# What docs/presets/windows.md recommends. The agent never changes any of it.
foreach ($guid in '0CCE9215', '0CCE922B', '0CCE9211', '0CCE9227', '0CCE9232') {
    auditpol /set "/subcategory:{$guid-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for $guid" }
}
reg add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
reg add 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f | Out-Null
# PowerShell 7 has a log and a policy of its own.
if (-not (Get-WinEvent -ListLog 'PowerShellCore/Operational' -ErrorAction SilentlyContinue)) {
    Write-Host 'registering the log of PowerShell 7'
    & "$PSHOME\RegisterManifest.ps1"
}
reg add 'HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging' /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f | Out-Null
# Off while the agent subscribes, and on once it runs.
$tasks = 'Microsoft-Windows-TaskScheduler/Operational'
wevtutil sl $tasks /e:false
Set-Content -Path "$data\agent.toml" -Value 'endpoint = "https://ingest.example.invalid"' -Encoding utf8NoBOM
sc.exe control WedgetailAgent paramchange | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'the agent could not be told to reload' }
Start-Sleep -Seconds 10
wevtutil sl $tasks /e:true
if ($LASTEXITCODE -ne 0) { throw "could not switch $tasks on" }

cmd /c "net use \\127.0.0.1\IPC$ /user:$run-nobody Wrong-Passw0rd-1 >nul 2>&1"
cmd /c "echo $run-process >nul"
sc.exe create "$run-service" binPath= 'C:\Windows\System32\cmd.exe /c exit 0' | Out-Null
sc.exe delete "$run-service" | Out-Null
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c exit 0'
Register-ScheduledTask -TaskName "$run-task" -Action $action | Out-Null
Unregister-ScheduledTask -TaskName "$run-task" -Confirm:$false
New-NetFirewallRule -DisplayName "$run-firewall" -Direction Inbound -Protocol TCP -LocalPort 4444 -Action Allow | Out-Null
Remove-NetFirewallRule -DisplayName "$run-firewall"
# Long enough to be logged in several parts.
$lines = @("# $run-script-start") + (1..1500 | ForEach-Object { "`$wtLine$_ = 'line $_ of a script that is long enough to be split'" }) + @("# $run-script-end")
Set-Content -Path "$work\big.ps1" -Value $lines
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$work\big.ps1"
pwsh.exe -NoProfile -Command "'$run-pwsh'" | Out-Null
# Windows Server 2025 comes with an SSH server, which is off.
$ssh = [bool](Get-Service sshd -ErrorAction SilentlyContinue)
$sshAccepted = $false
if ($ssh) {
    Set-Service sshd -StartupType Manual
    Start-Service sshd
    $options = '-n', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=NUL'
    & "$env:SystemRoot\System32\OpenSSH\ssh.exe" @options -o BatchMode=yes "$run-ssh@127.0.0.1" exit
    Write-Host "the SSH login ended with $LASTEXITCODE, as it should"
    # And one that is accepted: ssh asks a program for the password.
    $secret = 'Aa1!' + [guid]::NewGuid().ToString('N')
    New-LocalUser -Name "$run-in" -Password (ConvertTo-SecureString $secret -AsPlainText -Force) | Out-Null
    # Who may log in, on Windows Server 2025.
    Add-LocalGroupMember -Group 'OpenSSH Users' -Member "$run-in" -ErrorAction SilentlyContinue
    Set-Content "$work\askpass.cmd" "@echo $secret"
    $env:SSH_ASKPASS = "$work\askpass.cmd"
    $env:SSH_ASKPASS_REQUIRE = 'force'
    & "$env:SystemRoot\System32\OpenSSH\ssh.exe" @options -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 "$run-in@127.0.0.1" exit
    $sshAccepted = $LASTEXITCODE -eq 0
    Write-Host "the SSH login with a password was accepted: $sshAccepted ($LASTEXITCODE)"
    Remove-Item "$work\askpass.cmd", Env:SSH_ASKPASS, Env:SSH_ASKPASS_REQUIRE
    # docs/presets/windows.md says that these do not have the address.
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625 } -MaxEvents 200 | ForEach-Object {
        $logon = @{}
        ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $logon[$_.Name] = $_.'#text' }
        if ($logon.TargetUserName -like "$run-*" -and $logon.ProcessName -like '*ssh*') {
            Write-Host "logon event $($_.Id) of the SSH login: type $($logon.LogonType), address '$($logon.IpAddress)', port '$($logon.IpPort)'"
        }
    }
} else { Write-Host 'no SSH server here' }
# A program that WMI would start: a way to stay on a host. The filter never matches.
$in = @{ Namespace = 'root/subscription' }
$filter = New-CimInstance @in -ClassName __EventFilter -Property @{
    Name = "$run-filter"; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'
    Query = "SELECT * FROM __InstanceCreationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = '$run.exe'"
}
$consumer = New-CimInstance @in -ClassName CommandLineEventConsumer -Property @{
    Name = "$run-consumer"; CommandLineTemplate = 'cmd.exe /c exit 0'
}
$binding = New-CimInstance @in -ClassName __FilterToConsumerBinding -Property @{ Filter = [ref]$filter; Consumer = [ref]$consumer }
Start-Sleep -Seconds 2
$binding, $consumer, $filter | Remove-CimInstance
# Not stopped but killed. Windows starts it again. Not every image runs it.
$spooler = (Get-CimInstance Win32_Service -Filter "Name='Spooler'").ProcessId
if ($spooler) { Stop-Process -Id $spooler -Force } else { Write-Host 'no print spooler here' }
# A package with one file in it.
Set-Content "$work\package.wxs" @"
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">
  <Package Name="$run-package" Manufacturer="Example" Version="1.0.0" UpgradeCode="$([guid]::NewGuid())">
    <StandardDirectory Id="ProgramFiles6432Folder">
      <Directory Id="PackageFolder" Name="$run-package"><Component><File Source="$work\package.wxs" /></Component></Directory>
    </StandardDirectory>
  </Package>
</Wix>
"@
wix build "$work\package.wxs" -o "$work\$run-package.msi"
if ($LASTEXITCODE -ne 0) { throw 'wix build failed' }
foreach ($operation in '/i', '/x') {
    $p = Start-Process msiexec -ArgumentList $operation, "$work\$run-package.msi", '/qn' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec $operation ended with $($p.ExitCode)" }
}
# There is no SQL Server here. This is an event with the source and the id of a named instance.
[Diagnostics.EventLog]::CreateEventSource("MSSQL`$$run", 'Application')
[Diagnostics.EventLog]::WriteEntry("MSSQL`$$run", "$run-setting", 'Information', 15457)
# By a user, not by the Windows Time service.
Set-Date -Adjust 0:0:1 | Out-Null
# Not every session may use BITS.
$bits = $true
try {
    Start-BitsTransfer -DisplayName "$run-bits" -Destination "$work\sums" `
        -Source 'https://github.com/yumaitau/wedgetail-agents/releases/download/v0.1.0/SHA256SUMS'
} catch { $bits = $false; Write-Host "no BITS transfer here: $_" }

# What malware does first where it can. Defender may be off here: then Windows logs nothing.
$defender = $false
try {
    Add-MpPreference -ExclusionPath "C:\$run-excluded"
    Remove-MpPreference -ExclusionPath "C:\$run-excluded"
    Start-Sleep -Seconds 3
    $defender = [bool](Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 5007 } -MaxEvents 20 |
        Where-Object { $_.ToXml().Contains("$run-excluded") })
} catch { Write-Host "no Defender here: $_" }
Write-Host "Windows logged the Defender exclusion: $defender"

$expected = @(
    @('a failed logon', 'windows-security.logon', 4625, "$run-nobody"),
    @('a program and its command line', 'windows-security.process', 4688, "$run-process"),
    @('a new service, in Security', 'windows-security.services', 4697, "$run-service"),
    @('a new service, in System', 'windows-system.core', 7045, "$run-service"),
    @('a new scheduled task, in Security', 'windows-security.services', 4698, "$run-task"),
    @('a new scheduled task, in its own log', 'windows-operational.task-scheduler', 106, "$run-task"),
    @('a new firewall rule, in Security', 'windows-security.policy', 4946, "$run-firewall"),
    @('a new firewall rule, in its own log', 'windows-operational.firewall', $null, "$run-firewall"),
    @('a WMI subscription', 'windows-operational.wmi', 5861, "$run-consumer"),
    @('a script, whole', 'windows-powershell.operational', 4104, "$run-script-end"),
    @('PowerShell started', 'windows-powershell.classic', 400, 'big.ps1'),
    @('a package opened', 'windows-application.software', 1040, "$run-package.msi"),
    @('a package installed', 'windows-application.software', 1033, "$run-package"),
    @('a package removed', 'windows-application.software', 1034, "$run-package"),
    @('an event of SQL Server', 'windows-application.sql-server', 15457, "$run-setting"),
    @('the clock changed', 'windows-security.time', 4616, 'pwsh.exe'),
    @('a script in PowerShell 7', 'windows-powershell-core.operational', 4104, "$run-pwsh")
)
if ($defender) { $expected += , @('a Defender exclusion', 'windows-defender.operational', 5007, "$run-excluded") }
if ($sshAccepted) { $expected += , @('an accepted SSH login', 'windows-openssh.operational', 4, "Accepted password for $run-in from 127.0.0.1") }
if ($ssh) { $expected += , @('a refused SSH login', 'windows-openssh.operational', 4, "$run-ssh from 127.0.0.1") }
if ($spooler) { $expected += , @('a service that was killed', 'windows-system.core', $null, '"param1":"Print Spooler"') }
if ($bits) { $expected += , @('a BITS transfer', 'windows-operational.bits', 59, "$run-bits") }

function Collected {
    foreach ($segment in Get-ChildItem "$data\state\buffer" -Filter *.seg) {
        $file = [IO.File]::Open($segment.FullName, 'Open', 'Read', 'ReadWrite, Delete')
        try { [IO.StreamReader]::new($file).ReadToEnd() -split '(?=\{"v":1,)' } finally { $file.Dispose() }
    }
}
function Find($events, $want) {
    $rule, $id, $text = $want[1..3]
    $events | Where-Object {
        $_.Contains("`"rule_id`":`"$rule`"") -and $_.Contains($text) -and ($null -eq $id -or $_.Contains("`"EventID`":$id,"))
    }
}
# Wait for all that is expected, and return the events that were looked through.
function WaitForAll($expected, $words) {
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 3
        $events = @(Collected | Where-Object { $event = $_; $words | Where-Object { $event.Contains($_) } })
        $missing = @($expected | Where-Object { -not (Find $events $_) })
    } while ($missing -and (Get-Date) -lt $deadline)
    foreach ($want in $expected) { Write-Host "$(@(Find $events $want).Count) x $($want[0]) ($($want[1]), $($want[2]))" }
    if ($missing) {
        Get-Content "$data\state\agent.log" -Tail 40
        throw "not collected: $(($missing | ForEach-Object { $_[0] }) -join '; ')"
    }
    $events
}
$events = WaitForAll $expected $run, 'big.ps1', 'Print Spooler', 'windows-security.time'
# Windows refuses filters that are too long.
$status = Get-Content "$data\state\status.json" -Raw | ConvertFrom-Json
$stopped = $status.collectors | Where-Object { $_.rule_id -eq 'windows-system.service-stopped' }
if ($stopped.state -ne 'running') { throw "the rule for stopped services is $($stopped.state): $($stopped.last_error)" }
# What the agent uses. It starts no other processes.
$agent = Get-Process wedgetail-agent
$before = $agent.TotalProcessorTime
Start-Sleep -Seconds 30
$agent.Refresh()
Write-Host ('CPU over 30 s without much to do: {0:N0} ms' -f ($agent.TotalProcessorTime - $before).TotalMilliseconds)
Write-Host ('since its start: {0:N1} s of CPU in {1:N0} s, {2:N0} MB working set, {3:N0} MB at most, {4:N0} MB private' -f `
    $agent.TotalProcessorTime.TotalSeconds, ((Get-Date) - $agent.StartTime).TotalSeconds,
    ($agent.WorkingSet64 / 1MB), ($agent.PeakWorkingSet64 / 1MB), ($agent.PrivateMemorySize64 / 1MB))
# As someone would who wants to go unseen. The subscription lives through it.
wevtutil sl $tasks /e:false
wevtutil sl $tasks /e:true
Register-ScheduledTask -TaskName "$run-toggled" -Action $action | Out-Null
Unregister-ScheduledTask -TaskName "$run-toggled" -Confirm:$false
Start-Sleep -Seconds 20
$toggled = @(Collected | Where-Object { $_.Contains("$run-toggled") -and $_.Contains('"rule_id":"windows-operational.task-scheduler"') })
Write-Host "after switching the channel off and on at once: $($toggled.Count) events"
if (-not $toggled) { throw 'nothing was collected after switching the channel off and on at once' }
# Left off, it is reported until it is on again.
function WaitForState($state) {
    $deadline = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Seconds 2
        # It may be replaced while it is read.
        try { $status = Get-Content "$data\state\status.json" -Raw | ConvertFrom-Json } catch { continue }
        $rule = $status.collectors | Where-Object { $_.rule_id -eq 'windows-operational.task-scheduler' }
        if ($rule.state -eq $state) { Write-Host "the rule is $state (last error: $($rule.last_error))"; return $rule }
    } while ((Get-Date) -lt $deadline)
    throw "the rule of the channel is $($rule.state), not $state"
}
wevtutil sl $tasks /e:false
$rule = WaitForState 'error'
if ($rule.last_error -notlike '*was switched off*') { throw "another error: $($rule.last_error)" }
# A restart does not hide it.
Stop-Service WedgetailAgent
Remove-Item "$data\state\status.json" -Force
Start-Service WedgetailAgent
$rule = WaitForState 'error'
if ($rule.last_error -notlike '*was switched off*') { throw "another error after a restart: $($rule.last_error)" }
wevtutil sl $tasks /e:true
WaitForState 'running' | Out-Null
$script = @(Find $events $expected[9])
if ($script.Count -ne 1 -or -not $script[0].Contains("$run-script-start") -or -not $script[0].Contains('"script_block_parts"')) {
    throw "the script did not arrive once, whole and put together from its parts ($($script.Count) events)"
}

# Stop the agent, clear the logs and do something: what comes after the clearing must not be lost.
Stop-Service WedgetailAgent
foreach ($log in 'Security', 'System') {
    wevtutil cl $log
    if ($LASTEXITCODE -ne 0) { throw "could not clear $log" }
}
sc.exe create "$run-after" binPath= 'C:\Windows\System32\cmd.exe /c exit 0' | Out-Null
sc.exe delete "$run-after" | Out-Null
Start-Service WedgetailAgent
WaitForAll @(
    @('the Security log cleared', 'windows-security.policy', 1102, 'LogFileCleared'),
    @('the System log cleared', 'windows-system.core', 104, 'LogFileCleared'),
    @('a new service after that, in Security', 'windows-security.services', 4697, "$run-after"),
    @('a new service after that, in System', 'windows-system.core', 7045, "$run-after")
) "$run-after", 'LogFileCleared' | Out-Null
# The same while the agent reads them.
function CountCleared($rule) {
    @(Collected | Where-Object { $_.Contains("`"rule_id`":`"$rule`"") -and $_.Contains('LogFileCleared') }).Count
}
$cleared = 'windows-security.policy', 'windows-system.core'
$before = $cleared | ForEach-Object { CountCleared $_ }
foreach ($log in 'Security', 'System') {
    wevtutil cl $log
    if ($LASTEXITCODE -ne 0) { throw "could not clear $log" }
}
sc.exe create "$run-live" binPath= 'C:\Windows\System32\cmd.exe /c exit 0' | Out-Null
sc.exe delete "$run-live" | Out-Null
WaitForAll @(
    @('a new service after clearing Security while it is read', 'windows-security.services', 4697, "$run-live"),
    @('a new service after clearing System while it is read', 'windows-system.core', 7045, "$run-live")
) "$run-live" | Out-Null
foreach ($i in 0, 1) {
    if ((CountCleared $cleared[$i]) -le $before[$i]) { throw "$($cleared[$i]) did not report that the log was cleared" }
}
Remove-Item $work -Recurse -Force
