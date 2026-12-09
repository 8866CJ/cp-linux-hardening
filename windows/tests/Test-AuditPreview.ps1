# Read-only check of the -Audit preview helpers.  Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditPreview.ps1
# Loads only those functions from the toolkit: no admin rights needed. Creates and removes C:\cp-preview-test, nothing else.
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$fns = 'Test-Suspect', 'Get-RunEntries', 'Test-SuspectRun', 'Test-SuspectTask', 'Get-StartupItems', 'Get-WmiPersistence',
       'Get-BadFileHits', 'Test-AutoDeleteFile', 'Test-KeptPath', 'Get-SensitiveHits', 'Test-AutoQuarantineSensitive', 'Set-Reg', 'Test-Desired', 'Save-Desired', 'Read-Desired',
       'Get-LaunchPaths', 'Test-ScriptLauncher', 'Get-FileTrust', 'Get-ServiceExe', 'Test-SuspectService', 'Get-SuspectServices', 'Get-ProgramVerdict',
       'Test-Required', 'Test-RemoveListed', 'Get-IfeoDebuggers', 'Get-AccessibilityFakes', 'Get-Listeners', 'Get-Installed'
$vars = 'SuspectCmd', 'TrustedExe', 'RunKeys', 'WmiDefault', 'MediaExt', 'ImageExt', 'SuspectName', 'SuspectExt', 'NotScanned',
        'ToolFilePattern', 'TextExt', 'SensitivePattern', 'SensitiveName', 'BadSoftware', 'GamePattern', 'RemoteToolPattern', 'Desired',
        'RmmPattern', 'LaunchTrusted', 'ScriptExtRx', 'ServiceKeep', 'GoodServices', 'BadServices', 'CodeExt', 'script:SigCache'
foreach ($a in $ast.EndBlock.Statements) {
    if ($a -is [System.Management.Automation.Language.AssignmentStatementAst] -and $a.Left.VariablePath.UserPath -in $vars) { . ([scriptblock]::Create($a.Extent.Text)) }
    if ($a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $fns) { . ([scriptblock]::Create($a.Extent.Text)) }
}
$missing = $fns | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) }
if ($missing) { throw "not loaded: $missing" }
$script:warned = @(); function Warn($m) { $script:warned += $m }; function Ok($m) {}; function Info($m) {}

$Cfg = @{ KeepPaths = @(); Shares = @(); QuarantineSensitiveInShares = $true; RequiredApps = @(); RemoveSoftware = @(); CriticalServices = @() }
$t = Join-Path $env:SystemDrive\ 'cp-preview-test'; Remove-Item $t -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory "$t\Users\cal\Desktop", "$t\Users\bob\Music", "$t\ClientFiles", "$t\Games\Pinball", "$t\Users\bob\Saved Games" | Out-Null
Set-Content "$t\Games\Pinball\Pinball.exe" 'x'
Set-Content "$t\Users\bob\Saved Games\desktop.ini" 'x'
Set-Content "$t\Users\cal\Desktop\irs-portal-logins.txt" '# do not share!!'
Set-Content "$t\Users\bob\Music\beach-mix.mp3" 'x'
Set-Content "$t\ClientFiles\intake-call-recording.mp3" 'x'
Set-Content "$t\Users\cal\Desktop\notes.txt" 'nothing to see'

$hits = @(Get-BadFileHits @($t) $false)
$del = @($hits | Where-Object { Test-AutoDeleteFile $_ } | ForEach-Object { $_.File.Name })
"bad-file hits: $(@($hits | ForEach-Object { $_.File.Name }) -join ', ')   auto-delete: $($del -join ', ')"
if ($del -notcontains 'beach-mix.mp3' -or $del -notcontains 'intake-call-recording.mp3') { throw 'media not picked for deletion without KeepPaths' }
if ($del -notcontains 'Pinball.exe') { throw 'loose game not picked for deletion' }
if ($del -contains 'desktop.ini') { throw 'Saved Games desktop.ini picked for deletion' }
$Cfg.KeepPaths = @("$t\ClientFiles")
$del = @($hits | Where-Object { Test-AutoDeleteFile $_ } | ForEach-Object { $_.File.Name })
"with KeepPaths ClientFiles, auto-delete: $($del -join ', ')"
if ($del -contains 'intake-call-recording.mp3') { throw 'KeepPaths file would be deleted' }

$sens = @(Get-SensitiveHits @("$t\Users"))
"sensitive hits: $(@($sens | ForEach-Object { $_.File.Name }) -join ', ')"
if (@($sens | ForEach-Object { $_.File.Name }) -notcontains 'irs-portal-logins.txt') { throw 'login file not found' }
if (-not (Test-AutoQuarantineSensitive $sens[0] @("$t\Users"))) { throw 'login file under an auto root not quarantined' }
if (Test-AutoQuarantineSensitive $sens[0] @("$t\Shares")) { throw 'quarantined outside the auto roots' }
"login file: quarantined under C:\Users-style root, only reported elsewhere"

$run = @(Get-RunEntries); "this PC: $($run.Count) Run entries, suspect: $(@($run | Where-Object { Test-SuspectRun $_ } | ForEach-Object { $_.Name }) -join ', ')"
$tasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and (Test-SuspectTask $_) }); "this PC: suspect tasks: $($tasks.Count)"
"this PC: startup items: $(@(Get-StartupItems).Count)   WMI subscriptions: $(@(Get-WmiPersistence).Count)"
Remove-Item $t -Recurse -Force

# Script launchers: cmd/powershell/wscript are trusted, the script they run is not when it is outside Windows / Program Files.
function Expect($what, $got, $want) { if ([bool]$got -ne $want) { throw "launcher check failed ($what): got $got" } }
Expect 'cmd /c ProgramData cmd' (Test-ScriptLauncher 'C:\Windows\System32\cmd.exe /c C:\ProgramData\x.cmd') $true
Expect 'powershell -File Public ps1' (Test-ScriptLauncher 'powershell.exe -NoProfile -File C:\Users\Public\x.ps1') $true
Expect 'wscript js' (Test-ScriptLauncher 'wscript.exe "C:\Tools\a.js"') $true
Expect 'env var vbs' (Test-ScriptLauncher '%ProgramData%\x.vbs') $true
Expect 'wsf' (Test-ScriptLauncher 'cmd.exe /c C:\Games\run.wsf') $true
Expect 'script in Program Files' (Test-ScriptLauncher 'cmd.exe /c "C:\Program Files\Vendor\u.cmd"') $false
Expect 'script in Windows' (Test-ScriptLauncher 'cmd.exe /c C:\Windows\Temp\x.cmd') $false
Expect 'Bluefire script' (Test-ScriptLauncher 'cmd.exe /c C:\Bluefire\engine.cmd') $false
Expect 'svchost' (Test-ScriptLauncher 'C:\Windows\System32\svchost.exe -k netsvcs') $false
Expect 'data file' (Test-ScriptLauncher 'cmd.exe /c type C:\tools\data.json') $false
Expect 'Run entry with script' (Test-SuspectRun ([pscustomobject]@{ Name = 'u'; Cmd = 'cmd.exe /c C:\ProgramData\u.wsf' })) $true
Expect 'Run entry Bluefire' (Test-SuspectRun ([pscustomobject]@{ Name = 'BluefireStart'; Cmd = 'C:\Bluefire\start.exe' })) $false
$tk = { param($path, $args1, $name = 'x') [pscustomobject]@{ TaskPath = '\'; TaskName = $name; Actions = @([pscustomobject]@{ Execute = $path; Arguments = $args1 }) } }
Expect 'task script' (Test-SuspectTask (& $tk 'cmd.exe' '/c C:\ProgramData\x.wsf')) $true
Expect 'task Windows exe' (Test-SuspectTask (& $tk 'C:\Windows\System32\defrag.exe' '-c')) $false
Expect 'task Bluefire' (Test-SuspectTask (& $tk 'cmd.exe' '/c C:\Bluefire\x.cmd' 'BluefireTask')) $false
"launchers: scripts outside Windows / Program Files flagged, Windows, Program Files and Bluefire not"

# Backdoor services (fake Win32_Service objects).
$sv = { param($name, $path, $type = 'Own Process') [pscustomobject]@{ Name = $name; DisplayName = $name; PathName = $path; ServiceType = $type } }
Expect 'service script' (Test-SuspectService (& $sv 'upd' 'cmd.exe /c C:\ProgramData\x.js')) $true
Expect 'service exe in ProgramData' (Test-SuspectService (& $sv 'upd' '"C:\ProgramData\svc\update.exe" -run')) $true
Expect 'service exe in user folder' (Test-SuspectService (& $sv 'upd' 'C:\Users\Public\svc.exe')) $true
Expect 'VMware Tools' (Test-SuspectService (& $sv 'VMTools' '"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe"')) $false
Expect 'Bluefire engine' (Test-SuspectService (& $sv 'BluefireEngine' 'C:\Bluefire\engine.exe')) $false
Expect 'driver' (Test-SuspectService (& $sv 'drv' 'C:\Temp\d.sys' 'Kernel Driver')) $false
Expect 'svchost' (Test-SuspectService (& $sv 'Spooler2' 'C:\Windows\system32\svchost.exe -k netsvcs')) $false
Expect 'missing exe in Program Files' (Test-SuspectService (& $sv 'vend' '"C:\Program Files\NoSuchVendor\x.exe"')) $false
$Cfg.CriticalServices = @('upd'); Expect 'critical service' (Test-SuspectService (& $sv 'upd' 'C:\ProgramData\x.exe')) $false; $Cfg.CriticalServices = @()
$Cfg.RequiredApps = @('Acme Backup'); Expect 'required app service' (Test-SuspectService (& $sv 'acme' '"C:\ProgramData\Acme Backup\a.exe"')) $false; $Cfg.RequiredApps = @()
$svs = @(Get-SuspectServices); "this PC: suspect services: $(@($svs | ForEach-Object { $_.Name }) -join ', ')"
"services: script / odd-location services flagged; VMware, Bluefire, drivers, critical and required not"

# Every installed program gets a verdict.
$Cfg.RequiredApps = @('7-Zip'); $Cfg.RemoveSoftware = @('Acme Toy')
foreach ($c in @(@('7-Zip 24.05', 'KEEP'), @('Wireshark 4.2', 'REMOVE'), @('Steam', 'REMOVE'), @('Acme Toy Plus', 'REMOVE'), @('Notepad++', 'UNKNOWN'), @('Microsoft Edge', 'UNKNOWN'), @('VMware Tools', 'UNKNOWN'))) {
    if ((Get-ProgramVerdict $c[0]) -ne $c[1]) { throw "verdict for $($c[0]): $(Get-ProgramVerdict $c[0]), want $($c[1])" }
}
$Cfg.RequiredApps = @('Wireshark'); if ((Get-ProgramVerdict 'Wireshark 4.2') -ne 'KEEP') { throw 'required prohibited app not KEEP' }
$Cfg.RequiredApps = @(); $Cfg.RemoveSoftware = @()
"verdicts: KEEP / REMOVE / UNKNOWN as expected"

# Games: names that must match, business software that must not.
foreach ($g in 'Solitaire Collection', 'FreeCell', 'SteamLibrary', 'Minecraft', 'Games', 'GOG Galaxy', 'Epic Games', 'itch', 'Roblox Player', 'Supertux', 'Pinball', 'SpaceCadet', 'Solitaire Deluxe', 'Mahjong Titans', 'Minesweeper Classic', 'Chess Titans') { if ($g -notmatch $GamePattern) { throw "game not matched: $g" } }
foreach ($g in 'Microsoft Office', 'QuickBooks', 'Adobe Reader', 'OriginLab', 'Zoom', 'Notepad++', 'LibreOffice', '7-Zip', 'Sage 50', 'Python311', 'Steamship Billing') { if ($g -match $GamePattern) { throw "business software matched as a game: $g" } }
$gt = Join-Path $env:SystemDrive\ 'cp-preview-test2'; Remove-Item $gt -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory "$gt\Shared", "$gt\Games\Chess" | Out-Null; Set-Content "$gt\Shared\readme.txt" 'x'; Set-Content "$gt\Games\Chess\chess.exe" 'x'
if (@(Get-ChildItem $gt\Shared -Recurse -File -Force | Where-Object { $_.Extension -in $CodeExt }).Count) { throw 'folder without exe/script counted as a program' }
if (-not @(Get-ChildItem $gt\Games -Recurse -File -Force | Where-Object { $_.Extension -in $CodeExt }).Count) { throw 'game folder with an exe not seen' }
Remove-Item $gt -Recurse -Force
"games: pattern ok, folders without executables are skipped"
"this PC: IFEO debuggers: $(@(Get-IfeoDebuggers).Count)   replaced accessibility tools: $(@(Get-AccessibilityFakes).Count)   listeners running a script: $(@(Get-Listeners 1 0 | Where-Object { $_.Scripts.Count }).Count)"

# Verify: what the run set is re-read; a reverted value is reported with its fix (HKCU test key, removed after).
$k = 'HKCU:\Software\cp-verify-test'
Set-Reg $k Probe 1 'test value'
$script:warned = @(); Test-Desired
if ($script:warned) { throw "fresh setting reported as not set: $script:warned" }
Set-ItemProperty $k Probe 0
$script:warned = @(); Test-Desired
if (-not ($script:warned -match 'NOT SET: test value .*fix: ')) { throw "reverted setting not reported: $script:warned" }
# -Verify reloads the saved list: every entry must come back as its own setting (PS 5.1 ConvertFrom-Json quirk).
$Here = Join-Path $env:TEMP 'cp-desired-test'; New-Item -ItemType Directory -Force $Here | Out-Null
$Desired.Add([pscustomobject]@{ Kind = 'svc'; Name = 'cp-no-such-service' })
$n = $Desired.Count; Save-Desired; $Desired.Clear(); Read-Desired (Join-Path $Here 'cp-desired.json')
if ($Desired.Count -ne $n -or $Desired[0].Name -ne 'Probe' -or $Desired[-1].Kind -ne 'svc') { throw "saved settings did not reload one by one: $($Desired.Count) of $n" }
$script:warned = @(); Test-Desired
if (-not ($script:warned -match 'NOT SET: test value .*fix: ')) { throw "reloaded settings not re-checked: $script:warned" }
Remove-Item $Here -Recurse -Force
Remove-Item $k -Recurse -Force
"verify: a reverted setting is reported with its fix command"
'ALL CHECKS PASSED'

