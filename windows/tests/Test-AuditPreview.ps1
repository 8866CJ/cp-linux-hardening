# Read-only check of the -Audit preview helpers.  Run: powershell -ExecutionPolicy Bypass -File .\tests\Test-AuditPreview.ps1
# Loads only those functions from the toolkit: no admin rights needed. Creates and removes C:\cp-preview-test, nothing else.
param([string]$Toolkit = (Join-Path (Split-Path $PSScriptRoot) 'CyberPatriot-Toolkit.ps1'))
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Toolkit, [ref]$null, [ref]$null)
$fns = 'Test-Suspect', 'Get-RunEntries', 'Test-SuspectRun', 'Test-SuspectTask', 'Get-StartupItems', 'Get-WmiPersistence',
       'Get-BadFileHits', 'Test-AutoDeleteFile', 'Test-KeptPath', 'Get-SensitiveHits', 'Test-AutoQuarantineSensitive'
$vars = 'SuspectCmd', 'TrustedExe', 'RunKeys', 'WmiDefault', 'MediaExt', 'ImageExt', 'SuspectName', 'SuspectExt', 'NotScanned',
        'ToolFilePattern', 'TextExt', 'SensitivePattern', 'SensitiveName', 'BadSoftware', 'GamePattern', 'RemoteToolPattern'
foreach ($a in $ast.EndBlock.Statements) {
    if ($a -is [System.Management.Automation.Language.AssignmentStatementAst] -and $a.Left.VariablePath.UserPath -in $vars) { . ([scriptblock]::Create($a.Extent.Text)) }
    if ($a -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -in $fns) { . ([scriptblock]::Create($a.Extent.Text)) }
}
$missing = $fns | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) }
if ($missing) { throw "not loaded: $missing" }
function Warn($m) {}

$Cfg = @{ KeepPaths = @(); Shares = @(); QuarantineSensitiveInShares = $true }
$t = Join-Path $env:SystemDrive\ 'cp-preview-test'; Remove-Item $t -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory "$t\Users\cal\Desktop", "$t\Users\bob\Music", "$t\ClientFiles" | Out-Null
Set-Content "$t\Users\cal\Desktop\irs-portal-logins.txt" '# do not share!!'
Set-Content "$t\Users\bob\Music\beach-mix.mp3" 'x'
Set-Content "$t\ClientFiles\intake-call-recording.mp3" 'x'
Set-Content "$t\Users\cal\Desktop\notes.txt" 'nothing to see'

$hits = @(Get-BadFileHits @($t) $false)
$del = @($hits | Where-Object { Test-AutoDeleteFile $_ } | ForEach-Object { $_.File.Name })
"bad-file hits: $(@($hits | ForEach-Object { $_.File.Name }) -join ', ')   auto-delete: $($del -join ', ')"
if ($del -notcontains 'beach-mix.mp3' -or $del -notcontains 'intake-call-recording.mp3') { throw 'media not picked for deletion without KeepPaths' }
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
'ALL CHECKS PASSED'

