<#
  Mutation testing for the Windows toolkit (PowerShell 7).

  Applies ONE small defect at a time to chosen functions of CyberPatriot-Toolkit.ps1, runs a test command against the
  mutated copy, and records killed (the tests failed) or survived (they still passed). Score = killed / (killed + survived).

  Mutants (found with the PowerShell parser, applied to a COPY, never to the real file):
    negate-if      if (cond)            -> if (-not (cond))
    flip-operator  -eq <-> -ne, -like <-> -notlike, -match <-> -notmatch, -in <-> -notin, -gt/-le, -ge/-lt, -and <-> -or
    drop-call      a statement that is one command (Remove-*, Disable-*, Uninstall-App, Move-ToQuarantine, net, sc.exe, ...) is deleted
    empty-pattern  a top-level pattern/list variable ($BadSoftware, $BadServices, ...) is emptied

  -Tests 'new'  runs tests/Run-Pester.ps1 against the mutant (CP_TOOLKIT points at it).
  -Tests 'old'  runs windows/tests/Test-AuditPreview.ps1 -Toolkit <mutant>. It reads and writes real machine state
                (HKCU test key, C:\cp-preview-test), so run it only on a disposable machine (the CI runner).
  -Tests 'both' runs both; a mutant is killed if either fails.

  Run:  pwsh tests/mutation/Invoke-Mutation.ps1 -Tests new -Sample 60 -Seed 1 -Out tests/out/mut-new.json
#>
param(
    [ValidateSet('new', 'old', 'both')][string]$Tests = 'new',
    [int]$Sample = 60, [int]$Seed = 1, [int]$Workers = 4, [int]$TimeoutSec = 240,
    [string]$Toolkit = (Join-Path $PSScriptRoot '..\..\windows\CyberPatriot-Toolkit.ps1'),
    [string]$Out = '',
    [string]$Shell = $(if ($IsWindows -and (Get-Command powershell.exe -ErrorAction SilentlyContinue)) { 'powershell.exe' } else { 'pwsh' }),   # the toolkit targets Windows PowerShell 5.1, so the tests run in it
    [switch]$List
)
$Toolkit = (Resolve-Path $Toolkit).Path
# Windows PowerShell started from PowerShell 7 inherits 7's module path and then cannot load its own modules
# ('Microsoft.PowerShell.Security could not be loaded'): give children the Windows PowerShell 5.1 path.
$modPath = $null
if ($Shell -like 'powershell*' -and $IsWindows) {
    $modPath = (@("$env:USERPROFILE\Documents\WindowsPowerShell\Modules", [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')) | Where-Object { $_ }) -join ';'
    $env:PSModulePath = $modPath
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Functions = 'Use-CpConfig', 'Test-CpConfig', 'Protect-Service', 'Test-SharingNeeded', 'CanDestroy', 'Test-Required', 'Test-RemoveListed', 'Get-ProgramVerdict', 'Remove-BadSoftware',
    'Uninstall-App', 'Test-KeptPath', 'Get-BadFileHits', 'Test-AutoDeleteFile', 'Find-BadFiles', 'Invoke-UserAudit', 'Sync-Group', 'Set-Services', 'Set-ForensicsAnswers', 'Get-ScoredStart',
    'Get-QuestionText', 'Get-AutoAnswer', 'Resolve-QuestionPath', 'Test-CredentialLines', 'Read-PolFile', 'Get-BadPolEntries', 'Remove-BadPolEntries', 'Remove-DefenderPolicyExclusions',
    'Set-PasswordPolicy', 'Set-SecurityOptions', 'Select-Items', 'Get-AccountNames'
$Variables = 'BadSoftware', 'RmmPattern', 'BadServices', 'GoodServices', 'ToolFilePattern', 'CredLineRe', 'MediaExt', 'SuspectName', 'SensitivePattern', 'GamePattern', 'KeepShares'
$Drop = '^(Remove-|Disable-|Enable-|Stop-|Start-|Set-|New-|Move-|Uninstall-App|Move-ToQuarantine|net|sc\.exe|Add-|Write-Error|Sync-Group|Protect-Service|Remove-StaleFirewallRules|Disable-FtpAnonymous)'
$OpMap = @{ eq = 'ne'; ne = 'eq'; ieq = 'ine'; ine = 'ieq'; like = 'notlike'; notlike = 'like'; match = 'notmatch'; notmatch = 'match'; in = 'notin'; notin = 'in'; gt = 'le'; le = 'gt'; ge = 'lt'; lt = 'ge'; and = 'or'; or = 'and' }

$src = [IO.File]::ReadAllText($Toolkit)
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
$mutants = [Collections.Generic.List[object]]::new()
function Add-Mutant($kind, $ext, $repl, $fn) {
    $mutants.Add([pscustomobject]@{ Kind = $kind; Func = $fn; Line = $ext.StartLineNumber; From = ($ext.Text -replace '\s+', ' ').Substring(0, [Math]::Min(80, ($ext.Text -replace '\s+', ' ').Length)); To = $repl; Start = $ext.StartOffset; End = $ext.EndOffset; Result = '' })
}
foreach ($s in $ast.EndBlock.Statements) {
    if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in $Functions) {
        $fn = $s.Name
        foreach ($n in $s.Body.FindAll({ $true }, $true)) {
            if ($n -is [System.Management.Automation.Language.IfStatementAst]) {
                foreach ($c in $n.Clauses) { Add-Mutant 'negate-if' $c.Item1.Extent "-not ($($c.Item1.Extent.Text))" $fn }
            } elseif ($n -is [System.Management.Automation.Language.BinaryExpressionAst]) {
                $raw = $n.Operator.ToString().ToLower()
                $k2 = if ($OpMap.ContainsKey($raw)) { $raw } elseif ($raw.Length -gt 1 -and $OpMap.ContainsKey($raw.Substring(1))) { $raw.Substring(1) } else { $null }
                if ($k2) {
                    $e = $n.ErrorPosition
                    Add-Mutant 'flip-operator' $e ('-' + $OpMap[$k2]) $fn
                }
            } elseif ($n -is [System.Management.Automation.Language.PipelineAst] -and $n.PipelineElements.Count -eq 1 -and $n.PipelineElements[0] -is [System.Management.Automation.Language.CommandAst] -and $n.Parent -is [System.Management.Automation.Language.StatementBlockAst]) {
                $name = $n.PipelineElements[0].GetCommandName()
                if ($name -and $name -match $Drop) { Add-Mutant 'drop-call' $n.Extent '$null' $fn }
            }
        }
    } elseif ($s -is [System.Management.Automation.Language.AssignmentStatementAst]) {
        $nm = $s.Left.Extent.Text.TrimStart('$')
        if ($nm -in $Variables) { $empty = if ($s.Right.Extent.Text -match '^\s*[''"]') { "''" } elseif ($s.Right.Extent.Text -match '^\s*\[ordered\]|^\s*@\{') { '@{}' } else { '@()' }; Add-Mutant 'empty-pattern' $s.Right.Extent $empty "`$$nm" }
    }
}
"{0} mutants available" -f $mutants.Count
if ($List) { $mutants | Group-Object Kind | ForEach-Object { "{0,-14} {1}" -f $_.Name, $_.Count }; return }
# Control: the unmutated toolkit must pass, otherwise every mutant would count as killed.
$ctl = @()
if ($Tests -in 'new', 'both') { $ctl += , @('-NoProfile', '-File', (Join-Path $root 'tests\Run-Pester.ps1'), '-Path', (Join-Path $root 'tests\pester'), '-Toolkit', $Toolkit) }
if ($Tests -in 'old', 'both') { $ctl += , @('-NoProfile', '-File', (Join-Path $root 'windows\tests\Test-AuditPreview.ps1'), '-Toolkit', $Toolkit) }
foreach ($c in $ctl) {
    $so = [IO.Path]::GetTempFileName(); $se = [IO.Path]::GetTempFileName()
    $p = Start-Process $Shell -ArgumentList @($c | ForEach-Object { '"' + $_ + '"' }) -PassThru -WindowStyle Hidden -RedirectStandardOutput $so -RedirectStandardError $se
    if (-not $p.WaitForExit(600000) -or $p.ExitCode -ne 0) { throw "control run failed on the unmutated toolkit: $($c -join ' ')`n$((Get-Content $so -Tail 25) -join "`n")`n$((Get-Content $se -Tail 25) -join "`n")" }
}
$rng = [Random]::new($Seed)
$pick = @($mutants | Sort-Object { $rng.Next() } | Select-Object -First $Sample)

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("cpmut-" + [guid]::NewGuid().ToString('N').Substring(0, 8)); New-Item -ItemType Directory $tmp | Out-Null
$i = 0; foreach ($m in $pick) { $m | Add-Member -NotePropertyName Id -NotePropertyValue (++$i) -Force }
$results = $pick | ForEach-Object -ThrottleLimit $Workers -Parallel {
    $m = $_; $Shell = $using:Shell; $modPath = $using:modPath; if ($modPath) { $env:PSModulePath = $modPath }   # each parallel runspace puts PowerShell 7's paths back
    $src = $using:src; $tmp = $using:tmp; $Tests = $using:Tests; $root = $using:root; $TimeoutSec = $using:TimeoutSec
    $mut = $src.Substring(0, $m.Start) + $m.To + $src.Substring($m.End)
    $dir = Join-Path $tmp "m$($m.Id)"; New-Item -ItemType Directory $dir | Out-Null
    $file = Join-Path $dir 'CyberPatriot-Toolkit.ps1'; [IO.File]::WriteAllText($file, $mut, (New-Object Text.UTF8Encoding $true))
    $errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$errs)
    if ($errs) { $m.Result = 'compile'; return $m }
    $cmds = @()
    if ($Tests -in 'new', 'both') { $cmds += , @('-NoProfile', '-File', (Join-Path $root 'tests\Run-Pester.ps1'), '-Path', (Join-Path $root 'tests\pester'), '-Toolkit', $file) }
    if ($Tests -in 'old', 'both') { $cmds += , @('-NoProfile', '-File', (Join-Path $root 'windows\tests\Test-AuditPreview.ps1'), '-Toolkit', $file) }
    $m.Result = 'survived'
    foreach ($c in $cmds) {
        $p = Start-Process $Shell -ArgumentList @($c | ForEach-Object { '"' + $_ + '"' }) -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $dir 'out.txt') -RedirectStandardError (Join-Path $dir 'err.txt')
        if (-not $p.WaitForExit($TimeoutSec * 1000)) { $p.Kill($true); $m.Result = 'timeout'; break }
        if ($p.ExitCode -ne 0) {
            $m.Result = 'killed'
            # keep the first failing line so a mutant killed by the environment (not by a test) can be told apart
            $m | Add-Member -NotePropertyName Why -NotePropertyValue ((@(Get-Content (Join-Path $dir 'out.txt') -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(FAIL|BLOCK|CONTAINER|      )' } | Select-Object -First 3) + @(Get-Content (Join-Path $dir 'err.txt') -ErrorAction SilentlyContinue | Select-Object -First 2)) -join ' | ') -Force
            break
        }
    }
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    $m
}
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
$count = $results | Group-Object Result -AsHashTable -AsString
function C($k) { if ($count -and $count[$k]) { $count[$k].Count } else { 0 } }
$killed = (C 'killed') + (C 'timeout'); $den = $killed + (C 'survived')
$score = if ($den) { [Math]::Round(100 * $killed / $den, 1) } else { 0 }
"sampled {0}: killed {1}, timeout {2}, survived {3}, compile-error {4} => score {5}%" -f $results.Count, (C 'killed'), (C 'timeout'), (C 'survived'), (C 'compile'), $score
"by function:"
$results | Where-Object { $_.Result -in 'killed', 'timeout', 'survived' } | Group-Object Func | ForEach-Object { "  {0,-34} killed {1,3} / {2,3}" -f $_.Name, @($_.Group | Where-Object { $_.Result -ne 'survived' }).Count, $_.Count }
if ($Out) { [pscustomobject]@{ tests = $Tests; seed = $Seed; counts = @{ killed = (C 'killed'); timeout = (C 'timeout'); survived = (C 'survived'); compile = (C 'compile') }; score = $score; mutants = @($results | Sort-Object Id | Select-Object Id, Kind, Func, Line, From, To, Result, Why) } | ConvertTo-Json -Depth 5 | Set-Content $Out }
