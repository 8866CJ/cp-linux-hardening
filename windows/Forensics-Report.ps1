<#
  Forensics helper - READ ONLY, changes nothing.
  Reads every "Forensics Question*" file on the Desktop, pulls the evidence each question points at
  (files it names, hashes, decoded strings, SIDs, accounts), adds a short system summary, and opens it all
  in Notepad so it can be screenshotted and answered.

  Run:  powershell -ExecutionPolicy Bypass -File .\Forensics-Report.ps1
#>
param(
    [string]$QuestionDir = [Environment]::GetFolderPath('Desktop'),
    [string[]]$SearchRoots = @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Free -ne $null } | ForEach-Object { $_.Root })
)
$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path $QuestionDir ("Forensics-Report-{0:HHmmss}.txt" -f (Get-Date))
$skip = '\\Windows\\(WinSxS|servicing|assembly|Installer)\\|\\AppData\\Local\\(Microsoft|Packages)\\|\\cp-quarantine\\'
$lines = New-Object Collections.Generic.List[string]
function W($t = '') { $lines.Add("$t") }

# Every file on the searched drives, read once (name lookups and hash lookups reuse it).
$script:AllFiles = $null
function Get-AllFiles {
    if ($null -eq $script:AllFiles) {
        Write-Host '  Indexing files (a minute or two)...' -ForegroundColor Cyan
        $script:AllFiles = @(Get-ChildItem $SearchRoots -Recurse -File -Force | Where-Object { $_.FullName -notmatch $skip })
    }
    $script:AllFiles
}
function Get-Owner($p) { (Get-Acl -LiteralPath $p).Owner }
function Show-File($f, [switch]$Hashes) {
    W "    FILE  $($f.FullName)"
    W "          size $($f.Length) bytes | created $($f.CreationTime) | modified $($f.LastWriteTime) | owner $(Get-Owner $f.FullName)"
    if ($Hashes) { foreach ($a in 'MD5', 'SHA1', 'SHA256') { W ("          {0,-6} {1}" -f $a, (Get-FileHash -LiteralPath $f.FullName -Algorithm $a).Hash) } }
    $streams = @(Get-Item -LiteralPath $f.FullName -Stream * | Where-Object { $_.Stream -notin ':$DATA', 'Zone.Identifier' })
    foreach ($s in $streams) { W "          hidden stream '$($s.Stream)': $((Get-Content -LiteralPath $f.FullName -Stream $s.Stream -Raw) -replace '\s+', ' ')" }
}
function Show-Decoded($s) {
    try { $t = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)); if ($t -match '^[\x20-\x7E\r\n\t]+$') { W "    base64 '$s' -> $t" } } catch { }
    if ($s -match '^([0-9a-fA-F]{2}){4,}$' -and $s.Length -notin 32, 40, 64, 128) { W "    hex '$s' -> $(-join ($s -split '(..)' | Where-Object { $_ } | ForEach-Object { [char][Convert]::ToByte($_, 16) }))" }
    if ($s -match '^[01]{8}( [01]{8})+$') { W "    binary -> $(-join ($s -split ' ' | ForEach-Object { [char][Convert]::ToByte($_, 2) }))" }
}

$questions = @(Get-ChildItem -LiteralPath $QuestionDir -File | Where-Object { $_.Name -match '^Forensics?\s*Question' } | Sort-Object Name)
if (-not $questions) { Write-Host "No 'Forensics Question' files in $QuestionDir" -ForegroundColor Yellow }
$users = @(Get-LocalUser | ForEach-Object { $_.Name })

foreach ($q in $questions) {
    $text = Get-Content -LiteralPath $q.FullName -Raw
    W ('=' * 100); W $q.Name; W ('=' * 100)
    # The question itself (comment lines kept - they often hold the example answer format).
    $text -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { W "  $_" }
    W ''; W '  EVIDENCE'
    $body = ($text -split "`r?`n" | Where-Object { $_ -notmatch '^\s*ANSWER\s*:' }) -join "`n"
    $wantHash = $body -match '(?i)\b(hash|md5|sha-?1|sha-?256)\b'

    # Files the question names: quoted text and anything that looks like name.ext
    $names = @([regex]::Matches($body, '"([^"]{2,80})"|''([^'']{2,80})''|\b([\w\-]+\.[A-Za-z][A-Za-z0-9]{1,4})\b') |
        ForEach-Object { ($_.Groups[1..3] | Where-Object Success | Select-Object -First 1).Value.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($n in $names) {
        if ($n -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $n)) { $hits = @(Get-Item -LiteralPath $n -Force) }
        elseif ($n -match '\.\w{2,5}$') { $hits = @(Get-AllFiles | Where-Object { $_.Name -eq $n -or $_.Name -like "*$n*" } | Select-Object -First 10) }
        else { $hits = @() }
        foreach ($h in $hits) { if ($h -is [IO.FileInfo]) { Show-File $h -Hashes:$wantHash } else { W "    FOLDER $($h.FullName)  owner $(Get-Owner $h.FullName)" } }
        if ($n -match '\.\w{2,5}$' -and -not $hits) { W "    (no file named like '$n' found)" }
    }

    # Hashes given IN the question: find the file that has it
    foreach ($m in [regex]::Matches($body, '\b([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b')) {
        $h = $m.Value; $alg = @{ 32 = 'MD5'; 40 = 'SHA1'; 64 = 'SHA256' }[$h.Length]
        W "    Looking for a file with $alg $h ..."
        $match = Get-AllFiles | Where-Object { $_.Length -lt 200MB -and $_.FullName -notmatch '^[A-Za-z]:\\Windows\\' } | Where-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm $alg).Hash -eq $h } | Select-Object -First 3
        if ($match) { $match | ForEach-Object { Show-File $_ } } else { W '    (no file with that hash)' }
    }

    # Encoded strings: long base64 / hex / binary runs
    foreach ($m in [regex]::Matches($body, '[A-Za-z0-9+/]{12,}={0,2}|\b[01]{8}(?: [01]{8}){3,}')) { Show-Decoded $m.Value }

    # SIDs
    foreach ($m in [regex]::Matches($body, 'S-1-5-[\d-]+')) {
        W "    SID $($m.Value) = $(try { ([Security.Principal.SecurityIdentifier]$m.Value).Translate([Security.Principal.NTAccount]).Value } catch { 'unknown / deleted account' })"
    }

    # Accounts the question mentions
    foreach ($u in $users | Where-Object { $body -match "\b$([regex]::Escape($_))\b" }) {
        W "    ACCOUNT $u :"
        net user $u | Where-Object { $_ -match 'Full Name|Comment|Account active|Password last set|Last logon|Group Memberships|^\s+\*' } | ForEach-Object { W "      $($_.Trim())" }
    }
    W ''
}

# ---- Short system summary: what most questions end up asking about ----
W ('=' * 100); W 'SYSTEM SUMMARY'; W ('=' * 100)
W 'Local users (name, enabled, last logon, password last set, description):'
Get-LocalUser | ForEach-Object { W ("  {0,-16} {1,-6} {2,-22} {3,-22} {4}" -f $_.Name, $_.Enabled, $_.LastLogon, $_.PasswordLastSet, $_.Description) }
W 'Groups with members:'
Get-LocalGroup | ForEach-Object {
    $m = @(([ADSI]"WinNT://$env:COMPUTERNAME/$($_.Name),group").psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
    if ($m) { W ("  {0,-34} {1}" -f $_.Name, ($m -join ', ')) }
}
W 'Shares:'
Get-SmbShare | ForEach-Object { W ("  {0,-14} {1,-30} {2}" -f $_.Name, $_.Path, ((Get-SmbShareAccess -Name $_.Name | ForEach-Object { "$($_.AccountName)=$($_.AccessRight)" }) -join '; ')) }
W 'Scheduled tasks outside \Microsoft\:'
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { W "  $($_.TaskPath)$($_.TaskName) -> $($_.Actions.Execute) $($_.Actions.Arguments)" }
W 'Run keys:'
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
    (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { W "  $($_.Name) = $($_.Value)" }
}
W 'Listening TCP ports:'
Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object { $p = Get-Process -Id $_.OwningProcess; W ("  {0,-6} {1,-20} {2}" -f $_.LocalPort, $p.ProcessName, $p.Path) }
W 'Files changed in the last 14 days (outside Windows, Program Files, AppData):'
Get-AllFiles | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) -and $_.FullName -notmatch '\\(Windows|Program Files[^\\]*|ProgramData)\\|\\AppData\\|Forensics-Report|cp-log-|cp-linux-hardening' } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 40 | ForEach-Object { W ("  {0:yyyy-MM-dd HH:mm}  {1}" -f $_.LastWriteTime, $_.FullName) }

$lines | Set-Content -LiteralPath $out -Encoding UTF8
Write-Host "  Report: $out" -ForegroundColor Green
Start-Process notepad.exe $out
