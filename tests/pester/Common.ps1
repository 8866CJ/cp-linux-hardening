# Shared helpers for the Pester suite. Dot-source from BeforeAll.
# SAFETY: see Loader.ps1; this file adds the guard that makes every state-changing command throw.
. $PSScriptRoot\Loader.ps1

# The run's own state: fresh and empty. Tests set what they need.
function Initialize-Toolkit {
    $script:Out = [Collections.Generic.List[string]]::new()
    $script:Desired = [Collections.Generic.List[object]]::new()
    $script:IsDC = $false; $script:Auto = $true; $script:AutoPassword = 'Test-Only-Pass-1!'
    $script:AdminGrp = 'Administrators'; $script:UsersGrp = 'Users'
    $script:Log = Join-Path $TestDrive 'cp-log.txt'; $script:Here = $TestDrive
    $script:me = [pscustomobject]@{ Identity = [pscustomobject]@{ User = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-1001' } } }
    $script:Cfg = $null
    $script:KeepBindings = @(); $script:IisCritical = $false
}

# Recorders for the output helpers.
function Say($m, $c) { $script:Out.Add("$m") }
function Ok($m) { $script:Out.Add("[+] $m") }
function Warn($m) { $script:Out.Add("[!] $m") }
function Info($m) { $script:Out.Add("[*] $m") }
function Head($m) { $script:Out.Add("--- $m") }
function Ask($q, $AutoAnswer = $false) { $AutoAnswer }

# --- the guard ---------------------------------------------------------------------------------------------------
# Anything that would change the real machine throws. Tests that need an effect define their own function of the same
# name (or use Mock); the fake host in FakeHost.ps1 does this for accounts, groups and services.
$script:Dangerous = @(
    'Remove-LocalUser', 'Disable-LocalUser', 'Enable-LocalUser', 'Set-LocalUser', 'New-LocalUser', 'Rename-LocalUser',
    'Add-LocalGroupMember', 'Remove-LocalGroupMember', 'New-LocalGroup', 'Remove-LocalGroup',
    'Stop-Service', 'Start-Service', 'Set-Service', 'Restart-Service',
    'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Clear-ItemProperty',
    'Set-MpPreference', 'Add-MpPreference', 'Remove-MpPreference', 'Update-MpSignature', 'Start-MpScan',
    'Set-NetFirewallProfile', 'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Disable-NetFirewallRule', 'Set-NetFirewallRule',
    'Remove-SmbShare', 'New-SmbShare', 'Set-SmbServerConfiguration',
    'Unregister-ScheduledTask', 'Disable-ScheduledTask', 'Stop-ScheduledTask', 'Register-ScheduledTask',
    'Stop-Process', 'Start-Process', 'Invoke-Expression', 'Invoke-WebRequest', 'Invoke-RestMethod',
    'Disable-WindowsOptionalFeature', 'Enable-WindowsOptionalFeature', 'Remove-WindowsCapability',
    'Restart-Computer', 'Stop-Computer', 'Set-ExecutionPolicy', 'Set-NetAdapterBinding', 'Disable-NetAdapterBinding',
    'secedit', 'net', 'net1', 'sc', 'sc.exe', 'reg', 'reg.exe', 'netsh', 'schtasks', 'wmic', 'shutdown', 'gpupdate', 'auditpol',
    'icacls', 'takeown', 'cacls', 'bcdedit', 'dism', 'sfc', 'msiexec', 'taskkill', 'wevtutil', 'dsacls', 'dnscmd', 'certutil',
    'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'winget', 'bitsadmin', 'setx', 'fsutil', 'cipher', 'attrib'
)
foreach ($__d in $script:Dangerous) {
    Set-Item -Path "function:script:$__d" -Value ([scriptblock]::Create("throw 'SAFETY: the test reached the real $__d. Mock it.'")) -Force
}
# File cmdlets are allowed only under the test's own temp folders.
function Assert-TestPath([string[]]$Path) {
    foreach ($p in $Path) {
        if (-not $p) { continue }
        $full = try { [IO.Path]::GetFullPath($p) } catch { $p }
        $ok = ($script:TestRoots | Where-Object { $full.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) })
        if (-not $ok) { throw "SAFETY: the test reached outside its temp folder: $p" }
    }
}
$script:TestRoots = @()
function Set-TestRoots { param([string[]]$Roots) $script:TestRoots = @($Roots | ForEach-Object { [IO.Path]::GetFullPath($_) }) }
foreach ($__c in 'Remove-Item', 'Move-Item', 'Copy-Item', 'Set-Content', 'Add-Content', 'Out-File', 'New-Item', 'Rename-Item') {
    $__meta = [System.Management.Automation.CommandMetadata]::new((Get-Command $__c -CommandType Cmdlet))
    $__pb = [System.Management.Automation.ProxyCommand]::GetParamBlock($__meta)
    $__body = "param($__pb) begin { foreach (`$k in 'Path','LiteralPath','Destination','FilePath') { if (`$PSBoundParameters.ContainsKey(`$k)) { Assert-TestPath `$PSBoundParameters[`$k] } }; " +
            [System.Management.Automation.ProxyCommand]::GetBegin($__meta) + " } process { " + [System.Management.Automation.ProxyCommand]::GetProcess($__meta) + " } end { " + [System.Management.Automation.ProxyCommand]::GetEnd($__meta) + " }"
    Set-Item -Path "function:script:$__c" -Value ([scriptblock]::Create($__body)) -Force
}



# A test that fails because the CODE is wrong: runs the body, skips with the finding id while it fails, and fails
# when the body starts passing so the mark gets removed. CP_STRICT=1 turns known bugs into plain failures.
function Assert-Known {
    param([string]$Id, [string]$Why, [scriptblock]$Body)
    $failed = $false; $err = $null
    try { & $Body } catch { $failed = $true; $err = $_ }
    if ($env:CP_STRICT -eq '1') { if ($failed) { throw $err } else { return } }
    if ($failed) { Set-ItResult -Skipped -Because "KNOWN $Id : $Why" } else { throw "$Id no longer reproduces: remove Assert-Known" }
}

# Writes a psd1 config the way a person would, from a hashtable (strings are quoted and escaped).
function ConvertTo-Psd1Text($v) {
    if ($v -is [bool]) { if ($v) { return '$true' } else { return '$false' } }
    if ($v -is [int]) { return "$v" }
    if ($v -is [hashtable]) { return '@{ ' + (($v.Keys | ForEach-Object { "'$($_ -replace "'", "''")' = $(ConvertTo-Psd1Text $v[$_])" }) -join '; ') + ' }' }
    if ($v -is [array]) { return '@(' + (($v | ForEach-Object { ConvertTo-Psd1Text $_ }) -join ', ') + ')' }
    "'" + ("$v" -replace "'", "''") + "'"
}function New-ConfigFile([hashtable]$Settings, [string]$Name = 'cp-config.psd1') {
    $p = Join-Path $TestDrive $Name
    $body = '@{' + [Environment]::NewLine + (($Settings.Keys | ForEach-Object { "    $_ = $(ConvertTo-Psd1Text $Settings[$_])" }) -join [Environment]::NewLine) + [Environment]::NewLine + '}'
    [IO.File]::WriteAllText($p, $body, (New-Object Text.UTF8Encoding $false))
    $p
}


