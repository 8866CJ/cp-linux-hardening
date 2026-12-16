# An in-memory Windows machine for the toolkit's account, group, service and software code. Functions with the names
# of the real cmdlets and tools read and change $script:W, so no test can touch the machine it runs on.
# Dot-source after Common.ps1 and after the toolkit's functions are loaded (it replaces Get-GroupMembers and friends).

function New-FakeHost {
    param([string]$Current = 'alice', [string[]]$Users = @('alice', 'bob', 'carol', 'mallory'), [string[]]$Admins = @('alice'))
    $sid = 1000
    $accts = [ordered]@{}
    $accts['Administrator'] = [pscustomobject]@{ Name = 'Administrator'; Sid = 'S-1-5-21-1-2-3-500'; Enabled = $true; PasswordExpires = $true }
    $accts['Guest'] = [pscustomobject]@{ Name = 'Guest'; Sid = 'S-1-5-21-1-2-3-501'; Enabled = $false; PasswordExpires = $false }
    $accts['DefaultAccount'] = [pscustomobject]@{ Name = 'DefaultAccount'; Sid = 'S-1-5-21-1-2-3-503'; Enabled = $false; PasswordExpires = $false }
    foreach ($u in $Users) { $sid++; $accts[$u] = [pscustomobject]@{ Name = $u; Sid = "S-1-5-21-1-2-3-$sid"; Enabled = $true; PasswordExpires = $true } }
    $script:W = @{
        Current = $Current; Users = $accts; Calls = [Collections.Generic.List[string]]::new(); Passwords = @{}
        Groups = @{ 'Administrators' = [Collections.Generic.List[string]]($Admins + 'Administrator'); 'Users' = [Collections.Generic.List[string]]($Users); 'Guests' = [Collections.Generic.List[string]]@('Guest'); 'Remote Desktop Users' = [Collections.Generic.List[string]]@() }
        Services = @{}; Programs = [Collections.Generic.List[object]]::new(); Uninstalled = [Collections.Generic.List[string]]::new()
    }
    $env:USERNAME = $Current   # only inside the test process; restored by Remove-FakeHost
}
function Add-FakeService($Name, $Status = 'Running', $Start = 'Automatic', $Display = $null, $Path = $null) { $script:W.Services[$Name] = [pscustomobject]@{ Name = $Name; Status = $Status; StartType = $Start; Display = $Display; Path = $Path } }
function Add-FakeProgram($Name, $Version = '1.0') { $script:W.Programs.Add([pscustomobject]@{ DisplayName = $Name; DisplayVersion = $Version; UninstallString = "C:\Program Files\$Name\uninstall.exe"; QuietUninstallString = $null; Publisher = 'x' }) }
function Get-FakeState {
    $script:W.Users.Values | ForEach-Object { "user $($_.Name) enabled=$($_.Enabled) expires=$($_.PasswordExpires)" }
    $script:W.Groups.Keys | Sort-Object | ForEach-Object { "group $_ = $((@($script:W.Groups[$_]) | Sort-Object) -join ',')" }
    $script:W.Services.Values | Sort-Object Name | ForEach-Object { "svc $($_.Name) $($_.Status) $($_.StartType)" }
    $script:W.Programs | Sort-Object DisplayName | ForEach-Object { "app $($_.DisplayName)" }
    $script:W.Passwords.Keys | Sort-Object | ForEach-Object { "pw $_ $($script:W.Passwords[$_])" }
}

function Get-LocalUser { [CmdletBinding()] param([string]$Name, [string]$SID)
    $r = @($script:W.Users.Values | Where-Object { (-not $Name -or $_.Name -eq $Name) } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $_.Enabled; PasswordExpires = $_.PasswordExpires; SID = [pscustomobject]@{ Value = $_.Sid } } })
    if ($Name -and -not $r) { Write-Error "User $Name was not found." -ErrorAction $(if ($ErrorActionPreference -eq 'SilentlyContinue') { 'SilentlyContinue' } else { 'Continue' }); return }
    $r
}
function Remove-LocalUser { param([string]$Name) $script:W.Calls.Add("Remove-LocalUser $Name"); $script:W.Users.Remove($Name); foreach ($g in $script:W.Groups.Values) { [void]$g.Remove($Name) } }
function Disable-LocalUser { param([Parameter(Position = 0)][string]$Name) $script:W.Calls.Add("Disable-LocalUser $Name"); if ($script:W.Users.Contains($Name)) { $script:W.Users[$Name].Enabled = $false } }
function Enable-LocalUser { param([Parameter(Position = 0)][string]$Name) $script:W.Calls.Add("Enable-LocalUser $Name"); if ($script:W.Users.Contains($Name)) { $script:W.Users[$Name].Enabled = $true } }
function Set-LocalUser { param([string]$Name, $Password, $PasswordNeverExpires, $UserMayChangePassword)
    $script:W.Calls.Add("Set-LocalUser $Name"); if ($Password) { $script:W.Passwords[$Name] = 'changed' }
    if ($null -ne $PasswordNeverExpires) { $script:W.Users[$Name].PasswordExpires = -not $PasswordNeverExpires } }
function New-LocalUser { param([string]$Name, $Password) $script:W.Calls.Add("New-LocalUser $Name"); $script:W.Users[$Name] = [pscustomobject]@{ Name = $Name; Sid = "S-1-5-21-1-2-3-$(2000 + $script:W.Users.Count)"; Enabled = $true; PasswordExpires = $true } }
function Get-LocalGroup { param([string]$SID, [string]$Name)
    $map = @{ 'S-1-5-32-544' = 'Administrators'; 'S-1-5-32-545' = 'Users'; 'S-1-5-32-546' = 'Guests'; 'S-1-5-32-555' = 'Remote Desktop Users' }
    if ($SID) { return [pscustomobject]@{ Name = $map[$SID] } }
    $script:W.Groups.Keys | ForEach-Object { [pscustomobject]@{ Name = $_ } } | Where-Object { -not $Name -or $_.Name -eq $Name }
}
function Get-GroupMembers($g) { @($script:W.Groups[$g]) }
function net {
    $a = @($args); $script:W.Calls.Add("net $($a -join ' ')"); $global:LASTEXITCODE = 0
    if ($a[0] -eq 'localgroup' -and $a.Count -ge 4) {
        $g, $m, $op = $a[1], $a[2], $a[3]
        if (-not $script:W.Groups.ContainsKey($g)) { $global:LASTEXITCODE = 2; return }
        if ($op -eq '/delete') { [void]$script:W.Groups[$g].Remove($m) } elseif ($op -eq '/add' -and $m -notin $script:W.Groups[$g]) { $script:W.Groups[$g].Add($m) }
    }
}
function Get-Service { [CmdletBinding()] param([Parameter(Position = 0)][string]$Name)
    $r = @($script:W.Services.Values | Where-Object { -not $Name -or $_.Name -eq $Name } | ForEach-Object { $x = $_; $x | Add-Member -MemberType ScriptMethod -Name Refresh -Value { } -Force -PassThru })
    if ($Name -and -not $r) { Write-Error "Cannot find any service with service name '$Name'." ; return }
    $r
}
function Start-Service { [CmdletBinding()] param([Parameter(Position = 0)][string]$Name) $script:W.Calls.Add("Start-Service $Name"); if ($script:W.Services[$Name] -and $script:W.Services[$Name].StartType -ne 'Disabled') { $script:W.Services[$Name].Status = 'Running' } }
function Stop-Service { [CmdletBinding()] param([Parameter(Position = 0)][string]$Name, [switch]$Force) $script:W.Calls.Add("Stop-Service $Name"); if ($script:W.Services[$Name]) { $script:W.Services[$Name].Status = 'Stopped' } }
function sc.exe {
    $a = @($args); $script:W.Calls.Add("sc.exe $($a -join ' ')"); $global:LASTEXITCODE = 0
    $n = $a[1]; $s = $script:W.Services[$n]
    if (-not $s) { $global:LASTEXITCODE = 1060; return }
    if ($a[0] -eq 'config') { $v = ($a -join ' ') -replace '.*start=\s*', ''; $s.StartType = switch ($v.Trim()) { 'disabled' { 'Disabled' } 'auto' { 'Automatic' } 'demand' { 'Manual' } default { $s.StartType } } }
    if ($a[0] -eq 'stop') { $s.Status = 'Stopped' }
}
function Get-Installed { @($script:W.Programs) }
function Uninstall-App($p) { $script:W.Uninstalled.Add($p.DisplayName); [void]$script:W.Programs.Remove($p); $script:W.Calls.Add("Uninstall-App $($p.DisplayName)") }
function Get-CimInstance { [CmdletBinding()] param($ClassName)
    if ($ClassName -eq 'Win32_Service') { return @($script:W.Services.Values | ForEach-Object { [pscustomobject]@{ Name = $_.Name; DisplayName = $(if ($_.Display) { $_.Display } else { $_.Name }); PathName = $(if ($_.Path) { $_.Path } else { 'C:\Windows\system32\svchost.exe' }); State = $_.Status; StartMode = $_.StartType } }) }
    @() }
function Start-Sleep { [CmdletBinding()] param($Seconds, $Milliseconds) }
function Disable-FtpAnonymous { $false }
function Remove-SuspectServices { }
function Show-UnsignedServices { }
function Remove-StaleFirewallRules { }
function Find-UnknownPrograms { }
function Remove-OldVersions { }

