# W-S4, W-H14: critical services from the README survive; unwanted ones are disabled.
BeforeAll {
    . $PSScriptRoot\Common.ps1
    $script:Src = Get-ToolkitSource
    . ([scriptblock]::Create($script:Src))
    . $PSScriptRoot\FakeHost.ps1
    $script:envUser = $env:USERNAME
}
AfterAll { $env:USERNAME = $script:envUser }

Describe 'Critical services (README keyword or exact name)' {
    BeforeEach {
        . ([scriptblock]::Create($script:Src)); . $PSScriptRoot\FakeHost.ps1
        Initialize-Toolkit; Set-TestRoots $TestDrive
        New-FakeHost
        $script:Cfg = @{ Admins = @('alice'); Users = @(); CriticalServices = @(); RequiredApps = @(); ForensicsDone = $true; RemoteDesktop = 'leave'; FileSharing = 'leave'; Shares = @(); KeepShares = @(); RemoveSoftware = @() }
        foreach ($n in 'TermService', 'W3SVC', 'LanmanServer', 'ftpsvc', 'DNS', 'sshd', 'Spooler', 'WinRM', 'SNMP', 'TlntSvr', 'SMTPSVC', 'RemoteRegistry', 'upnphost', 'WinDefend') { Add-FakeService $n 'Running' 'Automatic' }
    }
    It 'keeps <Word> (<Svc>) running and not disabled' -ForEach @(
        @{ Word = 'RDP'; Svc = 'TermService' }, @{ Word = 'Remote Desktop'; Svc = 'TermService' }, @{ Word = 'IIS'; Svc = 'W3SVC' }, @{ Word = 'SMB'; Svc = 'LanmanServer' },
        @{ Word = 'FTP'; Svc = 'ftpsvc' }, @{ Word = 'DNS'; Svc = 'DNS' }, @{ Word = 'SSH'; Svc = 'sshd' }, @{ Word = 'Print'; Svc = 'Spooler' },
        @{ Word = 'WinRM'; Svc = 'WinRM' }, @{ Word = 'SNMP'; Svc = 'SNMP' }, @{ Word = 'Telnet'; Svc = 'TlntSvr' }, @{ Word = 'SMTP'; Svc = 'SMTPSVC' },
        @{ Word = 'rdp'; Svc = 'TermService' }, @{ Word = ' Spooler '; Svc = 'Spooler' }, @{ Word = 'spooler'; Svc = 'Spooler' }) {
        $script:Cfg.CriticalServices = @($Word)
        foreach ($s in $Cfg.CriticalServices) { Protect-Service $s }
        Set-Services
        $svc = $W.Services[$Svc]
        $svc.Status | Should -Be 'Running' -Because "the README says $Word is critical"
        $svc.StartType | Should -Not -Be 'Disabled'
    }
    It 'disables the services the README does not need' {
        Set-Services
        foreach ($n in 'RemoteRegistry', 'upnphost', 'TlntSvr', 'SNMP', 'ftpsvc', 'sshd') { $W.Services[$n].StartType | Should -Be 'Disabled' -Because "$n is not in the README" }
    }
    It 'leaves a service alone that is both on the unwanted list and critical, however the README spells it (W-S4)' {
        Use-CpConfig (New-ConfigFile @{ CriticalServices = @('print', 'ssh') })
        Set-Services
        $W.Services['Spooler'].StartType | Should -Not -Be 'Disabled'
        $W.Services['sshd'].StartType | Should -Not -Be 'Disabled'
    }
    It 'starts a required service that is stopped' {
        $W.Services['Spooler'].Status = 'Stopped'
        Protect-Service 'Print'
        Set-Services
        $W.Services['Spooler'].Status | Should -Be 'Running'
    }
    It 'does not touch an unknown critical name that is not installed' {
        Protect-Service 'NoSuchService'
        { Set-Services } | Should -Not -Throw
    }
    It 'a second run leaves the services as the first run did (W-I1)' {
        Protect-Service 'RDP'
        Set-Services; $first = (Get-FakeState) -join "`n"
        Set-Services
        ((Get-FakeState) -join "`n") | Should -Be $first
    }
}
