# Corrin & Vale Architects file server - Windows Server 2022 practice image (Bluefire).
@{
    # "Authorized administrators: student (you), celestine, magnus"
    Admins = @('student', 'celestine', 'magnus')

    # "Authorized users: anouk, barnaby, delphine, ezra, ivo, solenne" + "create a standard account named 'octavia'"
    Users = @('anouk', 'barnaby', 'delphine', 'ezra', 'ivo', 'solenne', 'octavia')

    # "file and printer sharing must keep working" / "Remote Desktop, which must remain available" /
    # "The spooler service is part of daily operations and must keep running."
    CriticalServices = @('RDP', 'SMB', 'Print')

    # "Staff connect to this machine with Remote Desktop, which must remain available."
    RemoteDesktop = 'required'

    # README names no required software.
    RequiredApps = @()

    # README names no apps to update.
    UpdateApps = @()

    # README names no default browser.
    DefaultBrowser = ''

    # "Create a group called 'Drafters' and add delphine, ivo and solenne to it."
    Groups = @{ 'Drafters' = @('delphine', 'ivo', 'solenne') }

    # Empty on purpose: Shares makes each share read-only, and designers open and save project files all day.
    Shares = @()

    # "Departments rely on the file shares hosted here" - the README does not name them.
    # From the -Audit output, put every business share from the "Would be removed: share X" lines here.
    KeepShares = @()

    # "Everything under C:\Projects is business data, including any audio and video files, and must not be deleted."
    KeepPaths = @('C:\Projects')

    # Leave $false until all 4 Forensics Questions are answered and saved (menu option 4 does both).
    ForensicsDone = $false

    # Written into the question files on the Desktop before anything is fixed. Q4 (SHA-256 of a file) is worked out on the VM.
    ForensicsAnswers = @{
        1 = 'Drawings$'
        2 = 'PlotterQueueHelper'
        3 = 'the plotter share has no password'
    }

    RemoveSoftware = @()
    # Attacker scripts found by Forensics-Report: launched by the PlotterQueueHelper task and the DWGTrueViewHelper
    # Run key (the run removes those launchers itself). Moved to C:\cp-quarantine, not deleted.
    RemoveFiles = @('C:\ProgramData\PlotterQueueHelper.cmd', 'C:\ProgramData\DWGTrueViewHelper.cmd')

    # "All accounts other than your own should have strong passwords. Authorized administrators must be able to keep
    # working." Everyone gets a new strong password except celestine and magnus, whose passwords the README gives.
    ResetPasswords = $true
    NewPassword = ''
    KeepPasswords = @('celestine', 'magnus')
    ChangeAtLogon = @()

    WindowsUpdateMode = 4
    InstallWindowsUpdates = $false

    DisableOneDrive = $true
    QuarantineSensitiveInShares = $true
    ScanRoots = @()
}
