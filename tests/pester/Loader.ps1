# Loads the toolkit's functions and literal variables by AST extraction (its top level self-elevates and starts a menu, so it is never run).
#
# SAFETY: nothing here (or in a test) may change the machine it runs on. The toolkit's functions are loaded by AST
# extraction (its top level, which self-elevates and starts a menu, is never run), every state-changing cmdlet and
# native command is shadowed by a function that throws, and tests that need an effect mock it. Files are only
# written under $TestDrive. The real-Windows layer runs only on a CI runner (see tests/README.md).

$script:ToolkitPath = if ($env:CP_TOOLKIT) { $env:CP_TOOLKIT } else { Join-Path $PSScriptRoot '..\..\windows\CyberPatriot-Toolkit.ps1' }
$script:WindowsDir = Split-Path (Resolve-Path $script:ToolkitPath)

# Names the toolkit defines that tests replace with their own recorders.
$script:HelperNames = 'Say', 'Ok', 'Warn', 'Info', 'Head', 'Ask', 'Step'

function Get-ToolkitSource {
    param([string]$Path = $script:ToolkitPath, [string[]]$Skip = $script:HelperNames)
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
    $out = [Text.StringBuilder]::new()
    foreach ($s in $ast.EndBlock.Statements) {
        if ($s -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
            if ($s.Name -notin $Skip) { [void]$out.AppendLine($s.Extent.Text) }
        } elseif ($s -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            $name = $s.Left.Extent.Text
            # literals only (patterns, lists, tables); anything that runs a command stays out
            $calls = $s.Right.FindAll({ param($x) $x -is [System.Management.Automation.Language.CommandAst] -or $x -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true).Count
            if ($calls -eq 0 -and $name -notin '$ErrorActionPreference', '$Here', '$IsDC', '$Auto', '$ErrorReport', '$Cfg', '$CfgPath', '$script:HeadName') { [void]$out.AppendLine($(if ($name -match '^\$script:') { $s.Extent.Text } else { '$script:' + $s.Extent.Text.Substring(1) })) }
        }
    }
    $out.ToString()
}

