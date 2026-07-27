param(
    [Parameter(Mandatory = $true)]
    [Management.Automation.PSCredential] $ControllerCredential
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run template preparation from an elevated PowerShell session inside the guest.'
}

$runnerSource = Join-Path $PSScriptRoot 'guest-runner.ps1'
if (-not (Test-Path -LiteralPath $runnerSource -PathType Leaf)) {
    throw 'guest-runner.ps1 must be beside prepare-template.ps1.'
}

if (-not (Get-LocalUser -Name 'FlenceController' -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name 'FlenceController' `
        -Password $ControllerCredential.Password `
        -AccountNeverExpires `
        -PasswordNeverExpires | Out-Null
}
else {
    Set-LocalUser -Name 'FlenceController' `
        -Password $ControllerCredential.Password `
        -AccountNeverExpires $true `
        -PasswordNeverExpires $true
}
Add-LocalGroupMember -Group 'Administrators' -Member 'FlenceController' `
    -ErrorAction SilentlyContinue

function New-StrongRunnerPassword {
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = $null
    try {
        $bytes = New-Object byte[] 48
        $random.GetBytes($bytes)
        return 'F!9aA-' + [Convert]::ToBase64String($bytes)
    }
    finally {
        $random.Dispose()
        if ($null -ne $bytes) {
            [Array]::Clear($bytes, 0, $bytes.Length)
        }
    }
}

$runnerPassword = New-StrongRunnerPassword
$runnerSecurePassword = ConvertTo-SecureString -String $runnerPassword -AsPlainText -Force
if (-not (Get-LocalUser -Name 'FlenceRunner' -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name 'FlenceRunner' `
        -Password $runnerSecurePassword `
        -AccountNeverExpires `
        -PasswordNeverExpires `
        -UserMayNotChangePassword | Out-Null
}
else {
    Set-LocalUser -Name 'FlenceRunner' `
        -Password $runnerSecurePassword `
        -AccountNeverExpires $true `
        -PasswordNeverExpires $true `
        -UserMayChangePassword $false
}
Remove-LocalGroupMember -Group 'Administrators' -Member 'FlenceRunner' `
    -ErrorAction SilentlyContinue

$programRoot = 'C:\Program Files\Flence'
$dataRoot = 'C:\ProgramData\Flence'
$brokerRoot = Join-Path $dataRoot 'Broker'
$sampleRoot = Join-Path $dataRoot 'Sample'
$scratchRoot = Join-Path $dataRoot 'Scratch'
$secretPath = Join-Path $brokerRoot 'runner.secret'

foreach ($path in @(
        $programRoot,
        $dataRoot,
        $brokerRoot,
        $sampleRoot,
        $scratchRoot
    )) {
    New-Item -ItemType Directory -Path $path -Force | Out-Null
}

Copy-Item -LiteralPath $runnerSource `
    -Destination (Join-Path $programRoot 'guest-runner.ps1') -Force

function New-AccessRule(
    [Security.Principal.SecurityIdentifier] $Sid,
    [Security.AccessControl.FileSystemRights] $Rights,
    [Security.AccessControl.InheritanceFlags] $Inheritance
) {
    return [Security.AccessControl.FileSystemAccessRule]::new(
        $Sid,
        $Rights,
        $Inheritance,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Allow
    )
}

function Set-DirectoryAcl(
    [string] $Path,
    [Security.AccessControl.FileSystemAccessRule[]] $Rules
) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($administratorsSid)
    foreach ($rule in $Rules) {
        $null = $acl.AddAccessRule($rule)
    }
    [IO.Directory]::SetAccessControl($Path, $acl)
}

function Set-FileAcl(
    [string] $Path,
    [Security.AccessControl.FileSystemAccessRule[]] $Rules
) {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($administratorsSid)
    foreach ($rule in $Rules) {
        $null = $acl.AddAccessRule($rule)
    }
    [IO.File]::SetAccessControl($Path, $acl)
}

$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$administratorsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$runnerSid = (Get-LocalUser -Name 'FlenceRunner').Sid
$children = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor `
    [Security.AccessControl.InheritanceFlags]::ObjectInherit
$noInheritance = [Security.AccessControl.InheritanceFlags]::None
$systemFull = New-AccessRule $systemSid 'FullControl' $children
$administratorsFull = New-AccessRule $administratorsSid 'FullControl' $children
$runnerTraverse = New-AccessRule $runnerSid 'ReadAndExecute' $noInheritance
$runnerRead = New-AccessRule $runnerSid 'ReadAndExecute' $children
$runnerModify = New-AccessRule $runnerSid 'Modify' $children
Set-DirectoryAcl $programRoot @($systemFull, $administratorsFull)
Set-DirectoryAcl $dataRoot @($systemFull, $administratorsFull, $runnerTraverse)
Set-DirectoryAcl $brokerRoot @($systemFull, $administratorsFull)
Set-DirectoryAcl $sampleRoot @($systemFull, $administratorsFull, $runnerRead)
Set-DirectoryAcl $scratchRoot @($systemFull, $administratorsFull, $runnerModify)
$systemFileFull = New-AccessRule $systemSid 'FullControl' $noInheritance
$administratorsFileFull = New-AccessRule $administratorsSid 'FullControl' $noInheritance
Set-FileAcl (Join-Path $programRoot 'guest-runner.ps1') `
    @($systemFileFull, $administratorsFileFull)

# Clear only the contents. Never replace an ACL-bearing trust-zone root.
foreach ($root in @($brokerRoot, $sampleRoot, $scratchRoot)) {
    Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop |
        Remove-Item -Recurse -Force -ErrorAction Stop
}

$entropy = [Text.Encoding]::UTF8.GetBytes('Flence.HyperV.RunnerCredential.v1')
$passwordBytes = [Text.Encoding]::UTF8.GetBytes($runnerPassword)
$protectedPassword = $null
try {
    $protectedPassword = [Security.Cryptography.ProtectedData]::Protect(
        $passwordBytes,
        $entropy,
        [Security.Cryptography.DataProtectionScope]::LocalMachine
    )
    [IO.File]::WriteAllBytes($secretPath, $protectedPassword)
}
finally {
    [Array]::Clear($passwordBytes, 0, $passwordBytes.Length)
    if ($null -ne $protectedPassword) {
        [Array]::Clear($protectedPassword, 0, $protectedPassword.Length)
    }
    $runnerPassword = $null
    $runnerSecurePassword.Dispose()
}
Set-FileAcl $secretPath @($systemFileFull, $administratorsFileFull)

$action = New-ScheduledTaskAction `
    -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -Argument '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\Flence\guest-runner.ps1"'
$taskPrincipal = New-ScheduledTaskPrincipal `
    -UserId 'SYSTEM' `
    -LogonType ServiceAccount `
    -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 2) `
    -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries
$task = New-ScheduledTask -Action $action -Principal $taskPrincipal -Settings $settings
Register-ScheduledTask -TaskPath '\Flence\' -TaskName 'RunOnce' `
    -InputObject $task -Force | Out-Null

Set-Service -Name 'vmicvmsession' -StartupType Automatic
Start-Service -Name 'vmicvmsession'

$runnerHash = (Get-FileHash `
    -LiteralPath (Join-Path $programRoot 'guest-runner.ps1') `
    -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output "Guest SYSTEM broker installed. SHA-256: $runnerHash"
Write-Output 'Shut down the guest, detach/seal its VHDX, and create the host image manifest.'
