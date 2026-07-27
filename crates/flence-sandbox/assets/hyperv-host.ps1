Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'

function Write-ProtocolRecord([string] $Prefix, [object] $Value) {
    $json = $Value | ConvertTo-Json -Compress -Depth 8
    [Console]::Out.WriteLine($Prefix + $json)
}

function Assert-FullPath([string] $Value, [string] $Field) {
    if ([string]::IsNullOrWhiteSpace($Value) -or -not [IO.Path]::IsPathRooted($Value)) {
        throw "$Field is not an absolute path"
    }
}

function Assert-Contained([string] $Child, [string] $Root, [string] $Field) {
    $childFull = [IO.Path]::GetFullPath($Child).TrimEnd('\')
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    if (-not $childFull.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "$Field escaped the configured work root"
    }
}

function Assert-ProtectedPath([string] $Path, [bool] $RequireProtectedAcl) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    $trusted = @(
        'S-1-5-18',
        'S-1-5-32-544',
        $current.User.Value,
        ([Security.Principal.NTAccount]'NT SERVICE\TrustedInstaller').Translate(
            [Security.Principal.SecurityIdentifier]
        ).Value
    )
    $ownerSid = ([Security.Principal.NTAccount]$acl.Owner).Translate(
        [Security.Principal.SecurityIdentifier]
    ).Value
    if ($trusted -notcontains $ownerSid) {
        throw "the owner of $Path is not a trusted control-plane identity"
    }
    if ($RequireProtectedAcl -and -not $acl.AreAccessRulesProtected) {
        throw "$Path must use an inheritance-protected ACL"
    }
    $writeMask = [int][Security.AccessControl.FileSystemRights]::Write -bor
        [int][Security.AccessControl.FileSystemRights]::Modify -bor
        [int][Security.AccessControl.FileSystemRights]::FullControl -bor
        [int][Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [int][Security.AccessControl.FileSystemRights]::TakeOwnership -bor
        [int][Security.AccessControl.FileSystemRights]::Delete
    foreach ($rule in $acl.Access) {
        $identity = $rule.IdentityReference.Translate(
            [Security.Principal.SecurityIdentifier]
        ).Value
        $rights = [int]$rule.FileSystemRights
        if ($rule.AccessControlType -eq 'Allow' -and
            ($rights -band $writeMask) -ne 0 -and
            $trusted -notcontains $identity) {
            throw "$Path grants write-capable access to untrusted identity $identity"
        }
    }
}

function Assert-ControlRequest([object] $Request) {
    Assert-FullPath $Request.module_manifest 'module_manifest'
    Assert-FullPath $Request.base_vhdx 'base_vhdx'
    Assert-FullPath $Request.work_root 'work_root'
    if (-not (Test-Path -LiteralPath $Request.module_manifest -PathType Leaf)) {
        throw 'the trusted Hyper-V module manifest is missing'
    }
    if (-not (Test-Path -LiteralPath $Request.work_root -PathType Container)) {
        throw 'the Hyper-V work root is missing'
    }
    Assert-ProtectedPath $Request.module_manifest $false
    Assert-ProtectedPath $Request.work_root $true
}

function Assert-ExecutionRequest([object] $Request) {
    Assert-FullPath $Request.image_manifest 'image_manifest'
    Assert-FullPath $Request.credential_file 'credential_file'
    foreach ($entry in @(
        @($Request.base_vhdx, 'sealed base VHDX'),
        @($Request.image_manifest, 'sealed image manifest'),
        @($Request.credential_file, 'DPAPI credential file')
    )) {
        if (-not (Test-Path -LiteralPath $entry[0] -PathType Leaf)) {
            throw ($entry[1] + ' is missing')
        }
        Assert-ProtectedPath $entry[0] $true
    }
}

function Import-ControllerCredential([string] $Path) {
    $credential = Import-Clixml -LiteralPath $Path
    if ($credential -isnot [Management.Automation.PSCredential]) {
        throw 'the credential file does not contain a PSCredential'
    }
    return $credential
}

function Assert-BaseDisk([object] $Request) {
    if ($Request.base_digest -notmatch '^[a-f0-9]{64}$') {
        throw 'the sealed base digest violates the control contract'
    }
    $actualDigest = (Get-FileHash -LiteralPath $Request.base_vhdx -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualDigest -ne $Request.base_digest) {
        throw 'the sealed base VHDX changed before Hyper-V attachment'
    }
    $base = Get-VHD -Path $Request.base_vhdx -ErrorAction Stop
    if ($base.VhdType -eq 'Differencing' -or $base.Attached) {
        throw 'the base VHDX must be an unattached fixed or dynamic parent disk'
    }
}

function Invoke-Probe([object] $Request) {
    Assert-BaseDisk $Request
    $credential = Import-ControllerCredential $Request.credential_file
    $credential = $null
    $service = Get-Service -Name 'vmms' -ErrorAction Stop
    if ($service.Status -ne 'Running') {
        throw 'the Hyper-V Virtual Machine Management service is not running'
    }
    $module = Get-Module -Name 'Hyper-V' -ErrorAction Stop
    Write-ProtocolRecord 'FLENCE_HYPERV_PROBE:' ([ordered]@{
        schema = 'flence.hyperv.probe.v1'
        module_version = $module.Version.ToString()
        network_adapter_count = 0
    })
}

function Assert-RunRequest([object] $Request) {
    foreach ($field in @('job_directory', 'child_vhdx', 'owner_file', 'guest_request_file', 'input_file')) {
        Assert-FullPath $Request.$field $field
    }
    Assert-Contained $Request.job_directory $Request.work_root 'job_directory'
    Assert-Contained $Request.child_vhdx $Request.job_directory 'child_vhdx'
    Assert-Contained $Request.owner_file $Request.job_directory 'owner_file'
    Assert-Contained $Request.guest_request_file $Request.job_directory 'guest_request_file'
    if ($Request.job_id -notmatch '^[A-Za-z0-9-]{1,80}$') {
        throw 'job_id violates the trusted control-plane grammar'
    }
    if ($Request.vm_name -ne ('flence-hv-' + $Request.job_id)) {
        throw 'vm_name does not match the deterministic job identity'
    }
    if ($Request.marker -ne ('flence-runtime:v1:' + $Request.job_id)) {
        throw 'VM ownership marker does not match the job identity'
    }
    if ($Request.guest_request_sha256 -notmatch '^[a-f0-9]{64}$') {
        throw 'guest_request_sha256 violates the trusted control-plane grammar'
    }
    if (Get-VM -Name $Request.vm_name -ErrorAction SilentlyContinue) {
        throw 'a VM already occupies this job identity'
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Request.work_root))
    if ($drive.AvailableFreeSpace -lt [uint64]$Request.minimum_free_bytes) {
        throw 'the Hyper-V work volume does not have the required free-space reserve'
    }
}

function Wait-PowerShellDirect([Guid] $VMId, [Management.Automation.PSCredential] $Credential, [uint64] $TimeoutMs) {
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    do {
        try {
            return New-PSSession -VMId $VMId -Credential $Credential -ErrorAction Stop
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'PowerShell Direct did not become ready before the boot deadline'
}

function Invoke-Run([object] $Request) {
    Assert-RunRequest $Request
    Assert-BaseDisk $Request
    $child = New-VHD -Path $Request.child_vhdx -ParentPath $Request.base_vhdx -Differencing -ErrorAction Stop
    $parent = [IO.Path]::GetFullPath($child.ParentPath)
    if (-not $parent.Equals([IO.Path]::GetFullPath($Request.base_vhdx), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'the child VHDX does not reference the configured sealed parent'
    }

    $vm = New-VM -Name $Request.vm_name `
        -Generation 2 `
        -MemoryStartupBytes ([uint64]$Request.memory_mib * 1MB) `
        -VHDPath $Request.child_vhdx `
        -Path $Request.job_directory `
        -ErrorAction Stop

    # Persist the exact registered VM identity immediately, then mark the VM
    # before applying settings that can vary by host build. Cleanup can still
    # prove ownership from name, config path, and attached child disk if the
    # host process dies in the tiny interval after New-VM returns.
    $owner = Get-Content -LiteralPath $Request.owner_file -Raw | ConvertFrom-Json
    $owner | Add-Member -NotePropertyName 'vm_id' -NotePropertyValue $vm.Id.ToString() -Force
    $ownerJson = $owner | ConvertTo-Json -Compress -Depth 5
    [IO.File]::WriteAllText(
        $Request.owner_file,
        $ownerJson,
        [Text.UTF8Encoding]::new($false)
    )
    Set-VM -VM $vm -Notes $Request.marker -ErrorAction Stop
    Set-VM -VM $vm `
        -AutomaticStartAction Nothing `
        -AutomaticStopAction TurnOff `
        -CheckpointType Disabled `
        -AutomaticCheckpointsEnabled $false `
        -ErrorAction Stop
    Set-VMMemory -VM $vm -DynamicMemoryEnabled $false `
        -StartupBytes ([uint64]$Request.memory_mib * 1MB) -ErrorAction Stop
    Set-VMProcessor -VM $vm -Count ([uint32]$Request.processor_count) `
        -ExposeVirtualizationExtensions $false -ErrorAction Stop
    Set-VMFirmware -VM $vm -EnableSecureBoot On `
        -SecureBootTemplate 'MicrosoftWindows' -ErrorAction Stop
    Get-VMNetworkAdapter -VM $vm -ErrorAction SilentlyContinue |
        Remove-VMNetworkAdapter -Confirm:$false -ErrorAction Stop
    if (@(Get-VMNetworkAdapter -VM $vm -ErrorAction SilentlyContinue).Count -ne 0) {
        throw 'the analysis VM still has a network adapter'
    }

    # Guest Service Interface is independent from PowerShell Direct. Disable it
    # by its stable integration-service identifier so host file-copy is not an
    # alternate channel into the guest.
    $guestServiceId = [Guid]'6c09bb55-d683-4da0-8931-c9bf705f6480'
    Get-VMIntegrationService -VM $vm -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -eq $guestServiceId -and $_.Enabled } |
        Disable-VMIntegrationService -ErrorAction Stop

    Start-VM -VM $vm -ErrorAction Stop | Out-Null
    $credential = Import-ControllerCredential $Request.credential_file
    $session = $null
    $session = Wait-PowerShellDirect $vm.Id $credential ([uint64]$Request.boot_timeout_ms)
    $credential = $null
    try {
        $runnerHash = Invoke-Command -Session $session -ScriptBlock {
            $runner = 'C:\Program Files\Flence\guest-runner.ps1'
            if (-not (Test-Path -LiteralPath $runner -PathType Leaf)) {
                throw 'the trusted guest runner is missing'
            }
            (Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        if ($runnerHash -ne $Request.guest_runner_sha256) {
            throw 'the guest runner digest does not match the sealed image manifest'
        }

        $guestRequestBytes = [IO.File]::ReadAllBytes($Request.guest_request_file)
        if ($guestRequestBytes.Length -eq 0 -or $guestRequestBytes.Length -gt 65536) {
            throw 'the guest request violates its host transport limit'
        }
        $guestRequestHasher = [Security.Cryptography.SHA256]::Create()
        try {
            $guestRequestDigest = [BitConverter]::ToString(
                $guestRequestHasher.ComputeHash($guestRequestBytes)
            ).Replace('-', '').ToLowerInvariant()
        }
        finally {
            $guestRequestHasher.Dispose()
        }
        if ($guestRequestDigest -ne $Request.guest_request_sha256) {
            throw 'the guest request changed after the trusted launcher created it'
        }

        Invoke-Command -Session $session -ScriptBlock {
            $brokerRoot = 'C:\ProgramData\Flence\Broker'
            $sampleRoot = 'C:\ProgramData\Flence\Sample'
            $scratchRoot = 'C:\ProgramData\Flence\Scratch'
            $secretPath = Join-Path $brokerRoot 'runner.secret'
            foreach ($root in @($brokerRoot, $sampleRoot, $scratchRoot)) {
                if (-not (Test-Path -LiteralPath $root -PathType Container)) {
                    throw "the hardened guest trust zone is missing: $root"
                }
            }
            if (-not (Test-Path -LiteralPath $secretPath -PathType Leaf)) {
                throw 'the machine-protected runner credential is missing'
            }

            $runnerSid = (Get-LocalUser -Name 'FlenceRunner' -ErrorAction Stop).SID.Value
            function Assert-ExactAclIdentities(
                [string] $Path,
                [string[]] $AllowedSids,
                [bool] $RequireProtected
            ) {
                $acl = Get-Acl -LiteralPath $Path
                if ($RequireProtected -and -not $acl.AreAccessRulesProtected) {
                    throw "the guest ACL is not inheritance-protected: $Path"
                }
                foreach ($rule in $acl.Access) {
                    $sid = $rule.IdentityReference.Translate(
                        [Security.Principal.SecurityIdentifier]
                    ).Value
                    if ($rule.AccessControlType -ne 'Allow' -or $AllowedSids -notcontains $sid) {
                        throw "the guest ACL contains an unexpected access rule: $Path"
                    }
                }
            }

            $privileged = @('S-1-5-18', 'S-1-5-32-544')
            Assert-ExactAclIdentities $brokerRoot $privileged $true
            Assert-ExactAclIdentities $secretPath $privileged $true
            Assert-ExactAclIdentities $sampleRoot ($privileged + $runnerSid) $true
            Assert-ExactAclIdentities $scratchRoot ($privileged + $runnerSid) $true

            $sampleRule = @((Get-Acl -LiteralPath $sampleRoot).Access | Where-Object {
                $_.AccessControlType -eq 'Allow' -and
                $_.IdentityReference.Translate(
                    [Security.Principal.SecurityIdentifier]
                ).Value -eq $runnerSid -and
                ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadAndExecute)
            })
            $scratchRule = @((Get-Acl -LiteralPath $scratchRoot).Access | Where-Object {
                $_.AccessControlType -eq 'Allow' -and
                $_.IdentityReference.Translate(
                    [Security.Principal.SecurityIdentifier]
                ).Value -eq $runnerSid -and
                ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify)
            })
            if ($sampleRule.Count -eq 0 -or $scratchRule.Count -eq 0) {
                throw 'the guest sample or scratch ACL does not grant its fixed runner access'
            }

            Get-ChildItem -LiteralPath $brokerRoot -Force |
                Where-Object { $_.Name -ne 'runner.secret' } |
                Remove-Item -Recurse -Force
            Get-ChildItem -LiteralPath $sampleRoot -Force |
                Remove-Item -Recurse -Force
            Get-ChildItem -LiteralPath $scratchRoot -Force |
                Remove-Item -Recurse -Force
        }
        Copy-Item -LiteralPath $Request.input_file `
            -Destination 'C:\ProgramData\Flence\Sample\input.bin' -ToSession $session -Force
        Invoke-Command -Session $session -ScriptBlock {
            param([byte[]] $Bytes)
            [IO.File]::WriteAllBytes(
                'C:\ProgramData\Flence\Broker\request.json',
                $Bytes
            )
        } -ArgumentList (, $guestRequestBytes)

        Invoke-Command -Session $session -ScriptBlock {
            $task = Get-ScheduledTask -TaskPath '\Flence\' -TaskName 'RunOnce' -ErrorAction Stop
            $runnerSid = (Get-LocalUser -Name 'FlenceRunner' -ErrorAction Stop).SID.Value
            $administratorGroup = Get-LocalGroup -SID (
                [Security.Principal.SecurityIdentifier]'S-1-5-32-544'
            ) -ErrorAction Stop
            if (@(Get-LocalGroupMember -Group $administratorGroup -ErrorAction Stop |
                Where-Object { $_.SID.Value -eq $runnerSid }).Count -ne 0) {
                throw 'FlenceRunner is unexpectedly an administrator'
            }
            $taskSid = ([Security.Principal.NTAccount]$task.Principal.UserId).Translate(
                [Security.Principal.SecurityIdentifier]
            ).Value
            $actions = @($task.Actions)
            $expectedExecutable = Join-Path $env:SystemRoot `
                'System32\WindowsPowerShell\v1.0\powershell.exe'
            $expectedArguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\Flence\guest-runner.ps1"'
            if ($taskSid -ne 'S-1-5-18' -or
                $task.Principal.LogonType -ne 'ServiceAccount' -or
                $task.Principal.RunLevel -ne 'Highest' -or
                $actions.Count -ne 1 -or
                -not $actions[0].Execute.Equals(
                    $expectedExecutable,
                    [StringComparison]::OrdinalIgnoreCase
                ) -or
                $actions[0].Arguments -ne $expectedArguments) {
                throw 'the trusted guest broker task violates its fixed SYSTEM contract'
            }
            $result = 'C:\ProgramData\Flence\Broker\result.json'
            if (Test-Path -LiteralPath $result) {
                Remove-Item -LiteralPath $result -Force
            }
            Start-ScheduledTask -InputObject $task
        }

        $deadline = [DateTime]::UtcNow.AddMilliseconds(
            [uint64]$Request.target_timeout_ms + 30000
        )
        do {
            $ready = Invoke-Command -Session $session -ScriptBlock {
                Test-Path -LiteralPath 'C:\ProgramData\Flence\Broker\result.json' -PathType Leaf
            }
            if ($ready) { break }
            Start-Sleep -Milliseconds 200
        } while ([DateTime]::UtcNow -lt $deadline)
        if (-not $ready) {
            throw 'the guest runner did not produce a completion record'
        }

        $resultLength = Invoke-Command -Session $session -ScriptBlock {
            (Get-Item -LiteralPath 'C:\ProgramData\Flence\Broker\result.json').Length
        }
        $maximumResult = ([uint64]$Request.output_limit_bytes * 3) + 65536
        if ([uint64]$resultLength -gt $maximumResult) {
            throw 'the guest result exceeds the host transport limit'
        }
        $hostResult = Join-Path $Request.job_directory 'guest-result.json'
        Copy-Item -LiteralPath 'C:\ProgramData\Flence\Broker\result.json' `
            -Destination $hostResult -FromSession $session -Force
        $resultJson = Get-Content -LiteralPath $hostResult -Raw
        Write-ProtocolRecord 'FLENCE_HYPERV_RESULT:' ($resultJson | ConvertFrom-Json)
    }
    finally {
        if ($null -ne $session) {
            Remove-PSSession -Session $session -ErrorAction SilentlyContinue
        }
    }
}

function Assert-OwnedVm([object] $VM, [object] $Request) {
    if ($VM.Name -ne $Request.vm_name) {
        throw 'the registered VM name does not match the ownership manifest'
    }
    $vmPath = [IO.Path]::GetFullPath($VM.Path).TrimEnd('\')
    $jobPath = [IO.Path]::GetFullPath($Request.job_directory).TrimEnd('\')
    if (-not $vmPath.Equals($jobPath, [StringComparison]::OrdinalIgnoreCase) -and
        -not $vmPath.StartsWith($jobPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'the owned VM configuration path escaped its job directory'
    }
    $disks = @(Get-VMHardDiskDrive -VM $VM -ErrorAction Stop)
    if ($disks.Count -ne 1 -or -not ([IO.Path]::GetFullPath($disks[0].Path).Equals(
        [IO.Path]::GetFullPath($Request.child_vhdx),
        [StringComparison]::OrdinalIgnoreCase
    ))) {
        throw 'the registered VM is not attached to the exact owned child VHDX'
    }
    if (-not [string]::IsNullOrEmpty($VM.Notes) -and $VM.Notes -ne $Request.marker) {
        throw 'the registered VM has a conflicting ownership marker'
    }
}

function Invoke-Cleanup([object] $Request) {
    Assert-FullPath $Request.job_directory 'job_directory'
    Assert-FullPath $Request.owner_file 'owner_file'
    Assert-FullPath $Request.child_vhdx 'child_vhdx'
    Assert-Contained $Request.job_directory $Request.work_root 'job_directory'
    Assert-Contained $Request.owner_file $Request.job_directory 'owner_file'
    Assert-Contained $Request.child_vhdx $Request.job_directory 'child_vhdx'
    Assert-ProtectedPath $Request.job_directory $false
    if (-not (Test-Path -LiteralPath $Request.owner_file -PathType Leaf)) {
        throw 'the exact Flence ownership manifest is missing; refusing cleanup'
    }
    Assert-ProtectedPath $Request.owner_file $false
    $owner = Get-Content -LiteralPath $Request.owner_file -Raw | ConvertFrom-Json
    if ($owner.schema -ne 'flence.hyperv.owner.v1' -or
        $owner.job_id -ne $Request.job_id -or
        $owner.vm_name -ne $Request.vm_name -or
        $owner.marker -ne $Request.marker -or
        -not ([IO.Path]::GetFullPath($owner.base_vhdx).Equals(
            [IO.Path]::GetFullPath($Request.base_vhdx),
            [StringComparison]::OrdinalIgnoreCase
        )) -or
        -not ([IO.Path]::GetFullPath($owner.child_vhdx).Equals(
            [IO.Path]::GetFullPath($Request.child_vhdx),
            [StringComparison]::OrdinalIgnoreCase
        ))) {
        throw 'the Flence ownership manifest does not match the cleanup request'
    }

    $vm = $null
    if ($owner.PSObject.Properties.Name -contains 'vm_id') {
        $vm = Get-VM -Id ([Guid]$owner.vm_id) -ErrorAction SilentlyContinue
    }
    if ($null -eq $vm) {
        $candidate = Get-VM -Name $Request.vm_name -ErrorAction SilentlyContinue
        if ($null -ne $candidate) {
            $vm = $candidate
        }
    }
    if ($null -ne $vm) {
        Assert-OwnedVm $vm $Request
        Stop-VM -VM $vm -TurnOff -Force -Confirm:$false -ErrorAction SilentlyContinue
        Remove-VM -VM $vm -Force -Confirm:$false -ErrorAction Stop
        if (Get-VM -Id $vm.Id -ErrorAction SilentlyContinue) {
            throw 'the VM remained registered after forced removal'
        }
    }

    if (Test-Path -LiteralPath $Request.child_vhdx -PathType Leaf) {
        $child = Get-VHD -Path $Request.child_vhdx -ErrorAction Stop
        if ($child.Attached -or -not ([IO.Path]::GetFullPath($child.ParentPath).Equals(
            [IO.Path]::GetFullPath($Request.base_vhdx),
            [StringComparison]::OrdinalIgnoreCase
        ))) {
            throw 'the child VHDX is attached or has the wrong sealed parent'
        }
    }
    Remove-Item -LiteralPath $Request.job_directory -Recurse -Force -ErrorAction Stop
    $vmAbsent = -not [bool](Get-VM -Name $Request.vm_name -ErrorAction SilentlyContinue)
    $stateAbsent = -not (Test-Path -LiteralPath $Request.job_directory)
    Write-ProtocolRecord 'FLENCE_HYPERV_CLEANUP:' ([ordered]@{
        schema = 'flence.hyperv.cleanup.v1'
        vm_absent = $vmAbsent
        state_absent = $stateAbsent
    })
}

try {
    $requestPath = $env:FLENCE_HYPERV_REQUEST
    $expectedRequestDigest = $env:FLENCE_HYPERV_REQUEST_SHA256
    Remove-Item Env:FLENCE_HYPERV_REQUEST -ErrorAction SilentlyContinue
    Remove-Item Env:FLENCE_HYPERV_REQUEST_SHA256 -ErrorAction SilentlyContinue
    Assert-FullPath $requestPath 'request path'
    if ($expectedRequestDigest -notmatch '^[a-f0-9]{64}$') {
        throw 'the pinned host-request digest is missing or invalid'
    }
    if (-not (Test-Path -LiteralPath $requestPath -PathType Leaf)) {
        throw 'the bounded host request is missing'
    }
    Assert-ProtectedPath $requestPath $false
    $requestBytes = [IO.File]::ReadAllBytes($requestPath)
    if ($requestBytes.Length -eq 0 -or $requestBytes.Length -gt 65536) {
        throw 'the host request violates its byte limit'
    }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $actualRequestDigest = [BitConverter]::ToString(
            $sha256.ComputeHash($requestBytes)
        ).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha256.Dispose()
    }
    if ($actualRequestDigest -ne $expectedRequestDigest) {
        throw 'the host request changed after the trusted launcher created it'
    }
    $request = [Text.Encoding]::UTF8.GetString($requestBytes) | ConvertFrom-Json
    Assert-ControlRequest $request
    Assert-Contained $requestPath $request.work_root 'request path'
    Import-Module -Name $request.module_manifest -Force -ErrorAction Stop
    switch ($request.operation) {
        'probe' {
            Assert-ExecutionRequest $request
            Invoke-Probe $request
        }
        'run' {
            Assert-ExecutionRequest $request
            Invoke-Run $request
        }
        'cleanup' { Invoke-Cleanup $request }
        default { throw 'unsupported Hyper-V control operation' }
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine('Hyper-V control failed: ' + $_.Exception.Message)
    exit 1
}
