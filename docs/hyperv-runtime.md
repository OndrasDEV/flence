# Native Windows Hyper-V runtime

`runtime-windows@1` is an opt-in native Windows backend. It never executes an
artifact on the host and never silently falls back to Wine. Each job creates a
fresh Generation 2 VM backed by a disposable differencing VHDX. The parent disk
must be provisioned and licensed by the operator.

## Host prerequisites

- Windows 11 Pro or Enterprise with hardware virtualization enabled.
- Hyper-V and the Hyper-V PowerShell management tools.
- A fully patched dedicated analysis host is strongly recommended for hostile
  samples. Hyper-V is a stronger boundary, not a guarantee against hypervisor
  or firmware vulnerabilities.

Enable Hyper-V from an elevated PowerShell window, then reboot if Windows asks:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
```

The identity running Flence must be an administrator or a member of
`Hyper-V Administrators`. Sign out and back in after changing group membership.

## Prepare the sealed guest

1. Create a Generation 2 VM with a clean x86-64 Windows 10/11 or Windows Server
   2016+ installation. Do not attach it to a network while preparing the final
   analysis image.
2. Copy the files from `virtualization/hyperv` into the guest.
3. In an elevated guest PowerShell window run:

   ```powershell
   $controller = Get-Credential '.\FlenceController'
   .\prepare-template.ps1 -ControllerCredential $controller
   ```

   This creates the administrator used only by PowerShell Direct, a distinct
   standard `FlenceRunner` account with a random machine-DPAPI-protected
   credential, and a SYSTEM broker task. The broker owns the request/result
   directory, starts the target suspended as `FlenceRunner`, assigns it to the
   constrained Job Object, and only then resumes it. The sample sees its input
   and writable scratch directory, but it cannot read the nonce or write the
   completion record. Record the printed guest-runner SHA-256.
4. Apply Windows updates, clear the disposable job directory, shut the guest
   down, detach its VHDX, and remove the preparation VM registration. Never
   checkpoint, merge, mount, or boot the sealed parent after this point.
5. Store the parent VHDX and its manifest outside all Flence projects and
   outside the disposable job root. Set the VHDX read-only and use
   inheritance-protected ACLs restricted to Administrators, SYSTEM, and
   read-only access for the Flence service identity.
6. Copy `image-manifest.example.json`, fill in the Windows build, the SHA-256 of
   the parent VHDX, and the recorded guest-runner digest, then protect the
   manifest with the same read-only ACL.

## Store the guest credential

From the host, while signed in as the same Windows identity that will run
Flence:

```powershell
$credential = Get-Credential '.\FlenceController'
$credential | Export-Clixml -LiteralPath C:\ProgramData\Flence\HyperV\controller.clixml
```

On Windows, the credential in this CLIXML file is encrypted with DPAPI for that
user on that machine. Disable ACL inheritance and grant read access only to the
Flence identity and SYSTEM. Apply the same protected-file rule to the image
manifest. The password is never placed in Flence arguments, environment
variables, project data, results, or logs.

## Configure and verify Flence

Create an empty, dedicated work directory with enough disk space for disposable
VHDX files. Its ACL is part of the trust boundary: disable inheritance and
grant access only to SYSTEM, Administrators, and the identity running Flence.
For example, from an elevated shell running as that identity:

```powershell
$workRoot = 'D:\FlenceJobs'
$flenceIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
New-Item -ItemType Directory -Path $workRoot -Force | Out-Null
icacls.exe $workRoot /inheritance:r | Out-Null
icacls.exe $workRoot /grant:r `
    '*S-1-5-18:(OI)(CI)F' `
    '*S-1-5-32-544:(OI)(CI)F' `
    "${flenceIdentity}:(OI)(CI)F" | Out-Null
```

Do not share a work root between service instances. Flence takes an exclusive
OS file lock, reconciles only exact resources described by protected ownership
manifests before probing or starting a job, and keeps the backend unavailable
if verified cleanup cannot complete.

Set these variables in the shell that starts Flence:

```powershell
$env:FLENCE_HYPERV_BASE_VHDX = 'D:\FlenceImages\windows-runtime.vhdx'
$env:FLENCE_HYPERV_IMAGE_MANIFEST = 'D:\FlenceImages\windows-runtime.json'
$env:FLENCE_HYPERV_CREDENTIAL = 'C:\ProgramData\Flence\HyperV\controller.clixml'
$env:FLENCE_HYPERV_WORK_ROOT = 'D:\FlenceJobs'

cargo run -p flence-cli -- runtime backends
```

The `hyper-v` row must say `available`. This verifies the host, protected
configuration, sealed-image digest, credential, and Hyper-V service. The first
real job additionally boots a disposable guest and verifies PowerShell Direct,
the guest broker digest, task identity, and guest ACLs. If any check fails,
Flence reports the failed precondition and does not run the sample.

Run a PE artifact through the native backend:

```powershell
cargo run -p flence-cli -- analyze <PROJECT> <ARTIFACT_ID> --analyzer runtime-windows
cargo run -p flence-cli -- jobs result <PROJECT> <JOB_ID>
```

The v1 policy is fixed: two vCPUs, 4 GiB RAM, no NIC, no host share, 64-process
guest Job Object, 2 GiB target-job memory, 60-second target timeout, 64 KiB per
output stream while excess bytes are continuously drained, 8 GiB maximum
child-VHDX growth, and a 16 GiB host free-space reserve.
