# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting: open the **Security** tab on this repository and choose **Report a
vulnerability**. Please do not open a public issue for a security problem.

Include the affected crate or script, the Flence version or commit, your host
platform, and the smallest reproduction you can manage. If the issue involves a
sample binary, describe its behavior rather than attaching it.

Expect an acknowledgement within a few days. Flence is maintained on a
best-effort basis by a single maintainer, so please allow reasonable time for a
fix before disclosing publicly. Fixes are released on the `main` branch, and
security-relevant changes are called out in the release notes.

## Supported versions

Flence is pre-1.0 and moves quickly. Only the latest commit on `main` receives
security fixes. There are no backports to earlier tags.

## What Flence's isolation does and does not promise

Flence executes untrusted binaries. Understanding the boundary matters more here
than in most projects, so it is stated plainly rather than implied.

**What the runtime backends actually enforce.**

`runtime-trace@1` runs each sample in a disposable OCI container with networking
denied, a read-only root filesystem and input mount, all Linux capabilities
dropped, `no-new-privileges`, an unprivileged UID, and fixed CPU, memory, PID,
output, scratch-space, and wall-clock limits. Timeouts and cancellation
force-remove the container.

`runtime-windows@1` creates a fresh Generation 2 Hyper-V VM with a differencing
VHDX per job, removes every virtual NIC, communicates over PowerShell Direct
rather than a network or host share, and launches the sample suspended as an
unprivileged `FlenceRunner` account assigned to a Job Object before resume. The
sealed parent VHDX is verified against its SHA-256 manifest immediately before
attachment, and VM and disk removal is confirmed before a job completes.

Static analysis (`inspect-header`, `metadata-dump`) never executes the artifact.
It runs in a separate `flence-worker` process with bounded input: 256 MiB, 256
sections, 1,024 strings, and 1,024 symbols.

**What is explicitly not promised.**

- Neither backend is a defense against kernel driver exploits, hypervisor
  escapes, or firmware attacks. A sample that carries a working escape for your
  container runtime or hypervisor will escape.
- Wine-based PE execution in the OCI image is compatibility analysis, not a
  Windows kernel. Behavior observed under Wine may differ from real Windows.
  Use `runtime-windows@1` when native Windows user-mode behavior matters.
- Flence does not attempt to defeat anti-analysis, sandbox detection, or
  timing-based evasion. Samples can and do detect that they are being observed.
- Bounded resource limits mitigate accidental resource exhaustion. They are not
  a defense against a determined denial-of-service payload.

**Code provenance.** Flence was written primarily by AI models — chiefly Claude
(Anthropic) and GPT 5.6 (OpenAI), among others — under the maintainer's
direction. The isolation policies are deliberate and test-covered, but they have
received no third-party security audit, and AI-generated code can contain subtle
errors that a passing test suite does not surface. Weigh the guarantees above
accordingly: treat them as a careful best-effort design rather than an audited
boundary, and read `crates/flence-sandbox` yourself if containment matters to
you.

**No warranty, no liability.** Flence is provided "as is" under the MIT and
Apache-2.0 licenses, whose warranty disclaimers and limitation-of-liability
terms apply in full. The author and contributors accept no responsibility for
any harm, damage, data loss, or system compromise resulting from running Flence
or anything Flence executes, including the case where a sample escapes the
container or virtual machine. You are likewise solely responsible for
establishing that you are permitted to analyze whatever you point it at. See
the Disclaimer section of the [README](README.md#disclaimer).

**Operational guidance.** For genuinely hostile samples, run Flence on a
dedicated, fully patched analysis host that you are willing to rebuild, on a
network segment you are willing to lose. Do not analyze hostile samples on a
machine holding credentials or data you care about.

Reports that a sample escaped isolation are in scope and welcome. Reports that
amount to "malware can tell it is in a sandbox" are known and out of scope.

## Cooperative Python execution

The `flence_agent` control channel is loopback-only and authenticated with a
per-process capability token. It is opt-in: a Python application must install
the agent itself. Flence does not attach to, inject into, or modify
unregistered Python processes. Weaknesses in the token handling, the loopback
binding, or the bounds on executed code are in scope.

## Intended use

Flence is a tool for analyzing software you are authorized to analyze — your own
binaries, samples you have permission to examine, malware in a research or
incident-response capacity, and CTF or training material. Whether a particular
act of reverse engineering is lawful depends on the software, the applicable
license, and your jurisdiction, and that determination is yours to make.
