Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$brokerRoot = 'C:\ProgramData\Flence\Broker'
$sampleRoot = 'C:\ProgramData\Flence\Sample'
$scratchRoot = 'C:\ProgramData\Flence\Scratch'
$requestPath = Join-Path $brokerRoot 'request.json'
$inputPath = Join-Path $sampleRoot 'input.bin'
$secretPath = Join-Path $brokerRoot 'runner.secret'
$resultPath = Join-Path $brokerRoot 'result.json'
$temporaryResult = Join-Path $brokerRoot 'result.tmp'

function Write-Result([object] $Value) {
    $json = $Value | ConvertTo-Json -Compress -Depth 8
    $encoding = [Text.UTF8Encoding]::new($false)
    [IO.File]::WriteAllText($temporaryResult, $json, $encoding)
    if (Test-Path -LiteralPath $resultPath -PathType Leaf) {
        [IO.File]::Replace($temporaryResult, $resultPath, $null)
    }
    else {
        [IO.File]::Move($temporaryResult, $resultPath)
    }
}

try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($identity.User.Value -ne 'S-1-5-18') {
        throw 'the trusted guest broker must execute as LocalSystem'
    }
    foreach ($root in @($brokerRoot, $sampleRoot, $scratchRoot)) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) {
            throw "the fixed trust-zone directory is missing: $root"
        }
    }
    if (-not (Test-Path -LiteralPath $requestPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $inputPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $secretPath -PathType Leaf)) {
        throw 'the fixed request, input, or runner credential is missing'
    }
    $requestBytes = [IO.File]::ReadAllBytes($requestPath)
    if ($requestBytes.Length -gt 65536) {
        throw 'the guest request exceeds its byte limit'
    }
    $request = [Text.Encoding]::UTF8.GetString($requestBytes) | ConvertFrom-Json
    if ($request.schema -ne 'flence.hyperv.request.v1' -or
        $request.job_id -notmatch '^[A-Za-z0-9-]{1,80}$' -or
        $request.nonce -notmatch '^[a-f0-9]{64}$' -or
        $request.input_sha256 -notmatch '^[a-f0-9]{64}$' -or
        @($request.arguments).Count -ne 0 -or
        [uint64]$request.timeout_ms -eq 0 -or
        [uint64]$request.timeout_ms -gt 60000 -or
        [uint64]$request.output_limit_bytes -eq 0 -or
        [uint64]$request.output_limit_bytes -gt 65536) {
        throw 'the guest request violates protocol v1'
    }
    $actualDigest = (Get-FileHash -LiteralPath $inputPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualDigest -ne $request.input_sha256) {
        throw 'the staged input digest changed inside the guest'
    }
    $inputStream = [IO.File]::Open(
        $inputPath,
        [IO.FileMode]::Open,
        [IO.FileAccess]::Read,
        [IO.FileShare]::Read
    )
    try {
        $magic = New-Object byte[] 2
        $magicCount = $inputStream.Read($magic, 0, 2)
    }
    finally {
        $inputStream.Dispose()
    }
    if ($magicCount -ne 2 -or $magic[0] -ne 0x4d -or $magic[1] -ne 0x5a) {
        throw 'runtime-windows accepts only PE inputs'
    }

    if (-not ('FlenceGuest.SystemBroker' -as [type])) {
        Add-Type -ReferencedAssemblies @('System.dll', 'System.Core.dll', 'System.Security.dll') `
            -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace FlenceGuest {
    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO {
        public int cb;
        public string reserved;
        public string desktop;
        public string title;
        public uint x;
        public uint y;
        public uint xSize;
        public uint ySize;
        public uint xCountChars;
        public uint yCountChars;
        public uint fillAttribute;
        public uint flags;
        public ushort showWindow;
        public ushort reserved2;
        public IntPtr reserved2Pointer;
        public IntPtr standardInput;
        public IntPtr standardOutput;
        public IntPtr standardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION {
        public IntPtr process;
        public IntPtr thread;
        public uint processId;
        public uint threadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IO_COUNTERS {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    public sealed class CapturedBytes {
        public byte[] Bytes { get; set; }
        public bool Truncated { get; set; }
    }

    public sealed class ExecutionResult {
        public int? ExitCode { get; set; }
        public bool TimedOut { get; set; }
        public long DurationMilliseconds { get; set; }
        public CapturedBytes StandardOutput { get; set; }
        public CapturedBytes StandardError { get; set; }
    }

    public static class SystemBroker {
        const uint LOGON32_LOGON_INTERACTIVE = 2;
        const uint LOGON32_PROVIDER_DEFAULT = 0;
        const uint CREATE_SUSPENDED = 0x00000004;
        const uint CREATE_NO_WINDOW = 0x08000000;
        const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        const uint STARTF_USESTDHANDLES = 0x00000100;
        const uint HANDLE_FLAG_INHERIT = 0x00000001;
        const uint WAIT_OBJECT_0 = 0x00000000;
        const uint WAIT_TIMEOUT = 0x00000102;
        const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;
        const uint JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200;
        const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        const int JobObjectExtendedLimitInformation = 9;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool LogonUser(
            string username,
            string domain,
            IntPtr password,
            uint logonType,
            uint logonProvider,
            out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool CreateProcessAsUser(
            IntPtr token,
            string applicationName,
            StringBuilder commandLine,
            IntPtr processAttributes,
            IntPtr threadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
            uint creationFlags,
            IntPtr environment,
            string currentDirectory,
            ref STARTUPINFO startupInfo,
            out PROCESS_INFORMATION processInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool CreatePipe(
            out IntPtr readPipe,
            out IntPtr writePipe,
            ref SECURITY_ATTRIBUTES attributes,
            uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr CreateJobObject(IntPtr attributes, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool SetInformationJobObject(
            IntPtr job,
            int informationClass,
            IntPtr information,
            uint length);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool TerminateJobObject(IntPtr job, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool CloseHandle(IntPtr handle);

        static void Require(bool success) {
            if (!success) throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        static void Close(ref IntPtr handle) {
            if (handle != IntPtr.Zero) {
                CloseHandle(handle);
                handle = IntPtr.Zero;
            }
        }

        static void CreateCapturePipe(out IntPtr readPipe, out IntPtr writePipe) {
            var attributes = new SECURITY_ATTRIBUTES {
                Length = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
                SecurityDescriptor = IntPtr.Zero,
                InheritHandle = true
            };
            Require(CreatePipe(out readPipe, out writePipe, ref attributes, 0));
            try {
                Require(SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0));
            } catch {
                Close(ref readPipe);
                Close(ref writePipe);
                throw;
            }
        }

        static void CreateInputPipe(out IntPtr readPipe, out IntPtr writePipe) {
            var attributes = new SECURITY_ATTRIBUTES {
                Length = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
                SecurityDescriptor = IntPtr.Zero,
                InheritHandle = true
            };
            Require(CreatePipe(out readPipe, out writePipe, ref attributes, 0));
            try {
                Require(SetHandleInformation(writePipe, HANDLE_FLAG_INHERIT, 0));
            } catch {
                Close(ref readPipe);
                Close(ref writePipe);
                throw;
            }
        }

        static CapturedBytes DrainPipe(IntPtr readPipe, int limit) {
            var capture = new CapturedBytes();
            using (var safeHandle = new SafeFileHandle(readPipe, true))
            using (var stream = new FileStream(safeHandle, FileAccess.Read, 4096, false))
            using (var retained = new MemoryStream(Math.Min(limit, 16384))) {
                byte[] buffer = new byte[8192];
                try {
                    while (true) {
                        int count = stream.Read(buffer, 0, buffer.Length);
                        if (count == 0) break;
                        int remaining = Math.Max(0, limit - (int)retained.Length);
                        int keep = Math.Min(count, remaining);
                        if (keep != 0) retained.Write(buffer, 0, keep);
                        if (keep != count) capture.Truncated = true;
                    }
                    capture.Bytes = retained.ToArray();
                    return capture;
                } finally {
                    Array.Clear(buffer, 0, buffer.Length);
                }
            }
        }

        static IntPtr BuildEnvironment(string systemRoot, string scratchRoot) {
            string environment =
                "COMSPEC=" + Path.Combine(systemRoot, "System32", "cmd.exe") + "\0" +
                "SystemRoot=" + systemRoot + "\0" +
                "TEMP=" + scratchRoot + "\0" +
                "TMP=" + scratchRoot + "\0" +
                "WINDIR=" + systemRoot + "\0\0";
            return Marshal.StringToHGlobalUni(environment);
        }

        static IntPtr CreateLimitedJob() {
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            var limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                JOB_OBJECT_LIMIT_JOB_MEMORY |
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            limits.BasicLimitInformation.ActiveProcessLimit = 64;
            limits.JobMemoryLimit = (UIntPtr)(2UL * 1024UL * 1024UL * 1024UL);
            int size = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr pointer = Marshal.AllocHGlobal(size);
            try {
                Marshal.StructureToPtr(limits, pointer, false);
                Require(SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    pointer,
                    (uint)size));
                return job;
            } catch {
                Close(ref job);
                throw;
            } finally {
                Marshal.FreeHGlobal(pointer);
            }
        }

        static IntPtr LogonRunner(string secretPath) {
            long secretLength = new FileInfo(secretPath).Length;
            if (secretLength == 0 || secretLength > 4096)
                throw new InvalidDataException("runner credential has an invalid length");
            byte[] protectedPassword = File.ReadAllBytes(secretPath);
            byte[] entropy = Encoding.UTF8.GetBytes("Flence.HyperV.RunnerCredential.v1");
            byte[] passwordBytes = null;
            char[] passwordChars = null;
            GCHandle pinned = default(GCHandle);
            try {
                passwordBytes = ProtectedData.Unprotect(
                    protectedPassword,
                    entropy,
                    DataProtectionScope.LocalMachine);
                int charCount = Encoding.UTF8.GetCharCount(passwordBytes);
                passwordChars = new char[charCount + 1];
                Encoding.UTF8.GetChars(
                    passwordBytes, 0, passwordBytes.Length, passwordChars, 0);
                pinned = GCHandle.Alloc(passwordChars, GCHandleType.Pinned);
                IntPtr token;
                Require(LogonUser(
                    "FlenceRunner",
                    ".",
                    pinned.AddrOfPinnedObject(),
                    LOGON32_LOGON_INTERACTIVE,
                    LOGON32_PROVIDER_DEFAULT,
                    out token));
                return token;
            } finally {
                if (pinned.IsAllocated) pinned.Free();
                if (passwordChars != null) Array.Clear(passwordChars, 0, passwordChars.Length);
                if (passwordBytes != null) Array.Clear(passwordBytes, 0, passwordBytes.Length);
                Array.Clear(protectedPassword, 0, protectedPassword.Length);
                Array.Clear(entropy, 0, entropy.Length);
            }
        }

        public static ExecutionResult Run(
            string inputPath,
            string scratchRoot,
            string secretPath,
            int timeoutMilliseconds,
            int outputLimit) {
            IntPtr token = IntPtr.Zero;
            IntPtr job = IntPtr.Zero;
            IntPtr environment = IntPtr.Zero;
            IntPtr stdoutRead = IntPtr.Zero;
            IntPtr stdoutWrite = IntPtr.Zero;
            IntPtr stderrRead = IntPtr.Zero;
            IntPtr stderrWrite = IntPtr.Zero;
            IntPtr stdinRead = IntPtr.Zero;
            IntPtr stdinWrite = IntPtr.Zero;
            var processInfo = new PROCESS_INFORMATION();
            Task<CapturedBytes> stdoutTask = null;
            Task<CapturedBytes> stderrTask = null;
            bool assigned = false;
            bool terminated = false;
            var stopwatch = new Stopwatch();
            try {
                token = LogonRunner(secretPath);
                job = CreateLimitedJob();
                CreateCapturePipe(out stdoutRead, out stdoutWrite);
                CreateCapturePipe(out stderrRead, out stderrWrite);
                CreateInputPipe(out stdinRead, out stdinWrite);
                string systemRoot = Environment.GetEnvironmentVariable("SystemRoot");
                if (String.IsNullOrEmpty(systemRoot))
                    throw new InvalidOperationException("SystemRoot is unavailable");
                environment = BuildEnvironment(systemRoot, scratchRoot);
                var startup = new STARTUPINFO {
                    cb = Marshal.SizeOf(typeof(STARTUPINFO)),
                    flags = STARTF_USESTDHANDLES,
                    standardInput = stdinRead,
                    standardOutput = stdoutWrite,
                    standardError = stderrWrite
                };
                var commandLine = new StringBuilder("\"" + inputPath + "\"");
                Require(CreateProcessAsUser(
                    token,
                    inputPath,
                    commandLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    true,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                    environment,
                    scratchRoot,
                    ref startup,
                    out processInfo));
                Close(ref stdoutWrite);
                Close(ref stderrWrite);
                Close(ref stdinRead);
                Close(ref stdinWrite);
                Require(AssignProcessToJobObject(job, processInfo.process));
                assigned = true;

                IntPtr ownedStdoutRead = stdoutRead;
                IntPtr ownedStderrRead = stderrRead;
                stdoutRead = IntPtr.Zero;
                stderrRead = IntPtr.Zero;
                stdoutTask = Task.Run(() => DrainPipe(ownedStdoutRead, outputLimit));
                stderrTask = Task.Run(() => DrainPipe(ownedStderrRead, outputLimit));

                stopwatch.Start();
                if (ResumeThread(processInfo.thread) == UInt32.MaxValue)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                uint wait = WaitForSingleObject(processInfo.process, (uint)timeoutMilliseconds);
                bool timedOut;
                int? exitCode;
                if (wait == WAIT_TIMEOUT) {
                    timedOut = true;
                    exitCode = null;
                } else if (wait == WAIT_OBJECT_0) {
                    timedOut = false;
                    uint nativeExitCode;
                    Require(GetExitCodeProcess(processInfo.process, out nativeExitCode));
                    exitCode = unchecked((int)nativeExitCode);
                } else {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                Require(TerminateJobObject(job, 1));
                terminated = true;
                WaitForSingleObject(processInfo.process, 5000);
                if (!Task.WaitAll(new Task[] { stdoutTask, stderrTask }, 5000))
                    throw new TimeoutException("output pipes did not drain after job termination");
                stopwatch.Stop();
                return new ExecutionResult {
                    ExitCode = exitCode,
                    TimedOut = timedOut,
                    DurationMilliseconds = stopwatch.ElapsedMilliseconds,
                    StandardOutput = stdoutTask.Result,
                    StandardError = stderrTask.Result
                };
            } finally {
                if (processInfo.process != IntPtr.Zero && !assigned)
                    TerminateProcess(processInfo.process, 1);
                if (job != IntPtr.Zero && !terminated) TerminateJobObject(job, 1);
                Close(ref processInfo.thread);
                Close(ref processInfo.process);
                Close(ref stdinRead);
                Close(ref stdinWrite);
                Close(ref stdoutRead);
                Close(ref stdoutWrite);
                Close(ref stderrRead);
                Close(ref stderrWrite);
                Close(ref job);
                Close(ref token);
                if (environment != IntPtr.Zero) Marshal.FreeHGlobal(environment);
            }
        }
    }
}
'@
    }

    $execution = [FlenceGuest.SystemBroker]::Run(
        $inputPath,
        $scratchRoot,
        $secretPath,
        [int]$request.timeout_ms,
        [int]$request.output_limit_bytes
    )
    Write-Result ([ordered]@{
        schema = 'flence.hyperv.result.v1'
        job_id = $request.job_id
        nonce = $request.nonce
        input_sha256 = $request.input_sha256
        runner_version = '1'
        exit_code = $execution.ExitCode
        timed_out = $execution.TimedOut
        duration_ms = [uint64]$execution.DurationMilliseconds
        stdout_base64 = [Convert]::ToBase64String($execution.StandardOutput.Bytes)
        stderr_base64 = [Convert]::ToBase64String($execution.StandardError.Bytes)
        stdout_truncated = $execution.StandardOutput.Truncated
        stderr_truncated = $execution.StandardError.Truncated
    })
}
catch {
    Write-Result ([ordered]@{
        schema = 'flence.hyperv.infrastructure.v1'
        runner_version = '1'
        error = 'the trusted guest runner could not complete the fixed execution protocol'
    })
    exit 1
}
