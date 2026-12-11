# Hosted-runner adapter; production token enforcement remains unchanged.
# https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken
# https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw
# https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Use only on disposable GitHub Actions runners' }
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class MediumTests {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct Startup {
        public int cb; public string reserved, desktop, title;
        public int x, y, width, height, charsX, charsY, fill, flags;
        public short show, reservedSize; public IntPtr reservedPtr, input, output, error;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { public IntPtr process, thread; public int processId, threadId; }
    [StructLayout(LayoutKind.Sequential)]
    struct Label { public IntPtr sid; public uint attributes; }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle, uint timeout);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool CreateRestrictedToken(IntPtr token, uint flags, uint disabledCount, IntPtr disabled, uint deletedCount, IntPtr deleted, uint restrictedCount, IntPtr restricted, out IntPtr result);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ConvertStringSidToSid(string text, out IntPtr sid);
    [DllImport("advapi32.dll")] static extern uint GetLengthSid(IntPtr sid);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool SetTokenInformation(IntPtr token, int kind, ref Label label, uint size);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessWithTokenW(IntPtr token, uint logonFlags, string app, StringBuilder command, uint flags, IntPtr environment, string directory, ref Startup startup, out ProcessInfo process);
    static void Check(bool success, string operation) {
        if (!success) throw new Win32Exception(Marshal.GetLastWin32Error(), operation);
    }
    public static int Run(string executable, string command, string directory, Action progress) {
        IntPtr original=IntPtr.Zero, reduced=IntPtr.Zero, sid=IntPtr.Zero;
        ProcessInfo child=new ProcessInfo();
        try {
            Check(OpenProcessToken(GetCurrentProcess(), 0xF01FF, out original), "Open runner token");
            // LUA_TOKEN filters administrator groups and privileges.
            Check(CreateRestrictedToken(original, 4, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out reduced), "Create filtered user token");
            Check(ConvertStringSidToSid("S-1-16-8192", out sid), "Create Medium SID");
            Label label=new Label { sid=sid, attributes=0x20 };
            Check(SetTokenInformation(reduced, 25, ref label, (uint)Marshal.SizeOf<Label>()+GetLengthSid(sid)), "Set Medium integrity");
            Startup startup=new Startup { cb=Marshal.SizeOf<Startup>() };
            Check(CreateProcessWithTokenW(reduced, 0, executable, new StringBuilder(command), 0x08000000, IntPtr.Zero, directory, ref startup, out child), "Launch Medium tests");
            uint wait;
            while ((wait=WaitForSingleObject(child.process, 1000))==258) progress();
            progress();
            if (wait!=0) throw new Win32Exception(Marshal.GetLastWin32Error(), "Wait for tests");
            uint code;
            Check(GetExitCodeProcess(child.process, out code), "Read test exit code");
            return checked((int)code);
        } finally {
            if (child.thread!=IntPtr.Zero) CloseHandle(child.thread);
            if (child.process!=IntPtr.Zero) CloseHandle(child.process);
            if (sid!=IntPtr.Zero) LocalFree(sid);
            if (reduced!=IntPtr.Zero) CloseHandle(reduced);
            if (original!=IntPtr.Zero) CloseHandle(original);
        }
    }
}
"@
$childScript = Join-Path $env:RUNNER_TEMP 'marshal-medium-child.ps1'
$log = Join-Path $env:RUNNER_TEMP 'marshal-medium-tests.log'
@'
$ErrorActionPreference = 'Stop'
$log = Join-Path $env:RUNNER_TEMP 'marshal-medium-tests.log'
& {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'CI test process still has enabled Administrator role'
    }
    $groups = whoami /groups /fo csv
    if ($LASTEXITCODE -ne 0 -or ($groups -join "`n") -notmatch 'S-1-16-8192') {
        throw 'CI tests require Medium integrity'
    }
    Write-Output 'Verified non-administrator Medium-integrity CI test process'
    cargo test --workspace --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "Workspace tests failed: $LASTEXITCODE" }
} *> $log
'@ | Set-Content -LiteralPath $childScript -Encoding utf8
$pwsh = (Get-Process -Id $PID).Path
$command = '"' + $pwsh + '" -NoLogo -NoProfile -NonInteractive -File "' + $childScript + '"'
$script:testLogReader = $null
try {
    $code = [MediumTests]::Run($pwsh, $command, (Get-Location).Path, [Action]{
        if ($null -eq $script:testLogReader -and (Test-Path -LiteralPath $log)) {
            $stream = [IO.File]::Open($log, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $script:testLogReader = [IO.StreamReader]::new($stream)
        }
        if ($null -ne $script:testLogReader) {
            $chunk = $script:testLogReader.ReadToEnd()
            if ($chunk.Length -gt 0) { Write-Host -NoNewline $chunk }
        }
    })
} finally {
    if ($null -ne $script:testLogReader) { $script:testLogReader.Dispose() }
}
if ($code -ne 0) { throw "Medium-integrity workspace tests failed: $code" }
