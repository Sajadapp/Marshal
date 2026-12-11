# Run the unchanged test suite as a standard user on a disposable hosted VM.
# Hosted Windows runners have administrator access:
# https://docs.github.com/en/actions/reference/runners/github-hosted-runners#administrative-privileges
# https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/new-localuser
# https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/start-process
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Use only on disposable GitHub-hosted runners'
}
$account = 'marshal-ci'
$password = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + '!aA1') -AsPlainText -Force
$user = New-LocalUser -Name $account -Password $password -Description 'Disposable standard CI test user'
$credential = [PSCredential]::new("$env:COMPUTERNAME\$account", $password)
$workspace = (Get-Location).Path
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
$fixture = Join-Path $env:RUNNER_TEMP 'marshal-ci'
New-Item -ItemType Directory -Path $fixture | Out-Null
# Grant the standard test account access only to the disposable checkout,
# compiler/cache and test directory. No administrator group membership is granted.
foreach ($path in @($workspace, $cargoHome, $rustupHome, $fixture)) {
    & icacls $path /grant "*$($user.SID.Value):(OI)(CI)M" /T /Q
    if ($LASTEXITCODE -ne 0) { throw "Cannot grant CI user access to $path" }
}
$childScript = Join-Path $fixture 'tests.ps1'
@'
param([string]$Workspace, [string]$CargoHome, [string]$RustupHome, [string]$Fixture)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Workspace tests require a standard non-administrator account'
}
$groups = whoami /groups /fo csv
if ($LASTEXITCODE -ne 0 -or ($groups -join "`n") -notmatch 'S-1-16-8192') {
    throw 'Workspace tests require Medium integrity'
}
Write-Output 'Verified standard non-administrator Medium-integrity CI account'
$env:CARGO_HOME = $CargoHome
$env:RUSTUP_HOME = $RustupHome
$env:TEMP = $Fixture
$env:TMP = $Fixture
$env:PATH = (Join-Path $CargoHome 'bin') + ';' + $env:PATH
Set-Location -LiteralPath $Workspace
cargo test --workspace --locked --offline
if ($LASTEXITCODE -ne 0) { throw "Workspace tests failed: $LASTEXITCODE" }
'@ | Set-Content -LiteralPath $childScript -Encoding utf8
$stdout = Join-Path $fixture 'stdout.log'
$stderr = Join-Path $fixture 'stderr.log'
$pwsh = (Get-Process -Id $PID).Path
$arguments = '-NoLogo -NoProfile -NonInteractive -File "' + $childScript +
    '" -Workspace "' + $workspace + '" -CargoHome "' + $cargoHome +
    '" -RustupHome "' + $rustupHome + '" -Fixture "' + $fixture + '"'
Write-Output 'Starting full workspace tests under disposable standard account'
$child = Start-Process -FilePath $pwsh -ArgumentList $arguments -Credential $credential -LoadUserProfile -WorkingDirectory $workspace -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
$readers = @()
try {
    foreach ($path in @($stdout, $stderr)) {
        $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        $readers += [IO.StreamReader]::new($stream)
    }
    do {
        foreach ($reader in $readers) {
            $chunk = $reader.ReadToEnd()
            if ($chunk.Length -gt 0) { Write-Host -NoNewline $chunk }
        }
        $exited = $child.WaitForExit(1000)
    } while (-not $exited)
    foreach ($reader in $readers) {
        $chunk = $reader.ReadToEnd()
        if ($chunk.Length -gt 0) { Write-Host -NoNewline $chunk }
    }
    if ($child.ExitCode -ne 0) { throw "Standard-account workspace tests failed: $($child.ExitCode)" }
} finally {
    foreach ($reader in $readers) { $reader.Dispose() }
    $child.Dispose()
}
# The entire hosted VM, including this account, is discarded after the job.
