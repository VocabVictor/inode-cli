#Requires -Version 7
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$taskName = 'inode-vpn'
$installation = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'inode'
if (-not [string]::Equals([IO.Path]::GetFullPath($PSScriptRoot), $installation, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Run the installed setup script from Program Files.'
}
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$directory = Join-Path (Join-Path $installation 'data') $sid
$credentialPath = Join-Path $directory 'cred.dpapi'
$task = Get-ScheduledTask -TaskName $taskName
$expectedExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
$expectedArguments = '-NoProfile -File "' + (Join-Path $installation 'inode-vpn.ps1') + '"'
$actions = @($task.Actions)
if ($actions.Count -ne 1 -or
    -not [string]::Equals($actions[0].Execute, $expectedExe, [StringComparison]::OrdinalIgnoreCase) -or
    -not ($actions[0].Arguments -eq $expectedArguments -or $actions[0].Arguments.StartsWith($expectedArguments + ' ', [StringComparison]::OrdinalIgnoreCase)) -or
    -not [string]::Equals($actions[0].WorkingDirectory, $installation, [StringComparison]::OrdinalIgnoreCase) -or
    $task.Principal.RunLevel -ne 'Highest') {
    throw 'Update the scheduled task to use the protected PowerShell and inode installation paths before saving credentials.'
}
try { $taskSid = [Security.Principal.SecurityIdentifier]::new($task.Principal.UserId).Value }
catch { $taskSid = [Security.Principal.NTAccount]::new($task.Principal.UserId).Translate([Security.Principal.SecurityIdentifier]).Value }
if ($taskSid -ne $sid) { throw 'The scheduled task must run as the same Windows user that stores the DPAPI credential.' }
$password = Read-Host 'Enter the current VPN password (hidden; not a password change)' -AsSecureString
if ($password.Length -eq 0) { throw 'Empty password; saved credentials unchanged.' }
$confirmation = Read-Host 'Enter it again' -AsSecureString
function PasswordsMatch([Security.SecureString]$left, [Security.SecureString]$right) {
    if ($left.Length -ne $right.Length) { return $false }
    $first = [IntPtr]::Zero
    $second = [IntPtr]::Zero
    try {
        $first = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($left)
        $second = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($right)
        $difference = 0
        for ($i = 0; $i -lt $left.Length; $i++) {
            $difference = $difference -bor ([Runtime.InteropServices.Marshal]::ReadInt16($first, $i * 2) -bxor [Runtime.InteropServices.Marshal]::ReadInt16($second, $i * 2))
        }
        return $difference -eq 0
    } finally {
        if ($first -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($first) }
        if ($second -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($second) }
    }
}
try {
    if (-not (PasswordsMatch $password $confirmation)) {
        throw 'Passwords differ; saved credentials unchanged.'
    }
    if ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running') {
        throw 'VPN task is running; saved credentials unchanged.'
    }
    $null = New-Item -ItemType Directory -Path $directory -Force
    $encrypted = ConvertFrom-SecureString $password
    $temporary = Join-Path $directory ([Guid]::NewGuid().ToString('N'))
    try {
        [IO.File]::WriteAllText($temporary, $encrypted)
        [IO.File]::Move($temporary, $credentialPath, $true)
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
    }
    Start-ScheduledTask -TaskName $taskName
    Write-Host 'Saved using Windows DPAPI. Automatic VPN login started.'
    Write-Host "Check: Get-Content '$directory\vpn.log' -Tail 8"
} finally {
    $password.Dispose()
    $confirmation.Dispose()
}
