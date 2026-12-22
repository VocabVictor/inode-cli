#Requires -Version 7
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$BinaryDirectory
)
$ErrorActionPreference = 'Stop'
$destination = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'inode'
$source = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$exe = Join-Path $source 'inode.exe'
$dll = Join-Path $source 'wintun.dll'
foreach ($file in @($exe, $dll)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" }
}
$wintunHashes = @('e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
    'f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80',
    'd694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931',
    'daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9')
if ($wintunHashes -notcontains (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -or
    (Get-AuthenticodeSignature -LiteralPath $dll).Status -ne 'Valid') {
    throw 'Wintun hash or Authenticode verification failed.'
}

# Install executable, DLL and scheduled-task scripts under one administrator-owned ACL.
if (-not (Test-Path -LiteralPath $destination)) {
    $null = New-Item -ItemType Directory -Path $destination
}
if ((Get-Item -LiteralPath $destination -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Installation directory must not be a reparse point.'
}
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$acl.SetOwner($admin)
foreach ($entry in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
    $sid = [Security.Principal.SecurityIdentifier]::new($entry[0])
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, $entry[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $destination -AclObject $acl
$data = Join-Path $destination 'data'
if (-not (Test-Path -LiteralPath $data)) { $null = New-Item -ItemType Directory -Path $data }
if ((Get-Item -LiteralPath $data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Credential directory must not be a reparse point.'
}
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$acl.SetOwner($admin)
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $data -AclObject $acl

$files = @($exe, $dll, (Join-Path $PSScriptRoot 'inode-vpn.ps1'),
    (Join-Path $PSScriptRoot 'inode-vpn-setup.ps1'), (Join-Path $PSScriptRoot 'inode-process-output.ps1'))
foreach ($file in $files) {
    $target = Join-Path $destination ([IO.Path]::GetFileName($file))
    # Replace files through a new file inheriting the protected directory ACL.
    $temporary = Join-Path $destination ([Guid]::NewGuid().ToString('N') + [IO.Path]::GetExtension($file))
    try {
        [IO.File]::Copy($file, $temporary, $false)
        $fileAcl = [Security.AccessControl.FileSecurity]::new()
        $fileAcl.SetAccessRuleProtection($true, $false)
        $fileAcl.SetOwner($admin)
        foreach ($entry in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($entry[0]), $entry[1], 'Allow')
            $fileAcl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $temporary -AclObject $fileAcl
        if ([IO.Path]::GetFileName($file) -eq 'wintun.dll') {
            if ($wintunHashes -notcontains (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash -or
                (Get-AuthenticodeSignature -LiteralPath $temporary).Status -ne 'Valid') {
                throw 'Wintun hash or Authenticode verification failed.'
            }
        }
        [IO.File]::Move($temporary, $target, $true)
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
    }
}
Write-Host "Installed in $destination. Point the elevated scheduled task to the installed inode-vpn.ps1."
