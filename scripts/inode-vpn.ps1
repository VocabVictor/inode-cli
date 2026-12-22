#Requires -Version 7
#Requires -RunAsAdministrator
# iNode VPN 守护：读取 DPAPI 加密的密码，循环拉起 inode connect。
# inode 隧道断开先复用会话重连；短时恢复失败后由守护重新直连。
# 本脚本的循环退化为兜底：只有会话 Cookie 失效、需要重新登录时才会用到。
# 由计划任务 "inode-vpn"（最高权限）在登录时启动，也可手动运行。
param(
    [string]$Gateway = 'https://222.223.112.208:64441',
    [string]$ServerCert = '62A24E11C865EEDBD176363AB74C6473B8A24C75C1FB961EC002FBC74929854B',
    [string]$User = 'aicp-140',
    [string[]]$Routes = @('10.0.0.0/8','172.16.0.0/16','222.223.106.147/32','100.125.2.0/23'),
    [int]$RetryDelay = 3
)
$ErrorActionPreference = 'Continue'
$installation = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'inode'
if (-not [string]::Equals([IO.Path]::GetFullPath($PSScriptRoot), $installation, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Run the installed script from the protected Program Files directory.'
}
. (Join-Path $installation 'inode-process-output.ps1')
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$dir = Join-Path (Join-Path $installation 'data') $sid
$credFile = Join-Path $dir 'cred.dpapi'
$log = Join-Path $dir 'vpn.log'
$inode = Join-Path $installation 'inode.exe'
foreach ($name in @('INODE_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')) {
    Remove-Item "Env:$name" -ErrorAction SilentlyContinue
}

function Log($m) {
    $safe = ([string]$m) -replace '[\x00-\x1F\x7F-\x9F]', '?'
    "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $safe" | Tee-Object -FilePath $log -Append
}

if (-not (Test-Path -LiteralPath $credFile)) { Log "缺少 $credFile，先运行 inode-vpn-setup.ps1"; exit 1 }

while ($true) {
    & $inode probe $Gateway --servercert $ServerCert --timeout 8 *> $null
    if ($LASTEXITCODE -ne 0) {
        Log "Direct gateway unavailable; no authentication attempted; retry in ${RetryDelay}s"
        Start-Sleep -Seconds $RetryDelay
        continue
    }
    Log "connect -> $Gateway (user $User, transport=direct)"
    $psi = [Diagnostics.ProcessStartInfo]::new($inode)
    foreach ($a in @('connect', $Gateway, '--servercert', $ServerCert, '--user', $User, '--password-stdin')) { $psi.ArgumentList.Add($a) }
    foreach ($r in $Routes) { $psi.ArgumentList.Add('--route'); $psi.ArgumentList.Add($r) }
    foreach ($a in @('--timeout', '8', '--reconnect-attempts', '2', '--keepalive', '15')) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput = $true
    $psi.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [Diagnostics.Process]::Start($psi)
    $sec = $null
    $pointer = [IntPtr]::Zero
    try {
        $sec = Get-Content -LiteralPath $credFile -Raw -ErrorAction Stop | ConvertTo-SecureString -ErrorAction Stop
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($sec)
        for ($i = 0; $i -lt $sec.Length; $i++) {
            $character = [Runtime.InteropServices.Marshal]::ReadInt16($pointer, $i * 2)
            $p.StandardInput.Write([char]($character -band 0xffff))
        }
        $p.StandardInput.WriteLine()
        $p.StandardInput.Flush()
    } catch {
        if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }
        throw 'Unable to read the saved VPN credential.'
    } finally {
        if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pointer) }
        if ($null -ne $sec) { $sec.Dispose() }
        $character = 0
        try { $p.StandardInput.Close() } catch { }
    }
    $result = Receive-InodeProcessOutput -Process $p -OnLine {
        param($line)
        if ($line.Trim()) { Log "  $($line.TrimEnd())" }
    }
    Log "inode exited code=$($result.ExitCode)"
    $text = $result.Text
    $p.Dispose()
    if ($text -match 'CAPTCHA auto-recognition failed') {
        Log "CAPTCHA recognition exhausted its bounded attempts; stopped to avoid lockout. This does not establish an incorrect password."
        exit 3
    }
    # 只匹配真正的认证失败。"CAPTCHA XXXX rejected (submit 1/3); refetching" 是
    # 验证码重抓的正常过程，之前裸匹配 'rejected' 会把成功的会话误判成认证失败，
    # 导致守护 exit 3 停摆（2026-09-14 至 09-16 就这样停了两天）。
    if (-not $result.TunnelReady -or $text -match 'authentication failed|may lock the account|account or source is locked|verification code rejected|password change required|password reminder continuation rejected|Password is required') {
        Log "网关拒绝认证，停止自动重试以免锁号。请查看上方脱敏原因；不能仅据此认定密码错误。"
        exit 3
    }
    Log "retry in ${RetryDelay}s"
    Start-Sleep -Seconds $RetryDelay
}
