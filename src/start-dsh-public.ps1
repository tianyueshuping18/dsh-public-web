# start-dsh-public.ps1 -- publish this machine's live DSH Web page on the internet.
#
#   .\start-dsh-public.ps1                       # start proxy + funnel (password comes from ~/.dsh/.publish-password)
#   .\start-dsh-public.ps1 -Password 'xxx'       # set/rotate the access password, then start
#   .\start-dsh-public.ps1 -NoPassword           # clear the password gate (NOT recommended)
#   .\start-dsh-public.ps1 -Stop                 # tear down
#   .\start-dsh-public.ps1 -Status               # show state
#
# ASCII only on purpose: Windows PowerShell 5.1 reads scripts as ANSI.
# The password lives ONLY in %USERPROFILE%\.dsh\.publish-password on this machine.
# It is never read from or written to the repository.
#
param(
  [switch]$Stop,
  [switch]$Status,
  [switch]$NoPassword,
  [string]$Password = '',
  [int]$PublicPort = 61640,
  [int]$UpstreamPort = 61634
)

$ErrorActionPreference = 'Stop'
$TaskName = 'DshPublicProxy'
# 全部路径都从环境/脚本位置推导，脚本里不写死任何用户名或 home 绝对路径。
$DshHome  = if ($env:DSH_HOME) { $env:DSH_HOME } else { Join-Path $env:USERPROFILE '.dsh' }
$Node     = Join-Path $DshHome 'dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe'
$Proxy    = Join-Path $PSScriptRoot 'dsh-public-proxy.mjs'
$Hidden   = Join-Path (Split-Path $PSScriptRoot -Parent) 'run-hidden-exe.vbs'
$Tailscale = 'C:\Program Files\Tailscale\tailscale.exe'
$PwFile   = Join-Path $DshHome '.publish-password'
$LogFile  = Join-Path $DshHome 'logs\dsh-public-proxy.log'

function Get-Fqdn {
  $o = (& $Tailscale status --json | Out-String) | ConvertFrom-Json
  return $o.Self.DNSName.TrimEnd('.')
}
function Test-Port([int]$port) {
  try { $c = New-Object System.Net.Sockets.TcpClient; $c.Connect('127.0.0.1', $port); $c.Close(); return $true } catch { return $false }
}
function Get-ProxyProc {
  Get-CimInstance Win32_Process -Filter "Name='node.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -like '*dsh-public-proxy.mjs*' }
}
function Restart-Proxy {
  Get-ProxyProc | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Milliseconds 500
  Start-ScheduledTask -TaskName $TaskName
  $deadline = (Get-Date).AddSeconds(25)
  while ((Get-Date) -lt $deadline -and -not (Test-Port $PublicPort)) { Start-Sleep -Milliseconds 400 }
  if (-not (Test-Port $PublicPort)) { throw "proxy did not bind 127.0.0.1:$PublicPort -- see $LogFile" }
}

if ($Stop) {
  & $Tailscale funnel --https=443 off 2>&1 | Out-Null
  try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
  try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
  Get-ProxyProc | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Write-Host 'dsh-public: stopped (funnel off, task removed, proxy killed)'
  return
}

if ($Status) {
  $fqdn = Get-Fqdn
  $p = Get-ProxyProc
  $hasPw = Test-Path $PwFile
  Write-Host ("public URL : https://{0}/" -f $fqdn)
  Write-Host ("password   : {0}" -f $(if ($hasPw) { 'ON (' + $PwFile + ')' } else { 'OFF (anyone with the link can enter)' }))
  Write-Host ("proxy      : pid {0}  port {1} {2}" -f $(if ($p) { $p.ProcessId } else { '-' }), $PublicPort, $(if (Test-Port $PublicPort) { 'LISTENING' } else { 'down' }))
  Write-Host ("upstream   : port {0} {1}" -f $UpstreamPort, $(if (Test-Port $UpstreamPort) { 'LISTENING' } else { 'down' }))
  $t = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Write-Host ("task       : {0}" -f $(if ($t) { $t.State } else { 'absent' }))
  & $Tailscale funnel status 2>&1 | ForEach-Object { Write-Host ("funnel     : {0}" -f $_) }
  if (Test-Path $LogFile) { Write-Host 'log tail   :'; Get-Content $LogFile -Tail 3 | ForEach-Object { Write-Host ("             " + $_) } }
  return
}

if ($Password -ne '') {
  [System.IO.File]::WriteAllText($PwFile, $Password, (New-Object System.Text.UTF8Encoding($false)))
  Write-Host 'password: written to' $PwFile
}
if ($NoPassword) {
  if (Test-Path $PwFile) { Remove-Item $PwFile -Force }
  Write-Host 'password: cleared (gate off)'
}

if (-not (Test-Port $UpstreamPort)) { throw "upstream DSH Web is not listening on 127.0.0.1:$UpstreamPort (start the DSH desktop app first)" }

# 1) proxy as a user-level scheduled task: survives this shell, no visible window.
$argument = '//B "{0}" "{1}" "{2}"' -f $Hidden, $Node, $Proxy
$action  = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument $argument
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
  -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
  -User $env:USERNAME -RunLevel Limited -Force | Out-Null

Restart-Proxy

# 2) funnel: public HTTPS on the tailnet DNS name -> local proxy.
& $Tailscale funnel --bg --https=443 "http://127.0.0.1:$PublicPort" 2>&1 | ForEach-Object { Write-Host $_ }

$fqdn = Get-Fqdn
Write-Host ''
Write-Host ("DSH public URL : https://{0}/" -f $fqdn)
Write-Host ("password gate  : {0}" -f $(if (Test-Path $PwFile) { 'ON' } else { 'OFF' }))

# 免密直达链接：由密码派生，改密码即失效。存书签/加主屏，跳过登录页。
if (Test-Path $PwFile) {
  $pw = (Get-Content $PwFile -Raw).Trim()
  $hmac = New-Object System.Security.Cryptography.HMACSHA256
  $hmac.Key = [System.Text.Encoding]::UTF8.GetBytes($pw)
  $hash = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('dsh-gate-token-v1'))
  $tok = [Convert]::ToBase64String($hash).Replace('+', '-').Replace('/', '_').TrimEnd('=')
  if ($tok.Length -gt 32) { $tok = $tok.Substring(0, 32) }
  Write-Host ("direct link    : https://{0}/?k={1}" -f $fqdn, $tok)
}
