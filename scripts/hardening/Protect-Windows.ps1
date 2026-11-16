# DranzoRMM basic protection for Windows: asks for a password before installs, system changes and scripts.
#
# Run from an Administrator PowerShell (or double-click Protect-Windows.cmd):
#   .\Protect-Windows.ps1 -Mode Status   shows the current settings, changes nothing
#   .\Protect-Windows.ps1 -Mode Apply    turns the protection on (previous values are saved for Undo)
#   .\Protect-Windows.ps1 -Mode Undo     restores the saved previous values
#
# What Apply does:
#   1. User Account Control asks for a password (not Yes/No) on the secure desktop before anything that needs
#      administrator rights: installing software, changing system settings. For administrators and standard users.
#   2. Windows Script Host (.js .jse .vbs .vbe .wsf) is switched off for everyone, and .hta files open in
#      Notepad instead of running. These file types are the most common way malware starts on Windows.
#   3. Double-clicking a .bat or .cmd file, or "Run with PowerShell" on a .ps1 file, first asks for the
#      person's own Windows password through the built-in runas tool. The password goes to Windows only;
#      this script never sees it. Accounts without a password, or that sign in with a PIN only, must set or
#      know their account password.
# Limits: commands typed into a terminal and programs that start scripts themselves are not covered by (3).
# .ps1 files already open in Notepad on double-click. Everything is logged to the console only.
param([ValidateSet('Status', 'Apply', 'Undo')][string]$Mode = '')
$ErrorActionPreference = 'Stop'
if (-not $Mode) { $Mode = $env:DRANZO_PROTECT_MODE }
if ($Mode -notin @('Status', 'Apply', 'Undo')) { $Mode = 'Status' }

$GuardDir = Join-Path $env:ProgramData 'DranzoRMM\Protect'
$BackupFile = Join-Path $GuardDir 'backup.json'
$AskCmd = Join-Path $GuardDir 'ask-password.cmd'

# Registry values this script manages: path, name, value when protected, type.
$Values = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'EnableLUA'; On = 1; Type = 'DWord'; Label = 'User Account Control on' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorAdmin'; On = 1; Type = 'DWord'; Label = 'Administrators: password prompt' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorUser'; On = 1; Type = 'DWord'; Label = 'Standard users: password prompt' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'PromptOnSecureDesktop'; On = 1; Type = 'DWord'; Label = 'Prompt on the secure desktop' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings'; Name = 'Enabled'; On = 0; Type = 'DWord'; Label = 'Windows Script Host (.js .vbs) off' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings'; Name = 'IgnoreUserSettings'; On = 1; Type = 'DWord'; Label = 'Users cannot switch Script Host back on' }
)
# Open commands redirected through the password prompt (default value of each key).
$Verbs = @(
    @{ Path = 'HKLM:\SOFTWARE\Classes\batfile\shell\open\command'; On = "`"$env:SystemRoot\System32\cmd.exe`" /c `"`"$AskCmd`" bat `"%1`"`""; Label = '.bat double-click asks password' },
    @{ Path = 'HKLM:\SOFTWARE\Classes\cmdfile\shell\open\command'; On = "`"$env:SystemRoot\System32\cmd.exe`" /c `"`"$AskCmd`" bat `"%1`"`""; Label = '.cmd double-click asks password' },
    @{ Path = 'HKLM:\SOFTWARE\Classes\Microsoft.PowerShellScript.1\Shell\0\Command'; On = "`"$env:SystemRoot\System32\cmd.exe`" /c `"`"$AskCmd`" ps1 `"%1`"`""; Label = '"Run with PowerShell" asks password' },
    @{ Path = 'HKLM:\SOFTWARE\Classes\htafile\Shell\Open\Command'; On = "`"$env:SystemRoot\System32\notepad.exe`" `"%1`""; Label = '.hta opens in Notepad' }
)

# The password step. runas asks for the account's own password (Windows checks it) and starts the script
# as the same user, without administrator rights. The target path travels in an environment variable.
$AskCmdText = @'
@echo off
setlocal
set "DZ_KIND=%~1"
set "DZ_TARGET=%~2"
title DranzoRMM: password needed
echo.
echo  DranzoRMM security check
echo  Running "%DZ_TARGET%" needs your Windows account password.
echo  (Windows checks the password. Typed characters are not shown.)
echo.
if /i "%DZ_KIND%"=="ps1" (
  runas /user:"%USERDOMAIN%\%USERNAME%" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoExit -ExecutionPolicy RemoteSigned -File \"%DZ_TARGET%\""
) else (
  runas /user:"%USERDOMAIN%\%USERNAME%" "%ComSpec% /k \"\"%DZ_TARGET%\"\""
)
if errorlevel 1 (
  echo.
  echo  Not started: the password was wrong, or this account has no password.
  pause
)
'@

function Get-Current($v) {
    try { return (Get-ItemProperty -Path $v.Path -Name $v.Name -ErrorAction Stop).($v.Name) } catch { return $null }
}
function Get-Default($p) {
    try { return (Get-Item -Path $p -ErrorAction Stop).GetValue('') } catch { return $null }
}

function Show-Status {
    Write-Host ''
    Write-Host 'DranzoRMM protection status'
    Write-Host '---------------------------'
    $all = $true
    foreach ($v in $Values) {
        $cur = Get-Current $v
        $ok = ($cur -eq $v.On)
        if (-not $ok) { $all = $false }
        Write-Host ('{0,-8} {1} (now: {2})' -f $(if ($ok) { '[ON]' } else { '[OFF]' }), $v.Label, $(if ($null -eq $cur) { 'not set' } else { $cur }))
    }
    foreach ($b in $Verbs) {
        $cur = Get-Default $b.Path
        $ok = ($cur -eq $b.On)
        if (-not $ok) { $all = $false }
        Write-Host ('{0,-8} {1}' -f $(if ($ok) { '[ON]' } else { '[OFF]' }), $b.Label)
    }
    Write-Host ''
    if ($all) { Write-Host 'Protection is fully on.' } else { Write-Host 'Protection is off or partly on. Run with -Mode Apply to turn it on.' }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Mode -ne 'Status' -and -not $isAdmin) { throw 'Apply and Undo need an Administrator PowerShell (or double-click Protect-Windows.cmd).' }

switch ($Mode) {
    'Status' { Show-Status }
    'Apply' {
        New-Item -ItemType Directory -Path $GuardDir -Force | Out-Null
        if (-not (Test-Path $BackupFile)) {
            $backup = [ordered]@{ values = @(); verbs = @() }
            foreach ($v in $Values) { $backup.values += [ordered]@{ path = $v.Path; name = $v.Name; value = (Get-Current $v) } }
            foreach ($b in $Verbs) { $backup.verbs += [ordered]@{ path = $b.Path; value = (Get-Default $b.Path) } }
            $backup | ConvertTo-Json -Depth 4 | Set-Content -Path $BackupFile -Encoding UTF8
            Write-Host "Saved the previous settings to $BackupFile"
        }
        Set-Content -Path $AskCmd -Value $AskCmdText -Encoding ASCII
        foreach ($v in $Values) {
            if (-not (Test-Path $v.Path)) { New-Item -Path $v.Path -Force | Out-Null }
            New-ItemProperty -Path $v.Path -Name $v.Name -Value $v.On -PropertyType $v.Type -Force | Out-Null
        }
        foreach ($b in $Verbs) {
            if (-not (Test-Path $b.Path)) { New-Item -Path $b.Path -Force | Out-Null }
            Set-ItemProperty -Path $b.Path -Name '(default)' -Value $b.On
        }
        # The Secondary Logon service runs runas; make sure it can start.
        Set-Service -Name seclogon -StartupType Manual -ErrorAction SilentlyContinue
        Show-Status
        Write-Host ''
        Write-Host 'Done. Sign out and back in (or restart) so every program picks up the change.'
    }
    'Undo' {
        if (-not (Test-Path $BackupFile)) { throw "No saved settings at $BackupFile; nothing to undo." }
        $backup = Get-Content $BackupFile -Raw | ConvertFrom-Json
        foreach ($v in $backup.values) {
            if ($null -eq $v.value) { Remove-ItemProperty -Path $v.path -Name $v.name -ErrorAction SilentlyContinue }
            else { New-ItemProperty -Path $v.path -Name $v.name -Value $v.value -PropertyType DWord -Force | Out-Null }
        }
        foreach ($b in $backup.verbs) {
            if ($null -ne $b.value) { Set-ItemProperty -Path $b.path -Name '(default)' -Value $b.value }
            else { Remove-ItemProperty -Path $b.path -Name '(default)' -ErrorAction SilentlyContinue }
        }
        Remove-Item -Path $GuardDir -Recurse -Force
        Show-Status
        Write-Host ''
        Write-Host 'Previous settings restored. Sign out and back in (or restart).'
    }
}
