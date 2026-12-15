# DranzoRMM agent installer for Windows, built by scripts/installer/make-installer.sh.
#
# Double-click Install-DranzoRMM.cmd (it asks Windows for administrator rights), or in an Administrator
# PowerShell in this folder:   powershell -ExecutionPolicy Bypass -File .\Install-DranzoRMM.ps1
#
# The enrollment token in token.enc is encrypted with the installer password chosen when the bundle was
# built (PBKDF2-SHA256, 200,000 rounds, AES-256-CBC, the format of "openssl enc -pbkdf2"). Without that
# password this installer cannot add the computer. Every step is printed and saved to DranzoInstall.txt
# on the Desktop (the token is redacted there).
param(
    [string]$ServerUrl = '',
    [string]$Token = '',
    # Optional; asked for when not given. Shown next to this computer in the DranzoRMM dashboard.
    [string]$EmployeeName,
    [string]$EmployeeId
)
$ErrorActionPreference = 'Continue'
$log = Join-Path ([Environment]::GetFolderPath('Desktop')) 'DranzoInstall.txt'
$dir = Join-Path $env:ProgramFiles 'DranzoRMM'
$exe = Join-Path $dir 'dranzo-agent.exe'

function Say {
    param($Message)
    $text = (($Message | ForEach-Object { "$_" }) -join "`r`n").TrimEnd() -replace 'dz_enroll_[A-Za-z0-9_-]+', 'dz_enroll_<redacted>'
    Write-Host $text
    Add-Content -Path $log -Value $text -Encoding UTF8
}
function Step { param($Title) Say ''; Say "=== $Title" }
function Fail {
    param($Message)
    Say ''
    Say "FAILED: $Message"
    Say "Details saved to $log - please send that file back."
    exit 1
}
function DefenderHits {
    try {
        Get-MpThreatDetection -ErrorAction Stop | Where-Object { ($_.Resources -join ' ') -match 'dranzo' } |
            ForEach-Object { "$($_.InitialDetectionTime)  ThreatID $($_.ThreatID)  $($_.Resources -join ', ')" }
    } catch { "(could not read Windows Security detections: $($_.Exception.Message))" }
}

# Runs the agent. A program Windows refuses to start leaves $LASTEXITCODE at the PREVIOUS command's value (often 0),
# so "did it start" is tracked separately from the exit code.
function Invoke-Agent {
    param([string[]]$Arguments)
    $global:LASTEXITCODE = $null
    try {
        $output = & $exe @Arguments 2>&1
        return [pscustomobject]@{ Started = $true; Code = $LASTEXITCODE; Output = $output; BlockedByPolicy = $false }
    } catch {
        $blocked = $_.Exception.Message -match 'Application Control'
        # 4551 = blocked by an App Control policy (also on non-English Windows), 1260 = blocked by group policy (AppLocker).
        for ($e = $_.Exception; $e; $e = $e.InnerException) {
            if ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -in 4551, 1260) { $blocked = $true }
        }
        return [pscustomobject]@{ Started = $false; Code = $null; Output = $_.Exception.Message; BlockedByPolicy = $blocked }
    }
}
function AppControlInfo {
    $state = try { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name VerifiedAndReputablePolicyState -ErrorAction Stop).VerifiedAndReputablePolicyState } catch { $null }
    $sac = switch ($state) { 0 { 'Off' } 1 { 'On' } 2 { 'Evaluation' } default { 'not reported by this PC' } }
    "Smart App Control: $sac"
    "Agent signature: $(try { (Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop).Status } catch { 'unknown' })"
    try {
        Get-WinEvent -FilterHashtable @{LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3033, 3077; StartTime = (Get-Date).AddMinutes(-10)} -ErrorAction Stop |
            Where-Object Message -match 'dranzo' | Select-Object -First 3 | ForEach-Object { "$($_.TimeCreated)  event $($_.Id)  $($_.Message)" }
    } catch { '(no Code Integrity events could be read)' }
}
# Called when the agent did not start: says why, and removes the files copied by this run (no service exists yet).
function FailNotStarted {
    param($Run)
    Say $Run.Output
    if ($Run.BlockedByPolicy) { Say (AppControlInfo) }
    $hits = DefenderHits
    foreach ($f in 'dranzo-agent.exe', 'ca.pem', 'trust.json') { Remove-Item -LiteralPath (Join-Path $dir $f) -Force -ErrorAction SilentlyContinue }
    if ((Test-Path $dir) -and -not (Get-ChildItem $dir -Force)) { Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue }
    if ($Run.BlockedByPolicy) {
        Fail ("Windows blocked the agent because of an Application Control policy (Smart App Control, or a policy set by your company). Nothing was installed.`r`n" +
            "Running this installer again will not help. Ask the person who sent it for an installer whose agent is digitally signed.")
    }
    Fail "Windows could not start the agent program. Nothing was installed.`r`n$hits"
}


# Decrypts token.enc (base64 of "Salted__" + 8-byte salt + AES-256-CBC ciphertext; key and IV from PBKDF2-SHA256).
function Unprotect-Token {
    param([string]$Base64, [string]$Password)
    $data = [Convert]::FromBase64String($Base64.Trim())
    if ($data.Length -lt 32 -or [Text.Encoding]::ASCII.GetString($data, 0, 8) -ne 'Salted__') { throw 'token.enc is damaged.' }
    $salt = [byte[]]$data[8..15]
    $cipher = [byte[]]$data[16..($data.Length - 1)]
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes($Password, $salt, 200000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $material = $kdf.GetBytes(48)
    $aes = [Security.Cryptography.Aes]::Create()
    $aes.Mode = [Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = [byte[]]$material[0..31]
    $aes.IV = [byte[]]$material[32..47]
    try { $plain = $aes.CreateDecryptor().TransformFinalBlock($cipher, 0, $cipher.Length) } finally { $aes.Dispose(); $kdf.Dispose() }
    return [Text.Encoding]::UTF8.GetString($plain)
}

function Read-InstallerPassword {
    $secure = Read-Host 'Installer password' -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

Set-Content -Path $log -Value "DranzoRMM install log $(Get-Date -Format o)" -Encoding UTF8

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Fail 'Run this in an Administrator PowerShell (right-click PowerShell > Run as administrator).' }

$serverFile = Join-Path $PSScriptRoot 'server.txt'
if (-not $ServerUrl -and (Test-Path $serverFile)) { $ServerUrl = (Get-Content $serverFile -Raw).Trim() }
if (-not $ServerUrl) { $ServerUrl = (Read-Host 'Agent server address (for example https://rmm.example.com:8443)').Trim() }
if ($ServerUrl -notmatch '^https://[^/\s]+$') { Fail "Server address must look like https://host:8443 (got '$ServerUrl')." }

Step 'Computer'
Say "Windows: $((Get-CimInstance Win32_OperatingSystem).Caption) $((Get-CimInstance Win32_OperatingSystem).Version), CPU: $env:PROCESSOR_ARCHITECTURE"
Say "Local time: $(Get-Date -Format o)"
Say "Server: $ServerUrl"

Step 'Files in this folder'
$here = $PSScriptRoot
$arm = $env:PROCESSOR_ARCHITECTURE -eq 'ARM64'
$candidates = @(Get-ChildItem -Path $here -Filter 'dranzo-agent*.exe' -File -ErrorAction SilentlyContinue)
$pick = $candidates | Where-Object { ($_.Name -match 'arm64') -eq $arm } | Select-Object -First 1
if (-not $pick -and $candidates.Count -eq 1) { $pick = $candidates[0] }
if (-not $pick) { Fail "No dranzo-agent-windows-$(if ($arm) {'arm64'} else {'amd64'}).exe next to this script in $here (Windows Security may have removed it - see below).`r`n$(DefenderHits)" }
$ca = Get-ChildItem -Path $here -Filter 'ca*.pem' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$trust = Get-ChildItem -Path $here -Filter 'trust*.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $ca -or -not $trust) { Fail "ca.pem and trust.json must be in $here (download them from the dashboard: Devices > Add devices)." }
Say "Agent: $($pick.Name) ($($pick.Length) bytes)"
Say "CA:    $($ca.Name)"
Say "Trust: $($trust.Name)"

if (Get-Service -Name DranzoRMMAgent -ErrorAction SilentlyContinue) {
    Step 'Already installed'
    Say (Get-Service DranzoRMMAgent | Format-List Name, Status, StartType | Out-String)
    if (Test-Path $exe) { Say (Invoke-Agent 'status').Output }
    Fail "The agent service already exists. To enroll again, first run: & '$exe' uninstall"
}

Step 'Network'
$hostName = ([Uri]$ServerUrl).Host
$port = ([Uri]$ServerUrl).Port
$tcp = Test-NetConnection -ComputerName $hostName -Port $port -WarningAction SilentlyContinue
Say "TCP $($hostName):$port reachable: $($tcp.TcpTestSucceeded)"
if (-not $tcp.TcpTestSucceeded) { Fail "Cannot reach $($hostName):$port. Check that this PC is on the same network and the server is running." }
Say ("Health check: " + ((& curl.exe -sk --max-time 10 "$ServerUrl/agent/v1/healthz" 2>&1) -join ' '))

$tokenFile = Join-Path $PSScriptRoot 'token.enc'
if (-not $Token -and (Test-Path $tokenFile)) {
    Step 'Installer password'
    $encrypted = Get-Content $tokenFile -Raw
    for ($try = 1; $try -le 3 -and -not $Token; $try++) {
        $pw = Read-InstallerPassword
        try {
            $candidate = (Unprotect-Token -Base64 $encrypted -Password $pw).Trim()
            if ($candidate -match '^dz_enroll_[A-Za-z0-9_-]+$') { $Token = $candidate } else { Say 'Wrong installer password.' }
        } catch { Say 'Wrong installer password.' }
        $pw = $null
    }
    if (-not $Token) { Fail 'Wrong installer password (3 attempts). Ask the person who sent you this installer.' }
    Say 'Installer password accepted.'
}
if (-not $Token) { $Token = (Read-Host 'Paste the enrollment token (dz_enroll_...)').Trim() }
if ($Token -notmatch '^dz_enroll_[A-Za-z0-9_-]+$') { Fail 'That is not an enrollment token. It starts with dz_enroll_ (create one in the dashboard: Devices > Add devices).' }

# Employee details (optional). The agent checks them again: at most 100 / 64 characters, no double quotes.
function Read-EmployeeField {
    param([string]$Prompt, [int]$Max)
    for ($i = 1; $i -le 3; $i++) {
        $v = ([string](Read-Host "$Prompt (leave blank to skip)")).Trim()
        if ($v.Length -le $Max -and $v -notmatch '["\p{Cc}]') { return $v }
        Say "Use at most $Max characters, without double quotes."
    }
    return ''
}
Step 'Employee'
Say 'Who will use this computer? This is shown in DranzoRMM next to the computer. Your IT team can change it later.'
if (-not $PSBoundParameters.ContainsKey('EmployeeName')) { $EmployeeName = Read-EmployeeField 'Employee name' 100 }
if (-not $PSBoundParameters.ContainsKey('EmployeeId')) { $EmployeeId = Read-EmployeeField 'Employee ID' 64 }
$employeeArgs = @()
if ($EmployeeName) { $employeeArgs += @('--employee-name', $EmployeeName.Trim()) }
if ($EmployeeId) { $employeeArgs += @('--employee-id', $EmployeeId.Trim()) }
if ($employeeArgs.Count -gt 0) { Say "Employee: $(if ($EmployeeName) { $EmployeeName } else { '-' }) (ID $(if ($EmployeeId) { $EmployeeId } else { '-' }))" } else { Say 'Employee: not given' }

Step "Copy agent to $dir"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
try {
    Copy-Item -Path $pick.FullName -Destination $exe -Force -ErrorAction Stop
    Copy-Item -Path $ca.FullName -Destination (Join-Path $dir 'ca.pem') -Force -ErrorAction Stop
    Copy-Item -Path $trust.FullName -Destination (Join-Path $dir 'trust.json') -Force -ErrorAction Stop
} catch { Fail "Copy failed: $($_.Exception.Message)" }
Get-ChildItem $dir -File | Unblock-File
Start-Sleep -Seconds 3
if (-not (Test-Path $exe)) { Fail "The agent file disappeared right after copying: Windows Security probably removed it.`r`n$(DefenderHits)" }
$run = Invoke-Agent 'version'
if (-not $run.Started) { FailNotStarted $run }
Say "Version: $($run.Output -join ' ')"
if ($run.Code -ne 0) { Fail "The agent program does not work (exit code $($run.Code)).`r`n$(DefenderHits)" }

Step 'Install and start the service'
$run = Invoke-Agent (@('install', '--server', $ServerUrl, '--token', $Token, '--ca-file', (Join-Path $dir 'ca.pem'), '--trust-file', (Join-Path $dir 'trust.json')) + $employeeArgs)
if (-not $run.Started) { FailNotStarted $run }
Say $run.Output
Say "Exit code: $($run.Code)"
if ($run.Code -ne 0) { Fail 'The install command reported an error (see above).' }

Step 'Waiting for the device to enroll (up to 60 s)'
$enrolled = $false
for ($i = 0; $i -lt 12 -and -not $enrolled; $i++) {
    Start-Sleep -Seconds 5
    $status = (Invoke-Agent 'status').Output -join "`n"
    if ($status -match 'Device ID:\s+[0-9a-fA-F-]{36}') { $enrolled = $true }
}
Say $status

Step 'Service'
Say (Get-Service DranzoRMMAgent -ErrorAction SilentlyContinue | Format-List Name, Status, StartType | Out-String)
Step 'Last 40 lines of agent.log'
Say (Get-Content (Join-Path $env:ProgramData 'DranzoRMM\agent.log') -Tail 40 -ErrorAction SilentlyContinue)
Step 'Service Control Manager events'
Say (Get-WinEvent -FilterHashtable @{LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-10)} -ErrorAction SilentlyContinue |
        Where-Object Message -match 'Dranzo' | Select-Object -First 5 TimeCreated, Message | Format-List | Out-String)
Step 'Windows Security detections'
Say (DefenderHits)

if ($enrolled) {
    Say ''
    Say 'SUCCESS: the device enrolled. It should now show as online in the dashboard.'
    Say "Log saved to $log"
} else {
    Fail 'The service is installed but the device has not enrolled yet.'
}
