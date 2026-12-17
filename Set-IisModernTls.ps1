#######################################################################################
# Set-IisModernTls.ps1
# Version: 2026.12.7
#
# Configures modern TLS settings for IIS on Windows Server 2022 and Windows Server 2025
#
# Vadims Podans (c) 2026
# https://www.sysadmins.lv/
#######################################################################################

$ErrorActionPreference = "Stop"

# 0a. Verify the script is running elevated (as Administrator)
$CurrentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "This script must be run as Administrator. Right-click PowerShell, choose 'Run as administrator', and run the script again."
}

# 0b. Verify OS compatibility (Windows Server 2022 or newer)
$OS = Get-CimInstance -ClassName Win32_OperatingSystem
$MinBuild = 20348

if (($OS.ProductType -notin @(2, 3)) -or ([int]$OS.BuildNumber -lt $MinBuild)) {
    throw "Unsupported OS: $($OS.Caption) (Build $($OS.BuildNumber)). Windows Server 2022 or newer is required."
}

# 1. Enforce Minimum TLS Version to 1.2 (Disable TLS 1.0 & 1.1)
# By default only the Server side (inbound connections) is hardened. Set $EnforceClient to $true
# to also restrict outbound connections made by this host (may break legacy back-end integrations).
$EnforceClient = $false
$ProtocolsPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
$Protocols = @{
    "SSL 2.0" = 0
    "SSL 3.0" = 0
    "TLS 1.0" = 0
    "TLS 1.1" = 0
    "TLS 1.2" = 1
    "TLS 1.3" = 1
}

function Set-Protocol([string]$ProtocolName, [bool]$value, [switch]$IsServer) {
    $ProtoLevel = if ($IsServer) {"Server"} else {"Client"}

    if (!(Test-Path "$ProtocolsPath\$ProtocolName\$ProtoLevel")) {
        New-Item -Path "$ProtocolsPath\$ProtocolName\$ProtoLevel" -Force | Out-Null
    }
    New-ItemProperty -Path "$ProtocolsPath\$ProtocolName\$ProtoLevel" -Name "Enabled" -Value ([int]$value) -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path "$ProtocolsPath\$ProtocolName\$ProtoLevel" -Name "DisabledByDefault" -Value ([int](-not $value)) -PropertyType DWord -Force | Out-Null
}

foreach ($Protocol in $Protocols.Keys) {
    Set-Protocol $Protocol $Protocols[$Protocol] -IsServer
    if ($EnforceClient) {
        Set-Protocol $Protocol $Protocols[$Protocol]
    }
}

# 2. # Apply Strict AEAD/GCM-only Cipher Suite List. Note, this section requires server reboot.
$GroupedCiphers = @(
    # TLS 1.3
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
    
    # TLS 1.2 (ECDSA)
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    
    # TLS 1.2 (RSA - Dual Cert Fallback)
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
)

$GPPath = "HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002"
if (!(Test-Path $GPPath)) {
    New-Item -Path $GPPath -Force | Out-Null
}
New-ItemProperty -Path $GPPath -Name "Functions" -PropertyType String -Value ($GroupedCiphers -join ",") -Force | Out-Null

# 3. Enable and Prioritize Post-Quantum Key Exchange (Hybrid ML-KEM)
try {
    Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0

    Write-Host "ML-KEM group configuration succeeded." -ForegroundColor Green
} catch {
    # will fail on Windows Server 2022 where PQC is not backported. And on unpatched 2025 servers.
    Write-Warning "ML-KEM configuration failed: $_"
}

# 4. Cleanup legacy cipher blocks to guarantee GCM functionality
$Ciphers = @{
    "NULL" = 0
    "DES 56/56" = 0
    "Triple DES 168" = 0
    "RC4 40/128" = 0
    "RC4 56/128" = 0
    "RC4 64/128" = 0
    "RC4 128/128" = 0
    "AES 128/128" = 1
    "AES 256/256" = 1
}

# Cipher key names contain "/" which the PowerShell registry provider treats as a path separator,
# so the keys are created through the .NET registry API instead of New-Item/New-ItemProperty.
$CiphersSubKey = "SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers"

# Remove stray nested keys (e.g. "DES 56\56", "3DES 168\168") left behind by earlier versions of this script,
# which created them with New-Item and wrong names. These are not valid Schannel key names.
# The .NET API is used here as well: Test-Path/Remove-Item treat "/" and "\" alike, so they would match
# the legitimate "DES 56/56" key when asked about "DES 56\56".
$CiphersKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($CiphersSubKey, $true)
if ($CiphersKey) {
    try {
        foreach ($Stray in @(@("DES 56", "56"), @("3DES 168", "168"), @("AES 128", "128"), @("AES 256", "256"))) {
            $Parent, $Child = $Stray
            $ParentKey = $CiphersKey.OpenSubKey($Parent)
            if ($ParentKey) {
                $IsStray = $ParentKey.GetSubKeyNames() -contains $Child
                $ParentKey.Close()
                if ($IsStray) {
                    $CiphersKey.DeleteSubKeyTree($Parent)
                    Write-Host "Removed stray registry key: Ciphers\$Parent\$Child" -ForegroundColor Yellow
                }
            }
        }
    } finally {
        $CiphersKey.Close()
    }
}

foreach ($Cipher in $Ciphers.Keys) {
    $Key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("$CiphersSubKey\$Cipher")
    try {
        $Key.SetValue("Enabled", [int]$Ciphers[$Cipher], [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally {
        $Key.Close()
    }
}

Write-Host "Schannel hardening complete! Legacy protocols, NULL/DES/3DES/RC4 ciphers and non-AEAD (CBC/NULL) suites are disabled." -ForegroundColor Green
Write-Host "Please REBOOT the server to apply the Schannel and cipher suite changes." -ForegroundColor Yellow
