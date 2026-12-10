<#
.SYNOPSIS
    In-Guest Bootstrap Script for EP-DC01-WindowsServer.
    Run inside the Windows Server VM after OS installation and VirtualBox Guest Additions.
#>
$ErrorActionPreference = "Stop"

# 1. Configure Static IP on Internal Network (EP-Corp-LAN -> 10.10.10.10)
$internalNic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -like '*PRO/1000*' } | Select-Object -Index 1
if ($internalNic) {
    New-NetIPAddress -InterfaceIndex $internalNic.ifIndex -IPAddress "10.10.10.10" -PrefixLength 16 -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceIndex $internalNic.ifIndex -ServerAddresses ("127.0.0.1")
}

# 2. Install AD DS & DNS if not already promoted
if (-not (Get-WindowsFeature -Name AD-Domain-Services).Installed) {
    Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools
    Write-Host "[*] Promoting EP-DC01 to Domain Controller (corp.local)... VM will reboot." -ForegroundColor Cyan
    Install-ADDSForest -DomainName "corp.local" -DomainNetbiosName "CORP" -InstallDns -Force
    return
}

# 3. Execute AD OU/RBAC, Onboarding/Offboarding, and GPO Hardening from Shared Folder
$sharedScripts = "\\VBOXSVR\ad_automation"
$sharedData = "\\VBOXSVR\lab_data\hr_feed.csv"

Set-Location $sharedScripts
.\01_setup_ou_rbac_structure.ps1 -Verbose
.\02_user_onboarding_offboarding.ps1 -HrFeedPath $sharedData -Verbose
.\03_gpo_hardening_baseline.ps1 -Verbose
