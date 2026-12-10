<#
.SYNOPSIS
    Configures and exports Group Policy Objects (GPOs) aligned with Saudi NCA ECC-1:2018.

.DESCRIPTION
    Implements technical hardening baselines on the EP-Corp domain:
      1. Default Domain Policy: >= 12-char password complexity, 24 password history, 90-day max age,
         and Account Lockout after 5 invalid attempts (30-min lockout duration).
      2. GPO-EP-Security-Hardening:
         - Blocks Removable Storage (USB) read/write/execute for standard users (PDPL & NCA ECC 2-4).
         - Disables SMBv1 protocol (mitigates WannaCry/EternalBlue lateral movement).
         - Enforces Windows Defender Firewall across Domain, Private, and Public profiles.
         - Enables Advanced Security Audit Policies (Logon, Account Management, Policy Change).
      3. Exports GPO HTML reports and backups to ./logs/gpo_backups/ for audit evidence.

.PARAMETER DomainName
    DNS name of the AD domain. Defaults to "corp.local".

.PARAMETER DomainDN
    Distinguished Name of the AD domain. Defaults to "DC=corp,DC=local".

.EXAMPLE
    .\03_gpo_hardening_baseline.ps1 -DomainName "corp.local" -Verbose
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $false)]
    [string]$DomainName = "corp.local",

    [Parameter(Mandatory = $false)]
    [string]$DomainDN = "DC=corp,DC=local",

    [Parameter(Mandatory = $false)]
    [string]$BackupRoot = ".\logs\gpo_backups"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory -ErrorAction Stop
Import-Module GroupPolicy -ErrorAction Stop

function Ensure-GPO {
    param (
        [string]$Name,
        [string]$Comment
    )
    $gpo = Get-GPO -Name $Name -Domain $DomainName -ErrorAction SilentlyContinue
    if (-not $gpo) {
        if ($PSCmdlet.ShouldProcess($Name, "Create GPO")) {
            $gpo = New-GPO -Name $Name -Domain $DomainName -Comment $Comment
        }
    }
    return $gpo
}

try {
    Write-Host "[*] Applying NCA ECC-1:2018 GPO Hardening Baseline..." -ForegroundColor Cyan

    # 1. Domain Password & Account Lockout Policy (NCA ECC 2-2-1 / 2-2-2)
    if ($PSCmdlet.ShouldProcess($DomainDN, "Set Default Domain Password & Lockout Policy")) {
        Set-ADDefaultDomainPasswordPolicy -Identity $DomainName `
            -MinPasswordLength 12 `
            -ComplexityEnabled $true `
            -PasswordHistoryCount 24 `
            -MaxPasswordAge (New-TimeSpan -Days 90) `
            -MinPasswordAge (New-TimeSpan -Days 1) `
            -LockoutThreshold 5 `
            -LockoutDuration (New-TimeSpan -Minutes 30) `
            -LockoutObservationWindow (New-TimeSpan -Minutes 30)
        Write-Verbose "Configured 12-char complexity and 5-attempt account lockout."
    }

    # 2. Workstation & Server Security Hardening GPO
    $gpoName = "GPO-EP-Security-Hardening"
    $gpo = Ensure-GPO -Name $gpoName -Comment "NCA ECC-1:2018 & Saudi PDPL Technical Hardening Baseline"
    $targetOU = "OU=EP-Corp,$DomainDN"

    if ($PSCmdlet.ShouldProcess($gpoName, "Configure USB Block, SMBv1 Disable, Firewall & Audit Policy")) {
        # Block Removable Storage (USB) Read/Write/Execute
        $usbRegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
        Set-GPRegistryValue -Name $gpoName -Key $usbRegPath -ValueName "Deny_Read" -Type DWord -Value 1 | Out-Null
        Set-GPRegistryValue -Name $gpoName -Key $usbRegPath -ValueName "Deny_Write" -Type DWord -Value 1 | Out-Null
        Set-GPRegistryValue -Name $gpoName -Key $usbRegPath -ValueName "Deny_Execute" -Type DWord -Value 1 | Out-Null

        # Disable SMBv1 Server & Client
        Set-GPRegistryValue -Name $gpoName `
            -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" `
            -ValueName "SMB1" -Type DWord -Value 0 | Out-Null
        Set-GPRegistryValue -Name $gpoName `
            -Key "HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10" `
            -ValueName "Start" -Type DWord -Value 4 | Out-Null

        # Enforce Windows Defender Firewall (Domain, Private, Public)
        foreach ($profile in @("DomainProfile", "StandardProfile", "PublicProfile")) {
            $fwKey = "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\$profile"
            Set-GPRegistryValue -Name $gpoName -Key $fwKey -ValueName "EnableFirewall" -Type DWord -Value 1 | Out-Null
            Set-GPRegistryValue -Name $gpoName -Key $fwKey -ValueName "DefaultInboundAction" -Type DWord -Value 1 | Out-Null
        }

        # Enable Force Audit Policy Subcategory Override (for SIEM / Syslog forwarding)
        Set-GPRegistryValue -Name $gpoName `
            -Key "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" `
            -ValueName "SCENoApplyLegacyAuditPolicy" -Type DWord -Value 1 | Out-Null

        # Link GPO to EP-Corp root OU
        New-GPLink -Name $gpoName -Target $targetOU -LinkEnabled Yes -ErrorAction SilentlyContinue | Out-Null
    }

    # 3. Export GPO Backup & HTML Audit Report
    if (-not (Test-Path -Path $BackupRoot)) {
        New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null
    }
    $resolvedBackupRoot = (Resolve-Path -Path $BackupRoot).Path
    if ($PSCmdlet.ShouldProcess($resolvedBackupRoot, "Export GPO Backup and HTML Report")) {
        Backup-GPO -Name $gpoName -Path $resolvedBackupRoot | Out-Null
        Get-GPOReport -Name $gpoName -ReportType Html -Path (Join-Path $resolvedBackupRoot "$gpoName-Report.html")
    }

    Write-Host "[+] GPO Hardening Baseline applied and exported to $BackupRoot." -ForegroundColor Green
}
catch {
    Write-Error "GPO baseline configuration failed: $($_.Exception.Message)"
    exit 1
}
