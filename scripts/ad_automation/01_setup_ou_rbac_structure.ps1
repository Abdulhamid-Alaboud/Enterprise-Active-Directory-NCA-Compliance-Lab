<#
.SYNOPSIS
    Provisions the enterprise Active Directory Organizational Unit (OU) hierarchy,
    RBAC security groups, and least-privilege delegation for Eastern Province operations.

.DESCRIPTION
    Creates the top-level EP-Corp OU, regional branch OUs (Dammam, Al-Khobar, Jubail, Dhahran),
    functional sub-OUs (Users, Computers, ServiceAccounts, SecurityGroups), a centralized
    Disabled_Users OU for offboarded accounts, and role-based security groups aligned with
    Saudi NCA ECC-1:2018 least-privilege principles.

.PARAMETER DomainDN
    Distinguished Name of the target Active Directory domain. Defaults to "DC=corp,DC=local".

.PARAMETER LogPath
    Path to the JSONL audit log file.

.EXAMPLE
    .\01_setup_ou_rbac_structure.ps1 -DomainDN "DC=corp,DC=local" -Verbose
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $false)]
    [string]$DomainDN = "DC=corp,DC=local",

    [Parameter(Mandatory = $false)]
    [string]$LogPath = ".\logs\ad_ou_rbac_setup.jsonl"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory -ErrorAction Stop

function Write-AuditLog {
    param (
        [string]$Action,
        [string]$Target,
        [string]$Status,
        [string]$Details = ""
    )
    $logDir = Split-Path -Path $LogPath -Parent
    if ($logDir -and -not (Test-Path -Path $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }
    $entry = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
        script    = "01_setup_ou_rbac_structure.ps1"
        action    = $Action
        target    = $Target
        status    = $Status
        details   = $Details
    } | ConvertTo-Json -Compress
    Add-Content -Path $LogPath -Value $entry -Encoding UTF8
    Write-Verbose "[$Status] $Action -> $Target ($Details)"
}

function Ensure-OrganizationalUnit {
    param (
        [string]$Name,
        [string]$Path,
        [string]$Description
    )
    $ouDN = "OU=$Name,$Path"
    $existing = Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ouDN'" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-AuditLog -Action "VerifyOU" -Target $ouDN -Status "Skipped" -Details "Already exists"
        return $ouDN
    }
    if ($PSCmdlet.ShouldProcess($ouDN, "Create Organizational Unit")) {
        New-ADOrganizationalUnit -Name $Name -Path $Path -Description $Description -ProtectedFromAccidentalDeletion $true
        Write-AuditLog -Action "CreateOU" -Target $ouDN -Status "Success" -Details $Description
    }
    return $ouDN
}

function Ensure-SecurityGroup {
    param (
        [string]$Name,
        [string]$Path,
        [string]$Description
    )
    $existing = Get-ADGroup -Filter "Name -eq '$Name'" -ErrorAction SilentlyContinue
    if ($existing) {
        Write-AuditLog -Action "VerifyGroup" -Target $Name -Status "Skipped" -Details "Already exists"
        return
    }
    if ($PSCmdlet.ShouldProcess($Name, "Create Domain Local/Global Security Group")) {
        New-ADGroup -Name $Name `
            -SamAccountName $Name `
            -GroupCategory Security `
            -GroupScope Global `
            -DisplayName $Name `
            -Path $Path `
            -Description $Description
        Write-AuditLog -Action "CreateRBACGroup" -Target $Name -Status "Success" -Details $Description
    }
}

try {
    Write-Host "[*] Starting EP-Corp AD OU & RBAC Provisioning on $DomainDN..." -ForegroundColor Cyan

    # 1. Root Corporate OU
    $corpOU = Ensure-OrganizationalUnit -Name "EP-Corp" -Path $DomainDN -Description "Eastern Province Corporate Root OU"

    # 2. Centralized Offboarding & Global RBAC OUs
    $disabledOU = Ensure-OrganizationalUnit -Name "Disabled_Users" -Path $corpOU -Description "Quarantine OU for terminated employees (NCA ECC-2-2-3)"
    $globalSecOU = Ensure-OrganizationalUnit -Name "Global_RBAC_Groups" -Path $corpOU -Description "Enterprise RBAC Security Groups"

    # 3. Regional Branch OUs and Sub-OUs
    $branches = @("Dammam", "Al-Khobar", "Jubail", "Dhahran")
    $subOUs = @(
        @{ Name = "Users"; Desc = "Standard corporate user accounts" },
        @{ Name = "Computers"; Desc = "Domain-joined workstations and laptops" },
        @{ Name = "ServiceAccounts"; Desc = "Non-interactive service accounts (managed privileges)" },
        @{ Name = "SecurityGroups"; Desc = "Branch-scoped security groups" }
    )

    $branchUserOUs = @()
    foreach ($branch in $branches) {
        $branchOU = Ensure-OrganizationalUnit -Name $branch -Path $corpOU -Description "$branch Regional Operations"
        foreach ($sub in $subOUs) {
            $createdSub = Ensure-OrganizationalUnit -Name $sub.Name -Path $branchOU -Description "$branch - $($sub.Desc)"
            if ($sub.Name -eq "Users") {
                $branchUserOUs += $createdSub
            }
        }
    }

    # 4. Core Enterprise RBAC Security Groups
    $rbacGroups = @(
        @{ Name = "GRP-ERP-Admins"; Desc = "ERP application administrators (SAP/Odoo backend access, no Domain Admin)" },
        @{ Name = "GRP-IT-Support"; Desc = "Helpdesk Tier-1/2 delegated password reset & account unlock on branch Users OUs" },
        @{ Name = "GRP-Finance-ReadOnly"; Desc = "Read-only access to Finance reports and ERP ledger views (PDPL minimized)" },
        @{ Name = "GRP-OT-Engineers"; Desc = "Industrial OT/SCADA engineering group (Jubail/Dhahran plant systems)" }
    )

    foreach ($grp in $rbacGroups) {
        Ensure-SecurityGroup -Name $grp.Name -Path $globalSecOU -Description $grp.Desc
    }

    # 5. Least-Privilege Delegation: Allow GRP-IT-Support to reset passwords & unlock accounts on Branch Users OUs
    $netbiosDomain = (Get-ADDomain).NetBIOSName
    foreach ($userOU in $branchUserOUs) {
        if ($PSCmdlet.ShouldProcess($userOU, "Delegate Reset Password & Unlock Account to GRP-IT-Support")) {
            # Grant Reset Password (extended right 00299570-246d-11d0-a768-00aa006e0529) and Write lockoutTime
            & dsacls.exe "$userOU" /I:S /G "${netbiosDomain}\GRP-IT-Support:CA;Reset Password;user" | Out-Null
            & dsacls.exe "$userOU" /I:S /G "${netbiosDomain}\GRP-IT-Support:RPWP;lockoutTime;user" | Out-Null
            Write-AuditLog -Action "DelegateLeastPrivilege" -Target $userOU -Status "Success" -Details "Delegated Password Reset & Unlock to GRP-IT-Support"
        }
    }

    Write-Host "[+] OU hierarchy, RBAC groups, and least-privilege delegation completed successfully." -ForegroundColor Green
}
catch {
    Write-AuditLog -Action "FatalError" -Target $DomainDN -Status "Failed" -Details $_.Exception.Message
    Write-Error "Provisioning failed: $($_.Exception.Message)"
    exit 1
}
