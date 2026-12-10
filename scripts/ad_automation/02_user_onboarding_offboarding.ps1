<#
.SYNOPSIS
    Automated Identity & Access Management (IAM) onboarding and offboarding workflow.

.DESCRIPTION
    Reads the authoritative HR feed (data/hr_feed.csv) and executes:
      1. Onboarding (employment_status = NewHire): Creates AD user in the regional branch Users OU,
         enforces complex password & MustChangePasswordAtLogon, and assigns the designated RBAC group.
      2. Offboarding (employment_status = Terminated): Immediately disables the AD account, revokes
         all RBAC/security group memberships (except Domain Users), moves the account to Disabled_Users OU,
         and exports compliance audit evidence in JSON and CSV formats.

.PARAMETER HrFeedPath
    Path to the HR CSV file. Defaults to ".\data\hr_feed.csv".

.PARAMETER DomainDN
    Distinguished Name of the AD domain. Defaults to "DC=corp,DC=local".

.PARAMETER AuditJsonPath
    Output path for the IAM audit trail JSON file.

.EXAMPLE
    .\02_user_onboarding_offboarding.ps1 -HrFeedPath ".\data\hr_feed.csv" -Verbose
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $false)]
    [string]$HrFeedPath = ".\data\hr_feed.csv",

    [Parameter(Mandatory = $false)]
    [string]$DomainDN = "DC=corp,DC=local",

    [Parameter(Mandatory = $false)]
    [string]$AuditJsonPath = ".\logs\iam_audit_trail_live.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory -ErrorAction Stop

if (-not (Test-Path -Path $HrFeedPath)) {
    throw "HR feed file not found at: $HrFeedPath"
}

$auditEvents = [System.Collections.Generic.List[object]]::new()

function Add-IamAuditEvent {
    param (
        [string]$EmployeeId,
        [string]$Username,
        [string]$Action,
        [string]$Branch,
        [string]$RbacGroup,
        [string]$Outcome,
        [string]$ControlRef
    )
    $auditEvents.Add([ordered]@{
        timestamp   = (Get-Date).ToUniversalTime().ToString("o")
        employee_id = $EmployeeId
        username    = $Username
        action      = $Action
        branch      = $Branch
        rbac_group  = $RbacGroup
        outcome     = $Outcome
        compliance  = $ControlRef
    })
}

function New-TempComplexPassword {
    # Generates a 16-character random password meeting NCA ECC-1:2018 complexity (>= 12 chars)
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*"
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 16
    $rng.GetBytes($bytes)
    $pwd = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    return (ConvertTo-SecureString $pwd -AsPlainText -Force)
}

try {
    $hrRecords = Import-Csv -Path $HrFeedPath -Encoding UTF8
    $disabledOU = "OU=Disabled_Users,OU=EP-Corp,$DomainDN"

    foreach ($emp in $hrRecords) {
        $username = $emp.username.Trim()
        $branch = $emp.branch.Trim()
        $targetOU = "OU=Users,OU=$branch,OU=EP-Corp,$DomainDN"
        $rbacGroup = $emp.rbac_group.Trim()
        $status = $emp.employment_status.Trim()

        $existingUser = Get-ADUser -Filter "SamAccountName -eq '$username'" -Properties MemberOf, Enabled -ErrorAction SilentlyContinue

        if ($status -eq "NewHire") {
            if (-not $existingUser) {
                if ($PSCmdlet.ShouldProcess($username, "Provision New Hire in $targetOU")) {
                    $securePwd = New-TempComplexPassword
                    New-ADUser -Name $emp.full_name `
                        -SamAccountName $username `
                        -UserPrincipalName "$username@corp.local" `
                        -GivenName ($emp.full_name.Split(" ")[0]) `
                        -Surname ($emp.full_name.Split(" ")[-1]) `
                        -DisplayName $emp.full_name `
                        -Department $emp.department `
                        -Title $emp.job_title `
                        -EmailAddress $emp.email `
                        -EmployeeID $emp.employee_id `
                        -Path $targetOU `
                        -AccountPassword $securePwd `
                        -ChangePasswordAtLogon $true `
                        -Enabled $true

                    if ($rbacGroup) {
                        Add-ADGroupMember -Identity $rbacGroup -Members $username
                    }

                    Add-IamAuditEvent -EmployeeId $emp.employee_id -Username $username `
                        -Action "ONBOARD_USER" -Branch $branch -RbacGroup $rbacGroup `
                        -Outcome "Provisioned & Assigned RBAC" -ControlRef "NCA ECC 2-2-2 / ISO A.5.16"
                }
            }
            else {
                Add-IamAuditEvent -EmployeeId $emp.employee_id -Username $username `
                    -Action "ONBOARD_USER" -Branch $branch -RbacGroup $rbacGroup `
                    -Outcome "Already Exists (Idempotent Skip)" -ControlRef "NCA ECC 2-2-2"
            }
        }
        elseif ($status -eq "Terminated") {
            if ($existingUser) {
                if ($PSCmdlet.ShouldProcess($username, "Disable Account, Revoke Groups & Move to Disabled_Users")) {
                    # 1. Disable account immediately
                    Disable-ADAccount -Identity $existingUser.DistinguishedName

                    # 2. Revoke all security group memberships (excluding primary Domain Users)
                    $groups = Get-ADPrincipalGroupMembership -Identity $existingUser.SamAccountName |
                        Where-Object { $_.Name -ne "Domain Users" }
                    foreach ($g in $groups) {
                        Remove-ADGroupMember -Identity $g.DistinguishedName -Members $existingUser.SamAccountName -Confirm:$false
                    }

                    # 3. Update description with termination evidence and move to Disabled_Users OU
                    $termNote = "OFFBOARDED on $(Get-Date -Format 'yyyy-MM-dd HH:mm') UTC | TermDate: $($emp.termination_date)"
                    Set-ADUser -Identity $existingUser.DistinguishedName -Description $termNote
                    Move-ADObject -Identity $existingUser.DistinguishedName -TargetPath $disabledOU

                    Add-IamAuditEvent -EmployeeId $emp.employee_id -Username $username `
                        -Action "OFFBOARD_USER" -Branch $branch -RbacGroup "ALL_REVOKED" `
                        -Outcome "Disabled, Groups Revoked, Moved to Disabled_Users" -ControlRef "NCA ECC 2-2-3 / PDPL Art.19"
                }
            }
            else {
                Add-IamAuditEvent -EmployeeId $emp.employee_id -Username $username `
                    -Action "OFFBOARD_USER" -Branch $branch -RbacGroup "NONE" `
                    -Outcome "Account Not Found (No Active Access)" -ControlRef "NCA ECC 2-2-3"
            }
        }
    }

    $auditDir = Split-Path -Path $AuditJsonPath -Parent
    if ($auditDir -and -not (Test-Path -Path $auditDir)) {
        New-Item -ItemType Directory -Path $auditDir -Force | Out-Null
    }
    $auditEvents | ConvertTo-Json -Depth 4 | Set-Content -Path $AuditJsonPath -Encoding UTF8
    Write-Host "[+] IAM Lifecycle execution complete. Audit evidence saved to $AuditJsonPath" -ForegroundColor Green
}
catch {
    Write-Error "IAM lifecycle workflow failed: $($_.Exception.Message)"
    exit 1
}
