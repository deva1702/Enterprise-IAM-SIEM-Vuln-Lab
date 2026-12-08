<#
.SYNOPSIS
    Collects Active Directory (or local Windows SAM) user and group memberships
    for AEGIS IAM Least-Privilege auditing.

.DESCRIPTION
    Attempts to query Active Directory using the RSAT ActiveDirectory module.
    If the host is not domain-joined or RSAT is unavailable, falls back to
    local Windows accounts (Get-LocalUser / Get-LocalGroupMember) so the script
    can still be demonstrated on any Windows 10/11 lab machine.

.PARAMETER OutputPath
    Path to write the JSON snapshot consumed by iam_auditor/iam_audit.py.

.EXAMPLE
    .\Invoke-IAMLeastPrivilegeAudit.ps1 -OutputPath ..\data\live_iam_snapshot.json
#>

[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PSScriptRoot "..\data\live_iam_snapshot.json")
)

$ErrorActionPreference = "Stop"

function Export-ADSnapshot {
    $domainObj = Get-ADDomain
    $users = Get-ADUser -Filter * -Properties `
        DisplayName, Department, Title, Enabled, MemberOf, `
        LastLogonDate, PasswordLastSet, PasswordNeverExpires, `
        DoesNotRequirePreAuth, ServicePrincipalNames, AdminCount

    $accounts = foreach ($u in $users) {
        $groups = @()
        if ($u.MemberOf) {
            $groups = $u.MemberOf | ForEach-Object {
                ($_ -split ",")[0] -replace "^CN=", ""
            }
        }
        $acctType = "standard_user"
        if ($u.SamAccountName -like "svc_*") { $acctType = "service_account" }
        elseif ($u.SamAccountName -like "adm_*") { $acctType = "privileged_admin" }

        [PSCustomObject]@{
            sam_account_name        = $u.SamAccountName
            display_name            = $u.DisplayName
            department              = $u.Department
            title                   = $u.Title
            enabled                 = [bool]$u.Enabled
            account_type            = $acctType
            groups                  = @($groups)
            last_logon              = if ($u.LastLogonDate) { $u.LastLogonDate.ToUniversalTime().ToString("o") } else { $null }
            password_last_set       = if ($u.PasswordLastSet) { $u.PasswordLastSet.ToUniversalTime().ToString("o") } else { $null }
            password_never_expires  = [bool]$u.PasswordNeverExpires
            does_not_require_preauth = [bool]$u.DoesNotRequirePreAuth
            service_principal_names = @($u.ServicePrincipalNames)
            primary_host            = $env:COMPUTERNAME
            admin_count             = [int]($u.AdminCount -as [int])
        }
    }

    return [PSCustomObject]@{
        collected_at   = (Get-Date).ToUniversalTime().ToString("o")
        domain         = $domainObj.DNSRoot
        collector_mode = "ActiveDirectory"
        accounts       = @($accounts)
    }
}

function Export-LocalSAMSnapshot {
    $localUsers = Get-LocalUser
    $localGroups = Get-LocalGroup

    $membershipMap = @{}
    foreach ($grp in $localGroups) {
        try {
            $members = Get-LocalGroupMember -Group $grp.Name -ErrorAction SilentlyContinue
            foreach ($m in $members) {
                $shortName = ($m.Name -split "\\")[-1]
                if (-not $membershipMap.ContainsKey($shortName)) {
                    $membershipMap[$shortName] = New-Object System.Collections.Generic.List[string]
                }
                $membershipMap[$shortName].Add($grp.Name)
            }
        } catch {
            # Skip inaccessible SIDs
        }
    }

    $accounts = foreach ($u in $localUsers) {
        $grps = if ($membershipMap.ContainsKey($u.Name)) { $membershipMap[$u.Name].ToArray() } else { @() }
        $acctType = if ($grps -contains "Administrators") { "privileged_admin" } else { "standard_user" }

        [PSCustomObject]@{
            sam_account_name         = $u.Name
            display_name             = if ($u.FullName) { $u.FullName } else { $u.Name }
            department               = "LocalWorkstation"
            title                    = $u.Description
            enabled                  = [bool]$u.Enabled
            account_type             = $acctType
            groups                   = @($grps)
            last_logon               = if ($u.LastLogon) { $u.LastLogon.ToUniversalTime().ToString("o") } else { $null }
            password_last_set        = if ($u.PasswordLastSet) { $u.PasswordLastSet.ToUniversalTime().ToString("o") } else { $null }
            password_never_expires   = [bool]$u.PasswordNeverExpires
            does_not_require_preauth = $false
            service_principal_names  = @()
            primary_host             = $env:COMPUTERNAME
            admin_count              = if ($grps -contains "Administrators") { 1 } else { 0 }
        }
    }

    return [PSCustomObject]@{
        collected_at   = (Get-Date).ToUniversalTime().ToString("o")
        domain         = $env:COMPUTERNAME
        collector_mode = "LocalSAMFallback"
        accounts       = @($accounts)
    }
}

$outputDir = Split-Path -Parent $OutputPath
if ($outputDir -and -not (Test-Path $outputDir)) {
    New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
}

$adAvailable = Get-Module -ListAvailable -Name ActiveDirectory
if ($adAvailable) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $snapshot = Export-ADSnapshot
    } catch {
        Write-Warning "ActiveDirectory module failed ($($_.Exception.Message)); falling back to Local SAM."
        $snapshot = Export-LocalSAMSnapshot
    }
} else {
    Write-Warning "RSAT ActiveDirectory module not installed; collecting Local SAM accounts."
    $snapshot = Export-LocalSAMSnapshot
}

$snapshot | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[AEGIS] IAM snapshot exported ($($snapshot.collector_mode)): $OutputPath"
