function Get-MtPrivrecRequiredScope {
    <#
    .SYNOPSIS
    Lists the seven delegated scopes for the inventory and the native report.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    'RoleManagement.Read.Directory'
    'GroupMember.Read.All'
    'PrivilegedAssignmentSchedule.Read.AzureADGroup'
    'PrivilegedEligibilitySchedule.Read.AzureADGroup'
    'User.ReadBasic.All'
    'Application.Read.All'
    'User.Read'
}

function Assert-MtPrivrecGraphScope {
    <#
    .SYNOPSIS
    Stops on a missing required scope and returns only counts for an accepted context.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowNull()]
        [string[]] $Granted
    )

    $required = @(Get-MtPrivrecRequiredScope)
    $present = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($scope in $Granted) {
        if (![string]::IsNullOrWhiteSpace($scope)) { $null = $present.Add($scope.Trim()) }
    }
    $missing = @($required | Where-Object { !$present.Contains($_) })
    if ($missing.Count) {
        throw "Missing required delegated Graph permissions ($($missing -join ', ')). Stop before inventory."
    }

    $present.ExceptWith([string[]]$required)
    $present.ExceptWith([string[]]@('openid', 'profile', 'email', 'offline_access'))
    [pscustomobject]@{
        RequiredCount = $required.Count
        AdditionalCount = $present.Count
    }
}
