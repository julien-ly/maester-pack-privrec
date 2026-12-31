function Get-MtPrivrecEmptyInventory {
    <#
    .SYNOPSIS
    Creates the observations and coverage notes for one family in the current run.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][ValidateSet('1001','1004','1005')][string] $Family)

    # Directory assignment IDs in the path key are opaque and case-sensitive.
    $comparer = if ($Family -eq '1001') { [StringComparer]::Ordinal } else { [StringComparer]::OrdinalIgnoreCase }
    [pscustomobject]@{
        Family   = $Family
        Paths    = [System.Collections.Generic.List[object]]::new()
        Problems = [System.Collections.Generic.List[object]]::new()
        HiddenGroupIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        ExcludedRoleIssues = @{}
        Seen     = [System.Collections.Generic.HashSet[string]]::new($comparer)
    }
}

function Add-MtPrivrecPath {
    <#
    .SYNOPSIS
    Adds a distinct route, retaining the original assignment scope and the group link.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)][string] $Subject,
        [Parameter(Mandatory)][ValidateSet('User','Group','ServicePrincipal','Unknown')][string] $SubjectType,
        [string] $Account,
        [Parameter(Mandatory)][string] $Right,
        [Parameter(Mandatory)][string] $Scope,
        [string] $RoleName,
        [ValidateSet('Permanent','TimeBound','Activated','Eligible','Unknown','Ambiguous')][string] $Mode = 'Unknown',
        [ValidateSet('Managed','ProbableOutside','Outside','Scheduled','Unknown')][string] $Pim = 'Unknown',
        [ValidateSet('Active','Eligible','Controller')][string] $State = 'Active',
        [string] $Via,
        [string] $ViaMode,
        [string] $ViaPim,
        [string] $Evidence,
        [string] $Key
    )
    if (-not $Account) { $Account = $Subject }
    if (-not $RoleName) { $RoleName = $Right }
    $identity = @($Subject, $Right, $Scope, $State, $Via, $Key) -join '|'
    if ($Inventory.Seen.Add($identity)) {
        $Inventory.Paths.Add([pscustomobject]@{
            Family = $Inventory.Family
            Subject = $Subject
            SubjectType = $SubjectType
            Account = $Account
            Right = $Right
            Scope = $Scope
            RoleName = $RoleName
            Mode = $Mode
            Pim = $Pim
            State = $State
            Via = $Via
            ViaMode = $ViaMode
            ViaPim = $ViaPim
            Evidence = $Evidence
            Key = $Key
        })
    }
}

function Add-MtPrivrecProblem {
    <#
    .SYNOPSIS
    Records a gap without discarding evidence already gathered from another source.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [string] $Scope = '*',
        [Parameter(Mandatory)][ValidateSet('Denied','Error','Note','Ambiguous','Excluded')][string] $Kind,
        [Parameter(Mandatory)][string] $Message,
        [switch] $ModeOnly,
        [string] $Right,
        [string] $SubjectType,
        [switch] $ExactScope,
        [switch] $OriginOnly,
        [switch] $ExcludedRoleRow
    )
    $identity = @('problem', $Scope, $Kind, $Message, $ModeOnly.IsPresent, $Right, $SubjectType, $ExactScope.IsPresent, $OriginOnly.IsPresent, $ExcludedRoleRow.IsPresent) -join '|'
    # Keep one note per issue while counting each rejected assignment or
    # eligibility before identical findings are merged for reporting.
    if ($ExcludedRoleRow -and $Inventory.ExcludedRoleIssues.ContainsKey($identity)) {
        $Inventory.ExcludedRoleIssues[$identity].ExcludedRoleRows++
        return
    }
    if ($Inventory.Seen.Add($identity)) {
        $problem = [pscustomobject]@{
            Scope = $Scope
            Kind = $Kind
            Message = $Message
            ModeOnly = $ModeOnly.IsPresent
            Right = $Right
            SubjectType = $SubjectType
            ExactScope = $ExactScope.IsPresent
            OriginOnly = $OriginOnly.IsPresent
            ExcludedRoleRows = [int]$ExcludedRoleRow.IsPresent
        }
        if ($ExcludedRoleRow) { $Inventory.ExcludedRoleIssues[$identity] = $problem }
        $Inventory.Problems.Add($problem)
    }
}

function Get-MtPrivrecFailureKind {
    <#
    .SYNOPSIS
    Distinguishes missing permission from transport and data failures.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Exception)

    for ($cause = $Exception; $null -ne $cause; $cause = $cause.InnerException) {
        foreach ($code in @($cause.Response.StatusCode, $cause.StatusCode, $cause.ResponseStatusCode)) {
            if ($code -in @('401','403','Forbidden','Unauthorized')) { return 'Denied' }
        }
        if ($cause.Message -match '(?i)\b(401|403|Forbidden|Unauthorized|Authorization_RequestDenied|AccessDenied)\b') {
            return 'Denied'
        }
    }
    return 'Error'
}
