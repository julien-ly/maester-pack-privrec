function Get-MtPrivrecMandateScope {
    <#
    .SYNOPSIS
    Compares an assignment's original scope with an approved or reviewed scope.

    .DESCRIPTION
    Subscription and resource IDs encode their hierarchy. They do not encode
    which management groups contain the subscription.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Origin,

        [Parameter(Mandatory)]
        [string] $Scope
    )

    if ($Origin -eq $Scope) { return 'Exact' }
    if ($Scope -like 'group:*') { return 'Other' }
    if ($Origin.StartsWith($Scope.TrimEnd('/') + '/', [StringComparison]::OrdinalIgnoreCase)) { return 'Below' }
    if ($Scope -like 'azure:/providers/Microsoft.Management/managementGroups/*' -and $Origin -ne 'azure:/') {
        return 'Unknown'
    }
    return 'Other'
}
