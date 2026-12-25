function Get-MtPrivrecGraphController {
    <#
    .SYNOPSIS
    Adds optional application and service principal owners as separate controllers.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] $Principal,
        [Parameter(Mandatory)] [string] $Scope,
        [Parameter(Mandatory)] [string] $Right,
        [string] $RoleName
    )

    $spId = $Principal.Subject
    $endpoints = @{ 'Service principal owner' = "servicePrincipals/$spId/owners" }
    try {
        $appId = $Principal.Object.appId
        if (-not $appId) {
            $sp = Get-MtPrivrecGraphPrincipal -Id $spId -Type ServicePrincipal
            $appId = $sp.Object.appId
        }
        if (-not $appId) { throw 'No application identifier.' }
        $endpoints['Application owner'] = "applications(appId='$([guid]$appId)')/owners"
    } catch {
        Add-MtPrivrecProblem -Inventory $Inventory -Scope $Scope -Kind Note -Message 'The application registration could not be resolved for one or more service principals.'
    }
    foreach ($label in $endpoints.Keys) {
        try {
            $rows = @(Get-MtPrivrecGraphCollection -Inventory $Inventory -Uri $endpoints[$label] -Scope $Scope -OptionalLabel $label)
            foreach ($owner in $rows) {
                if (-not $owner.id -or $owner.'@odata.nextLink') { throw 'Incomplete owner collection.' }
                $person = Get-MtPrivrecGraphPrincipal -Id $owner.id -Object $owner
                $path = @{
                    Subject = $person.Subject
                    SubjectType = $person.SubjectType
                    Account = $person.Account
                    Scope = $Scope
                    Right = $Right
                    RoleName = $RoleName
                    Via = $spId
                    Key = $label
                    Evidence = $label
                    State = 'Controller'
                }
                Add-MtPrivrecPath -Inventory $Inventory @path
            }
        } catch {
            Add-MtPrivrecProblem -Inventory $Inventory -Kind Note -Scope $Scope -Message "$label enrichment was incomplete. A local registration or permission may be unavailable."
        }
    }
}
