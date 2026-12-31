function Add-MtPrivrecGraphEditor {
    <#
    .SYNOPSIS
    Indexes direct holders of application management rights by application ID.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Editors,
        [Parameter(Mandatory)] $Target,
        [Parameter(Mandatory)] $Role,
        [Parameter(Mandatory)] [hashtable] $Holder,
        [Parameter(Mandatory)] [string] $Scope,
        [Parameter(Mandatory)] [string] $Mode
    )

    $actions = $Role.UnconditionalActions
    $canEdit = switch ($Target.Collection) {
        'applications' {
            ($actions -like 'microsoft.directory/applications/*').Count -gt 0 -or
                ($Target.Audience -eq 'AzureADMyOrg' -and ($actions -like 'microsoft.directory/applications.myOrganization/*').Count -gt 0)
        }
        'servicePrincipals' { ($actions -like 'microsoft.directory/servicePrincipals/*').Count -gt 0 }
    }
    if (!$canEdit) { return }
    if (!$Editors.ContainsKey($Target.AppId)) { $Editors[$Target.AppId] = [Collections.Generic.List[hashtable]]::new() }
    $Editors[$Target.AppId].Add(@{
        Subject = $Holder.Subject
        SubjectType = $Holder.SubjectType
        Account = $Holder.Account
        ViaMode = $Mode
        Key = "limited|$($Holder.Key)"
        Evidence = "$($Holder.State) role $($Role.Name) at $Scope. $($Target.Evidence)"
    })
}

function Get-MtPrivrecGraphController {
    <#
    .SYNOPSIS
    Adds owners and holders of roles limited to this application as context.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] $Principal,
        [Parameter(Mandatory)] [string] $Scope,
        [Parameter(Mandatory)] [string] $Right,
        [string] $RoleName,
        [hashtable] $Editors = @{},
        [hashtable] $Objects = @{}
    )

    $spId = $Principal.Subject
    $endpoints = @{ 'Service principal owner' = "servicePrincipals/$spId/owners" }
    try {
        $appId = $Principal.Object.appId
        if (!$appId -and $Objects[$spId].Collection -eq 'servicePrincipals') { $appId = $Objects[$spId].AppId }
        if (-not $appId) {
            $sp = Get-MtPrivrecGraphPrincipal -Id $spId -Type ServicePrincipal
            $appId = $sp.Object.appId
        }
        if (-not $appId -or [guid]$appId -eq [guid]::Empty) { throw 'No application identifier.' }
        $appId = ([guid]$appId).ToString()
        $endpoints['Application owner'] = "applications(appId='$appId')/owners"
    } catch {
        $appId = $null
        Add-MtPrivrecProblem -Inventory $Inventory -Scope $Scope -Kind Note -Message 'The application registration could not be resolved for one or more service principals.'
    }
    if ($appId) {
        foreach ($editor in $Editors[$appId]) {
            if ($editor.Subject -eq $spId) { continue }
            Add-MtPrivrecPath -Inventory $Inventory -Scope $Scope -Right $Right -RoleName $RoleName -Via $spId -State Controller @editor
        }
    }
    if ($Objects.Values.Unreadable -contains $true) {
        Add-MtPrivrecProblem -Inventory $Inventory -Scope $Scope -Kind Note -Message 'At least one role is limited to an object that could not be read. A controller of this application may be missing here.'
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
