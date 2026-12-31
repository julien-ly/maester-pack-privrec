function Get-MtPrivrecGraphRole {
    <#
    .SYNOPSIS
    Classifies a directory role without treating a missing classification as negative.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Definition)

    $sensitive = @(
        'microsoft.directory/applications/credentials/update'
        'microsoft.directory/applications/owners/update'
        'microsoft.directory/applications.myOrganization/credentials/update'
        'microsoft.directory/applications.myOrganization/owners/update'
        'microsoft.directory/applications/allProperties/update'
        'microsoft.directory/applications.myOrganization/allProperties/update'
        # Also listed on the built-in Global Administrator role.
        # https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference#global-administrator
        'microsoft.directory/applications/allProperties/allTasks'
        'microsoft.directory/servicePrincipals/credentials/update'
        'microsoft.directory/servicePrincipals/owners/update'
        'microsoft.directory/servicePrincipals/allProperties/update'
        'microsoft.directory/servicePrincipals/allProperties/allTasks'
        'microsoft.directory/roleAssignments/allProperties/allTasks'
        'microsoft.directory/roleDefinitions/allProperties/allTasks'
    )
    $actions = [Collections.Generic.List[string]]::new()
    $unconditional = [Collections.Generic.List[string]]::new()
    $conditional = $false
    foreach ($permission in $Definition.rolePermissions) {
        if ($permission.condition) { $conditional = $true }
        foreach ($action in $permission.allowedResourceActions) {
            if ($action -notin $sensitive) { continue }
            $actions.Add($action)
            if (!$permission.condition -and $action -notin $permission.excludedResourceActions) {
                $unconditional.Add($action)
            }
        }
    }

    $builtIn = $Definition.isBuiltIn -is [bool] -and $Definition.isBuiltIn
    $hasFlag = $Definition.isPrivileged -is [bool]
    $classification = if ($Definition.isEnabled -isnot [bool]) { 'Unknown' }
                      elseif (-not $Definition.isEnabled) { 'Disabled' }
                      elseif (!$hasFlag -and !$actions.Count) { 'Unknown' }
                      elseif ($builtIn -and $Definition.isPrivileged) { 'Privileged' }
                      elseif ($hasFlag -and !$Definition.isPrivileged -and !$actions.Count -and ($builtIn -or $Definition.rolePermissions)) { 'Other' }
                      elseif ($conditional) { 'Conditional' }
                      elseif ($actions.Count -or ($hasFlag -and $Definition.isPrivileged)) { 'Privileged' }
                      else { 'Unknown' }
    $evidence = if ($actions.Count) { $actions -join ', ' } else { 'Privileged role definition' }
    if ($conditional -and $classification -eq 'Privileged') {
        $evidence += '. Some permissions have a condition.'
    }
    [pscustomobject]@{
        Name = $Definition.displayName
        IsCustom = $Definition.isBuiltIn -is [bool] -and !$Definition.isBuiltIn
        UnconditionalActions = $unconditional.ToArray()
        Classification = $classification
        Evidence = $evidence
    }
}
