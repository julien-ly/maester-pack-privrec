function Get-MtPrivrecGraphOrigin {
    <#
    .SYNOPSIS
    Reads creation evidence from the unique parent of an active role instance.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] $Assignment,
        [Parameter(Mandatory)] $Instance,
        [Parameter(Mandatory)] [Collections.Generic.Dictionary[string, object]] $Parents
    )

    $id = $Instance.roleAssignmentScheduleId
    if ($id -isnot [string] -or [string]::IsNullOrWhiteSpace($id) -or -not $Parents.ContainsKey($id)) { return 'Unknown' }
    $parent = $Parents[$id]
    if ($null -eq $parent -or $parent.appScopeId -or $Instance.appScopeId -or
        $parent.principalId -ne $Assignment.principalId -or
        $parent.roleDefinitionId -ne $Assignment.roleDefinitionId -or
        $parent.directoryScopeId -ne $Assignment.directoryScopeId -or
        ($parent.memberType -and $parent.memberType -ne $Instance.memberType) -or
        ($parent.assignmentType -and $parent.assignmentType -ne $Instance.assignmentType)) {
        return 'Unknown'
    }

    # The v1.0 resource is a PSObject. A missing property is not evidence
    # that the service returned an explicit null. No request history is read.
    if ($parent -is [System.Collections.IDictionary]) {
        if (!$parent.Contains('createdUsing')) { return 'Unknown' }
    } elseif (!$parent.PSObject.Properties['createdUsing']) { return 'Unknown' }
    if ($null -eq $parent.createdUsing) {
        if ($Instance.assignmentType -eq 'Activated') { return 'Unknown' }
        return 'ProbableOutside'
    }
    if ([string]::IsNullOrWhiteSpace($parent.createdUsing)) { return 'Unknown' }
    return 'Managed'
}
