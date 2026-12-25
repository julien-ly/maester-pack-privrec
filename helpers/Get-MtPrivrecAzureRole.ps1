function Get-MtPrivrecAzureRole {
    <#
    .SYNOPSIS
    Selects the three privileged built-in roles and custom roles that permit authorization writes.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Id, $Definition, [switch] $KnownOnly)

    switch ($Id) {
        '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' { return 'Owner' }
        '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9' { return 'User Access Administrator' }
        'f58310d9-a9f6-439a-9e8d-f62e7b41a168' { return 'Role Based Access Control Administrator' }
    }

    if ($KnownOnly) { return }
    $details = $Definition.properties
    if ($details.type -eq 'BuiltInRole' -or $details.roleType -eq 'BuiltInRole') { return }
    if (($details.type -ne 'CustomRole' -and $details.roleType -ne 'CustomRole') -or
        -not $details.roleName -or -not $details.permissions) { throw 'Missing role definition.' }

    # NotActions subtracts within a permission block, not across roles. Use real
    # operations as witnesses for wildcards and also check explicit write actions.
    $writes = @(
        'Microsoft.Authorization/roleAssignments/write'
        'Microsoft.Authorization/roleDefinitions/write'
        'Microsoft.Authorization/roleManagementPolicies/write'
        'Microsoft.Authorization/roleManagementPolicyAssignments/write'
        'Microsoft.Authorization/policyAssignments/write'
        'Microsoft.Authorization/policyDefinitions/write'
        'Microsoft.Authorization/policySetDefinitions/write'
        'Microsoft.Authorization/policyExemptions/write'
        'Microsoft.Authorization/locks/write'
    )
    foreach ($block in $details.permissions) {
        if ($block.actions -isnot [array] -or ($null -ne $block.notActions -and $block.notActions -isnot [array])) {
            throw 'Invalid custom role actions.'
        }
        foreach ($action in $block.actions) {
            if ($action -isnot [string] -or -not $action) { throw 'Invalid custom role action.' }
            $candidates = if ($action.Contains('*')) { $writes } elseif ($action -like 'Microsoft.Authorization/*/write') { $action }
            foreach ($write in $candidates) {
                if ($write -notlike $action) { continue }
                if (@($block.notActions | Where-Object { $_ -and $write -like $_ }).Count -eq 0) {
                    return [string] $details.roleName
                }
            }
        }
    }
}

function Get-MtPrivrecAzureLink {
    <#
    .SYNOPSIS
    Qualifies a short ARM name and checks that a full ID belongs to this collection and scope.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param($Value, [string] $Scope, [string] $Collection)

    if ($null -eq $Value) { return }
    if ($Value -isnot [string]) { throw 'Invalid ARM reference.' }
    $name = ($Value -split '/')[-1]
    if ($name -notmatch '^[a-z0-9][a-z0-9._-]*$') { throw 'Invalid ARM resource name.' }
    $id = $Scope.TrimEnd('/') + "/providers/Microsoft.Authorization/$Collection/$name"
    if ($Value -ne $name) {
        $full = '/' + $Value.TrimStart('/')
        $full = $full -replace '^/providers/Microsoft\.Subscription/subscriptions/', '/subscriptions/'
        if ($full -ne $id) { throw 'Inconsistent ARM reference.' }
    }
    return $id
}

function Get-MtPrivrecAzureScheduleKey {
    <#
    .SYNOPSIS
    Uses the same key for short and full schedule identifiers in either projection.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param($Row, [string] $Collection)

    $value = $Row.id
    if (!$value -and $Collection -eq 'roleAssignmentSchedules') { $value = $Row.name }
    $scope = Get-MtPrivrecAzureScope -Scope $Row.properties.scope
    Get-MtPrivrecAzureLink -Value $value -Scope $scope -Collection $Collection
}

function Assert-MtPrivrecAzureView {
    <#
    .SYNOPSIS
    Compares fields before a revoked or expired instance can disappear during filtering.
    #>
    [CmdletBinding()]
    param($Properties, [string] $Key, [hashtable] $Views)

    # Start times can reflect the read itself. Only the existing instance
    # window check below uses them. Never use a parent start to infer origin.
    $prior = $Views[$Key]
    $fields = @{}
    foreach ($name in 'assignmentType','memberType','endDateTime') {
        $value = $Properties.$name
        if ($null -ne $value) {
            if ($name -eq 'endDateTime') {
                if ($value -isnot [string] -and $value -isnot [datetime] -and $value -isnot [datetimeoffset]) {
                    throw 'Invalid ARM schedule date.'
                }
                $value = [datetimeoffset] $value
            } elseif ($value -isnot [string]) { throw 'Invalid ARM schedule field.' }
        }
        if ($prior -and $prior[$name] -ne $value) { throw 'Inconsistent ARM schedule views.' }
        $fields[$name] = $value
    }
    if ($null -ne $Properties.status -and $Properties.status -isnot [string]) { throw 'Invalid ARM status.' }
    if ($prior) {
        # Keep a mismatch even if another projection later repeats the first status.
        if ($prior.Status -ne $Properties.status) { $prior.StatusChanged = $true }
    } else {
        $fields.Status = $Properties.status
        $Views[$Key] = $fields
    }
}

function Get-MtPrivrecAzurePrincipalType {
    <#
    .SYNOPSIS
    Maps the ARM principal type to its mandate category.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $Type)

    switch ($Type) {
        'ForeignGroup'          { return 'Group' }
        'AgentServicePrincipal' { return 'ServicePrincipal' }
        'AgentUser'             { return 'User' }
        default {
            if ($Type -in 'Group','User','ServicePrincipal') { return $Type }
            return 'Unknown'
        }
    }
}

function Get-MtPrivrecAzureRecord {
    <#
    .SYNOPSIS
    Keeps the duration of a current instance separate from the origin marker on its parent.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Row,
        [Parameter(Mandatory)] [string] $Collection,
        [Parameter(Mandatory)] [datetimeoffset] $At,
        [hashtable] $View
    )

    $p = $Row.properties
    $scope = Get-MtPrivrecAzureScope -Scope $p.scope
    if ($p.roleDefinitionId -isnot [string] -or ($p.roleDefinitionId.Contains('/') -and
        $p.roleDefinitionId -notmatch '/providers/Microsoft\.Authorization/roleDefinitions/[^/]+$')) {
        throw 'Invalid ARM role definition reference.'
    }
    $subject = ([guid] $p.principalId).ToString()
    $role = ([guid] ($p.roleDefinitionId -split '/')[-1]).ToString()
    if ([guid]::Empty -in $subject, $role) { throw 'Invalid Azure assignment.' }
    $id = $Row.id
    $mode = 'Unknown'
    $pim = 'Unknown'
    $origin = $null
    $parent = $null
    $invalidParent = $false
    $omittedRequest = $false
    if ($Collection -eq 'roleAssignmentSchedules') {
        $id = Get-MtPrivrecAzureScheduleKey -Row $Row -Collection $Collection
        if (-not $id -or ($Row.name -and $Row.name -ne ($id -split '/')[-1])) { throw 'Invalid schedule ID.' }
        # A parent alone cannot qualify an omission. Defer that decision until
        # the assignment, current instance and both reads have been checked.
        if ($p.PSObject.Properties['roleAssignmentScheduleRequestId'] -or
            ($p -is [System.Collections.IDictionary] -and $p.Contains('roleAssignmentScheduleRequestId'))) {
            $request = $p.roleAssignmentScheduleRequestId
            if ($null -eq $request) { $pim = 'ProbableOutside' }
            elseif ($request -is [string] -and -not [string]::IsNullOrWhiteSpace($request)) { $pim = 'Managed' }
            else { throw 'Invalid schedule request reference.' }
        } else { $omittedRequest = $true }
    } elseif ($Collection -eq 'roleAssignments') {
        $id = Get-MtPrivrecAzureLink -Value $id -Scope $scope -Collection $Collection
    } else {
        if ($p.status -in 'Revoked', 'Canceled', 'Denied', 'Failed', 'TimedOut', 'AdminDenied') { return }
        if ($p.status -and $p.status -notin 'Accepted', 'Granted', 'Provisioned', 'ScheduleCreated', 'PendingRevocation') {
            # Defer an unrecognized status until both reads finish. A transient
            # state in just one projection must not depend on the read order.
            if ($Collection -eq 'roleAssignmentScheduleInstances' -and $View) {
                $View.Unresolved = $true
                return
            }
            throw 'The state of this role instance could not be established.'
        }
        if (-not $p.startDateTime) { throw 'Missing schedule start.' }
        $start = [datetimeoffset] $p.startDateTime
        if ($null -ne $p.endDateTime) {
            $end = [datetimeoffset] $p.endDateTime
            if ($end -le $start) { throw 'Invalid schedule period.' }
            if ($end -le $At) { return }
        }
        if ($start -gt $At) { return }
        if ($Collection -eq 'roleEligibilityScheduleInstances') {
            $mode = 'Eligible'
            $pim = 'Managed'
        } else {
            $id = Get-MtPrivrecAzureScheduleKey -Row $Row -Collection $Collection
            $origin = Get-MtPrivrecAzureLink -Value $p.originRoleAssignmentId -Scope $scope -Collection 'roleAssignments'
            try {
                $parent = Get-MtPrivrecAzureLink -Value $p.roleAssignmentScheduleId -Scope $scope -Collection 'roleAssignmentSchedules'
            } catch {
                # The grant and instance still establish duration independently.
                $invalidParent = $true
            }
            if ($p.assignmentType -eq 'Activated') { $mode = 'Activated' }
            elseif ($p.assignmentType -ne 'Assigned') { throw 'Invalid assignment type.' }
            elseif ($null -ne $p.endDateTime) { $mode = 'TimeBound' }
            else { $mode = 'Permanent' }
        }
    }

    [pscustomobject]@{
        Id          = [string] $id
        Origin      = $origin
        Parent      = $parent
        InvalidParent = $invalidParent
        OmittedRequest = $omittedRequest
        Pim         = $pim
        Subject     = $subject
        SubjectType = Get-MtPrivrecAzurePrincipalType -Type $p.principalType
        Role        = $role
        Scope       = $scope
        Mode        = $mode
        Properties  = $p
        Match       = "$subject|$role|$scope|$($p.condition)"
    }
}
