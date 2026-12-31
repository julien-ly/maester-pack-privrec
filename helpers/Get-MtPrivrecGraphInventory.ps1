function Get-MtPrivrecGraphInventory {
    <#
    .SYNOPSIS
    Reads current directory role assignments and their privileged group relationships.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('1001', '1004')] [string] $Family,
        [Parameter(Mandatory)] [datetimeoffset] $At
    )

    $inventory = Get-MtPrivrecEmptyInventory -Family $Family
    $roles = @{}
    $groups = @{}
    $pendingGroups = [Collections.Generic.List[hashtable]]::new()
    $objects = @{}
    $editors = @{}
    $services = [Collections.Generic.List[hashtable]]::new()
    $supportedScope = '^/(?:(?:administrativeUnits/)?(?!00000000-0000-0000-0000-000000000000)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})?$'
    # v1.0 omitted isPrivileged even with an explicit selection. Only this list uses beta.
    foreach ($definition in Get-MtPrivrecGraphCollection -Inventory $inventory -Uri 'roleManagement/directory/roleDefinitions' -ApiVersion beta) {
        $roles[$definition.id] = Get-MtPrivrecGraphRole -Definition $definition
    }
    # Classification is mandatory for both families. An inaccessible catalog
    # cannot establish that an otherwise readable assignment is malformed.
    if ($inventory.Problems.Count) { return $inventory }
    $assignments = @(Get-MtPrivrecGraphCollection -Inventory $inventory -Uri 'roleManagement/directory/roleAssignments' -Expand 'principal')
    $assignmentsComplete = $inventory.Problems.Count -eq 0
    $eligibilities = @(Get-MtPrivrecGraphSchedule -Inventory $inventory -At $At -Eligibility)
    $instances = @{}
    $parents = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $grantCounts = @{}
    if ($Family -eq '1001') {
        $assignmentIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($assignment in $assignments) {
            $null = $assignmentIds.Add($assignment.id)
            $tuple = "$($assignment.principalId)|$($assignment.roleDefinitionId)|$($assignment.directoryScopeId)"
            $grantCounts[$tuple]++
        }
        $before = $inventory.Problems.Count
        $current = @(Get-MtPrivrecGraphSchedule -Inventory $inventory -At $At)
        $instancesComplete = -not ($inventory.Problems | Select-Object -Skip $before | Where-Object Kind -NE 'Note')
        foreach ($instance in $current) {
            $row = $instance.Row
            if ($row.appScopeId) { continue }
            $tuple = "$($instance.Subject)|$($row.roleDefinitionId)|$($row.directoryScopeId)"
            # A current direct instance is a cross-check, never a substitute for a grant.
            if ($assignmentsComplete -and $instancesComplete -and !$grantCounts.ContainsKey($tuple) -and
                $roles[$row.roleDefinitionId].Classification -eq 'Privileged' -and
                $row.directoryScopeId -match $supportedScope) {
                Add-MtPrivrecProblem -Inventory $inventory -Kind Ambiguous -Scope "entra:$($row.directoryScopeId)" -Right "entra:$($row.roleDefinitionId)" -Message 'A current schedule has no matching role assignment. Run the test again, then check this role.'
            }
            if (-not $instances.ContainsKey($tuple)) { $instances[$tuple] = [Collections.Generic.List[object]]::new() }
            $instances[$tuple].Add($instance)
        }
        # Instance dates establish the mode. Only the parent schedule carries
        # the creation reference. Its opaque id is case-sensitive.
        foreach ($parent in Get-MtPrivrecGraphCollection -Inventory $inventory -Uri 'roleManagement/directory/roleAssignmentSchedules' -OriginOnly) {
            if ($parent.principalId -isnot [string] -or [string]::IsNullOrWhiteSpace($parent.principalId) -or
                $parent.roleDefinitionId -isnot [string] -or [string]::IsNullOrWhiteSpace($parent.roleDefinitionId) -or
                (-not $parent.appScopeId -and ($parent.directoryScopeId -isnot [string] -or [string]::IsNullOrWhiteSpace($parent.directoryScopeId))) -or
                ($null -ne $parent.createdUsing -and $parent.createdUsing -isnot [string])) {
                $parentScope = if ($parent.appScopeId) { "entra:app:$($parent.appScopeId)" } else { "entra:$($parent.directoryScopeId)" }
                Add-MtPrivrecProblem -Inventory $inventory -Kind Error -Scope $parentScope -Right "entra:$($parent.roleDefinitionId)" -Message 'A directory role assignment schedule has malformed identity, scope or creation data.'
                $parents[$parent.id] = $null
                continue
            }
            # Never choose the first of two parents, even if they agree.
            if (-not $parents.TryAdd($parent.id, $parent)) { $parents[$parent.id] = $null }
        }
    }

    $activated = @{}
    foreach ($state in 'Active', 'Eligible') {
        $items = if ($state -eq 'Active') { $assignments } else { foreach ($eligible in $eligibilities) { $eligible.Row } }
        foreach ($item in $items) {
            $role = if ($item.roleDefinitionId) { $roles[$item.roleDefinitionId] }
            if ($role.Classification -in 'Disabled', 'Other') { continue }
            $scope = if ($item.appScopeId) { "entra:app:$($item.appScopeId)" } else { "entra:$($item.directoryScopeId)" }
            $right = "entra:$($item.roleDefinitionId)"
            $principal = $null
            try {
                $principal = Get-MtPrivrecGraphPrincipal -Id $item.principalId -Object $item.principal
                $right = "entra:$([guid]$item.roleDefinitionId)"
            } catch {
                # Preserve the row's scope when a principal or role ID cannot be resolved.
                $principal = $null
            }
            if ($Family -eq '1004' -and $principal -and $principal.SubjectType -notin 'Group','Unknown') { continue }
            $subject = if ($principal) { $principal.Subject } else { $item.principalId }
            $groupScope = "group:$subject"
            $problemScope = if ($Family -eq '1001') { $scope } else { $groupScope }
            $issue = if (!$principal -or !$role) {
                @{ Kind = 'Error'; Message = 'A role assignment or eligibility has an unresolved definition or principal.' }
            } elseif ($item.appScopeId -or $item.directoryScopeId -notmatch $supportedScope) {
                @{ Kind = 'Excluded'; ExcludedRoleRow = $true; Message = 'This role is assigned at a scope that this version does not read.' }
            } elseif ($role.Classification -ne 'Privileged' -or $item.condition) {
                $cause = if ($item.condition -or $role.Classification -eq 'Conditional') {
                    'A role permission or assignment has a condition.'
                } else { 'The privilege classification is incomplete.' }
                $label = if ($role.Name) { $role.Name } else { $item.roleDefinitionId }
                @{ Kind = 'Ambiguous'; ExcludedRoleRow = $true; Message = "$label. $cause" }
            } elseif ($principal.SubjectType -eq 'Unknown') {
                @{ Kind = 'Ambiguous'; Message = 'A directory principal type is unavailable. Group coverage is incomplete.' }
            }
            if ($issue) {
                $issue.Scope = $problemScope
                if ($Family -eq '1004') {
                    if ($principal.Object.visibility -eq 'HiddenMembership') { $null = $inventory.HiddenGroupIds.Add($subject) }
                    $pendingGroups.Add($issue)
                    continue
                }
                $issue.Right = $right
                # A group can also confer this right on other subject types.
                if ($principal.SubjectType -in 'User','ServicePrincipal') { $issue.SubjectType = $principal.SubjectType }
                Add-MtPrivrecProblem -Inventory $inventory @issue
                if ($issue.ExcludedRoleRow -or $issue.Kind -eq 'Error') { continue }
            }
            if ($principal.SubjectType -eq 'Group') {
                $details = $principal.Object
                $lookupFailure = $null
                if (!$groups.ContainsKey($subject) -and !$inventory.HiddenGroupIds.Contains($subject) -and
                    $details.visibility -ne 'HiddenMembership' -and ($null -eq $details.isAssignableToRole -or !$details.PSObject.Properties['visibility'])) {
                    try { $details = (Get-MtPrivrecGraphPrincipal -Id $subject -Type Group).Object }
                    catch { $lookupFailure = Get-MtPrivrecFailureKind -Exception $_.Exception }
                }
                if ($details.visibility -eq 'HiddenMembership' -or $inventory.HiddenGroupIds.Contains($subject)) {
                    $null = $inventory.HiddenGroupIds.Add($subject)
                    $limit = if ($Family -eq '1001') { @{ Scope = $scope; Right = $right } } else { @{ Scope = 'group:hidden'; Right = 'group:member' } }
                    Add-MtPrivrecProblem -Inventory $inventory -Kind Excluded @limit -Message 'A group with hidden membership holds this right. Neither the group nor its members were compared with the mandates.'
                    continue
                }
            }
            $tuple = "$subject|$($item.roleDefinitionId)|$($item.directoryScopeId)"
            $mode = 'Unknown'
            $pim = 'Unknown'
            $evidence = $role.Evidence
            if ($state -eq 'Eligible') {
                if ($activated.ContainsKey($tuple)) { continue }
                $mode = 'Eligible'
                $pim = 'Managed'
            } elseif ($instances.ContainsKey($tuple)) {
                # Graph can return different opaque IDs for the same custom role.
                # An ID that points to any known assignment must match exactly.
                $matching = @($instances[$tuple] | Where-Object {
                    $origin = $_.Row.roleAssignmentOriginId
                    if (!$origin) { $grantCounts[$tuple] -eq 1 }
                    elseif ($origin -is [string] -and $assignmentIds.Contains($origin)) {
                        [string]::Equals($origin, $item.id, [StringComparison]::Ordinal)
                    } else {
                        $role.IsCustom -and $grantCounts[$tuple] -eq 1 -and
                            $origin -is [string] -and ![string]::IsNullOrWhiteSpace($origin)
                    }
                })
                $modes = @($matching.Mode | Sort-Object -Unique)
                if ($modes.Count -eq 1) {
                    $mode = $modes[0]
                    if ($matching.Count -eq 1) {
                        $pim = Get-MtPrivrecGraphOrigin -Assignment $item -Instance $matching[0].Row -Parents $parents
                    }
                    if ($pim -eq 'ProbableOutside') {
                        $evidence = $evidence.TrimEnd('.') + '. The linked schedule has a null createdUsing field. Creation outside PIM is probable.'
                    } elseif ($pim -eq 'Managed') {
                        $evidence = $evidence.TrimEnd('.') + '. The linked schedule has a nonempty createdUsing reference.'
                    }
                    if ($mode -eq 'Activated') { $activated[$tuple] = $true }
                } elseif ($modes.Count -gt 1) {
                    $mode = 'Ambiguous'
                    Add-MtPrivrecProblem -Inventory $inventory -Kind Ambiguous -Scope $scope -Right $right -ModeOnly -Message 'Current assignment schedules disagree on the role mode.'
                }
            }

            $grant = @{ Inventory = $inventory; Right = $right; Scope = $scope; RoleName = $role.Name; Mode = $mode }
            if ($Family -eq '1001') {
                $target = $null
                # Only a single-object directory scope needs a label. The scope
                # used for matching, grouping and result IDs stays unchanged.
                if ($item.directoryScopeId -match '^/([^/]+)$') {
                    $objectId = $Matches[1]
                    if (!$objects.ContainsKey($objectId)) {
                        $objects[$objectId] = Get-MtPrivrecGraphTarget -Inventory $inventory -Id $objectId
                    }
                    $target = $objects[$objectId]
                    $evidence = $evidence.TrimEnd('.') + '. ' + $target.Evidence
                }
                $direct = @{
                    Subject = $subject
                    SubjectType = $principal.SubjectType
                    Account = $principal.Account
                    State = $state
                    Pim = $pim
                    Key = $item.id
                    Evidence = $evidence
                }
                Add-MtPrivrecPath @grant @direct
                # Only the holder is a controller. Members reached through this
                # grant are reported separately for the limited role itself.
                if ($target.AppId -and $principal.SubjectType -ne 'Unknown') {
                    Add-MtPrivrecGraphEditor -Editors $editors -Target $target -Role $role -Holder $direct -Scope $scope -Mode $mode
                }
                if ($principal.SubjectType -eq 'ServicePrincipal') {
                    $services.Add(@{ Principal = $principal; Scope = $scope; Right = $right; RoleName = $role.Name })
                }
            }
            if ($principal.SubjectType -ne 'Group') { continue }
            if (-not $groups.ContainsKey($subject)) {
                $groupRight = if ($Family -eq '1001') { $right }
                if ($lookupFailure) {
                    Add-MtPrivrecProblem -Inventory $inventory -Scope $problemScope -Right $groupRight -Kind $lookupFailure -Message 'The role-assignable flag could not be read.'
                    continue
                }
                if ($details.isAssignableToRole -isnot [bool] -or -not $details.isAssignableToRole) {
                    Add-MtPrivrecProblem -Inventory $inventory -Scope $problemScope -Right $groupRight -Kind Ambiguous -Message 'The group could not be confirmed as role-assignable.'
                    continue
                }
                $groups[$subject] = Get-MtPrivrecGraphGroup -GroupId $subject -At $At -RoleAssignable -IncludeOwners:($Family -eq '1004') -HiddenGroupIds $inventory.HiddenGroupIds
            } elseif ($Family -eq '1004') { continue }
            $group = $groups[$subject]
            foreach ($problem in $group.Problems) {
                $issueRight = if ($Family -eq '1004') { $problem.Right } else { $right }
                Add-MtPrivrecProblem -Inventory $inventory -Scope $problemScope -Right $issueRight -SubjectType $problem.SubjectType -Kind $problem.Kind -ModeOnly:$problem.ModeOnly -Message $problem.Message
            }
            if ($Family -eq '1004') {
                foreach ($access in 'member', 'owner') {
                    foreach ($link in $group."$($access)s") {
                        $relation = @{
                            Subject = $link.Subject
                            SubjectType = $link.SubjectType
                            Account = $link.Account
                            Mode = $link.Mode
                            Pim = $link.Pim
                            State = $link.State
                            Via = $link.NestedVia
                            Key = $link.Key
                            Evidence = if ($link.Evidence) { $link.Evidence } else { "Group $access" }
                        }
                        Add-MtPrivrecPath -Inventory $inventory -Right "group:$access" -Scope $groupScope -RoleName $access @relation
                    }
                }
            } else {
                foreach ($link in $group.Members) {
                    $indirect = @{
                        Subject = $link.Subject
                        SubjectType = $link.SubjectType
                        Account = $link.Account
                        State = if ($state -eq 'Eligible' -or $link.State -eq 'Eligible') { 'Eligible' } else { 'Active' }
                        Pim = $pim
                        ViaPim = $link.Pim
                        Via = $subject
                        ViaMode = $link.Mode
                        Key = "$($item.id)|$($link.Key)"
                        Evidence = if ($link.NestedVia) { "Eligible through a nested group. $evidence" } else { "Group membership. $evidence" }
                    }
                    Add-MtPrivrecPath @grant @indirect
                }
            }
        }
    }
    # Resolve links only after reading both active and eligible assignments.
    foreach ($service in $services) {
        Get-MtPrivrecGraphController -Inventory $inventory -Editors $editors -Objects $objects @service
    }

    # A different privileged role can establish the same group's relationships.
    # Resolve this after processing both active and eligible holders, in either order.
    foreach ($issue in $pendingGroups) {
        $id = $issue.Scope.Substring(6)
        if ($groups.ContainsKey($id)) { continue }
        if ($inventory.HiddenGroupIds.Contains($id)) { $issue.Scope = 'group:hidden' }
        Add-MtPrivrecProblem -Inventory $inventory @issue
    }
    return $inventory
}
