function Get-MtPrivrecGraphGroup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [guid] $GroupId,
        [Parameter(Mandatory)] [datetimeoffset] $At,
        [switch] $IncludeOwners,
        [switch] $RoleAssignable,
        [Collections.Generic.HashSet[string]] $HiddenGroupIds,
        [object] $Metadata,
        [string[]] $Ancestors = @()
    )

    $inventory = Get-MtPrivrecEmptyInventory -Family '1004'
    if ($null -eq $HiddenGroupIds) { $HiddenGroupIds = $inventory.HiddenGroupIds }
    $scope = "group:$GroupId"
    $members = [Collections.Generic.List[object]]::new()
    $owners = [Collections.Generic.List[object]]::new()
    # PIM for Groups explicitly excludes dynamic and currently synchronized
    # groups. A synchronized user or a formerly synchronized group is not proof.
    # https://learn.microsoft.com/entra/id-governance/privileged-identity-management/groups-discover-groups
    $outsideReason = ''
    # Role-assignable groups are private by definition. Ordinary groups must
    # be classified before either a relationship or its PIM schedule is read.
    # https://learn.microsoft.com/graph/api/resources/group?view=graph-rest-1.0
    $omitted = [pscustomobject]@{ Members = @(); Owners = @(); Problems = @() }
    if (-not $RoleAssignable) {
        try {
            if ($null -eq $Metadata) { $Metadata = (Get-MtPrivrecGraphPrincipal -Id $GroupId -Type Group).Object }
            if ($Metadata.visibility -eq 'HiddenMembership') {
                $null = $HiddenGroupIds.Add($GroupId.ToString())
                return $omitted
            }
            # Only Microsoft 365 groups can have hidden membership. A response
            # with limited details cannot establish a group's visibility.
            $security = $Metadata.groupTypes -is [Collections.IList] -and 'Unified' -notin $Metadata.groupTypes
            if ($Metadata.visibility -notin 'Private','Public' -and !$security -and $Metadata.isAssignableToRole -ne $true) {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Excluded -Message 'Group visibility could not be established. Membership and PIM schedules were excluded.'
                $omitted.Problems = $inventory.Problems.ToArray()
                return $omitted
            }
            $dynamic = $metadata.groupTypes -is [Collections.IList] -and 'DynamicMembership' -in $metadata.groupTypes
            $synced = $metadata.onPremisesSyncEnabled -is [bool] -and $metadata.onPremisesSyncEnabled
            if (($dynamic -or $synced) -and $metadata.isAssignableToRole) {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Ambiguous -ModeOnly -Message 'The group type conflicts with its role-assignable status.'
            } elseif ($dynamic) {
                $outsideReason = 'Direct membership is outside PIM for Groups because this group has dynamic membership.'
            } elseif ($synced) {
                $outsideReason = 'Direct membership is outside PIM for Groups because this group is synchronized from on-premises.'
            }
        } catch {
            $status = @($_.Exception.Response.StatusCode, $_.Exception.StatusCode, $_.Exception.ResponseStatusCode) |
                Where-Object { $null -ne $_ } | Select-Object -First 1
            if ($status -in '404', 'NotFound' -or
                (!$status -and "$($_.ErrorDetails.Message) $($_.Exception.Message)" -match '\b(404|Request_ResourceNotFound)\b')) {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Note -Message 'This group no longer exists in Microsoft Entra ID. Azure keeps the assignment until someone removes it.'
            } else {
                $kind = Get-MtPrivrecFailureKind -Exception $_.Exception
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind $kind -Message 'Group visibility was unavailable. Membership and PIM schedules were excluded.'
            }
            $omitted.Problems = $inventory.Problems.ToArray()
            return $omitted
        }
    }

    $active = @()
    $eligible = @()
    if (-not $outsideReason) {
        $active = @(Get-MtPrivrecGraphSchedule -Inventory $inventory -GroupId $GroupId -At $At)
        $eligible = @(Get-MtPrivrecGraphSchedule -Inventory $inventory -GroupId $GroupId -At $At -Eligibility)
    }
    $relations = if ($IncludeOwners) { 'member', 'owner' } else { 'member' }
    foreach ($access in $relations) {
        $target = if ($access -eq 'member') { ,$members } else { ,$owners }
        $seen = @{}
        $uri = "groups/$GroupId/$($access)s"
        $before = $inventory.Problems.Count
        $rows = @(Get-MtPrivrecGraphCollection -Inventory $inventory -Uri $uri -Scope $scope -Right "group:$access")
        $readComplete = $inventory.Problems.Count -eq $before
        foreach ($row in $rows) {
            # Directory membership alone does not make devices or contacts role holders.
            if ($row.'@odata.type' -in '#microsoft.graph.device', '#microsoft.graph.orgContact') {
                $seen[$row.id] = 'Excluded'
                continue
            }
            try {
                $person = Get-MtPrivrecGraphPrincipal -Id $row.id -Object $row
            } catch {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right "group:$access" -Kind Error -Message "A group $access has an invalid identifier."
                continue
            }
            if ($seen.ContainsKey($person.Subject)) { continue }
            if ($person.SubjectType -eq 'Group' -and $row.visibility -eq 'HiddenMembership') {
                $null = $HiddenGroupIds.Add($person.Subject)
            }
            if ($person.SubjectType -eq 'Unknown') {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right "group:$access" -Kind Ambiguous -Message "The type of a group $access could not be established."
            }
            $instances = @($active | Where-Object { $_.Access -eq $access -and $_.Subject -eq $person.Subject })
            $modes = @($instances.Mode | Sort-Object -Unique)
            $mode = if ($modes.Count -eq 1) { $modes[0] } elseif ($modes.Count -gt 1) { 'Ambiguous' } else { 'Unknown' }
            $seen[$person.Subject] = $mode
            if ($mode -eq 'Ambiguous') {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right "group:$access" -Kind Ambiguous -ModeOnly -Message "Concurrent group $access assignments disagree on the mode."
            }
            $excluded = $outsideReason -and $access -eq 'member'
            $target.Add([pscustomobject]@{
                Subject = $person.Subject
                SubjectType = $person.SubjectType
                Account = $person.Account
                State = 'Active'
                Mode = $mode
                # This endpoint reports a relationship schedule, without
                # reading its creation reference. Keep the two facts distinct.
                Pim = if ($excluded) { 'Outside' } elseif ($instances.Count) { 'Scheduled' } else { 'Unknown' }
                Evidence = if ($excluded) { $outsideReason } else { '' }
                Via = $GroupId.ToString()
                Key = "$GroupId/$access/$($person.Subject)"
            })
        }

        # A schedule never creates a current membership or ownership on its own.
        foreach ($candidate in $active) {
            if ($readComplete -and $candidate.Access -eq $access -and -not $seen.ContainsKey($candidate.Subject)) {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right "group:$access" -Kind Ambiguous -Message "A current $access schedule could not be confirmed against the group's relationships."
            }
        }
        foreach ($candidate in $eligible) {
            if ($candidate.Access -ne $access -or $seen[$candidate.Subject] -in 'Activated', 'Excluded' -or
                $candidate.Row.principal.'@odata.type' -in '#microsoft.graph.device', '#microsoft.graph.orgContact') { continue }
            try {
                $person = Get-MtPrivrecGraphPrincipal -Id $candidate.Subject -Object $candidate.Row.principal
            } catch {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right "group:$access" -Kind Error -Message "A group $access eligibility has inconsistent principal data."
                continue
            }
            if ($person.SubjectType -eq 'Unknown') {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right "group:$access" -Kind Ambiguous -Message "The type of an eligible group $access is unavailable."
            }
            if ($person.SubjectType -eq 'Group' -and $person.Object.visibility -eq 'HiddenMembership') {
                $null = $HiddenGroupIds.Add($person.Subject)
            }
            $target.Add([pscustomobject]@{
                Subject = $person.Subject
                SubjectType = $person.SubjectType
                Account = $person.Account
                State = 'Eligible'
                Mode = 'Eligible'
                Pim = 'Managed'
                Evidence = ''
                Via = $GroupId.ToString()
                Key = "$GroupId/$access/eligible/$($candidate.Row.id)"
            })
        }
    }

    # Role-assignable groups prohibit active nesting. PIM can still make a
    # group eligible and its members can then activate their own membership.
    foreach ($entry in $members.ToArray()) {
        if ($entry.SubjectType -ne 'Group') { continue }
        if (!$HiddenGroupIds.Contains($entry.Subject)) {
            if (($RoleAssignable -and $entry.State -ne 'Eligible') -or $entry.Subject -eq $GroupId -or
                $entry.Subject -in $Ancestors -or $Ancestors.Count -ge 20) {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right 'group:member' -Kind Ambiguous -Message 'The nested group route could not be verified.'
                continue
            }
            $nested = Get-MtPrivrecGraphGroup -GroupId $entry.Subject -At $At -Ancestors ($Ancestors + $GroupId.ToString()) -HiddenGroupIds $HiddenGroupIds
        }
        if ($HiddenGroupIds.Contains($entry.Subject)) {
            $null = $members.Remove($entry)
            Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right 'group:member' -Kind Excluded -Message 'A nested group with hidden membership was left out. Its members also get this right and were not compared with the mandates.'
            continue
        }
        foreach ($problem in $nested.Problems) {
            Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Right 'group:member' -SubjectType $problem.SubjectType -Kind $problem.Kind -ModeOnly:$problem.ModeOnly -Message $problem.Message
        }
        foreach ($child in $nested.Members) {
            $state = if ($entry.State -eq 'Eligible' -or $child.State -eq 'Eligible') { 'Eligible' } else { 'Active' }
            # A nested activation is not evidence that the first link was activated.
            $members.Add([pscustomobject]@{
                Subject = $child.Subject
                SubjectType = $child.SubjectType
                Account = $child.Account
                State = $state
                Mode = if ($state -eq 'Eligible') { 'Eligible' } else { 'Unknown' }
                Pim = if ('Scheduled' -in ($entry.Pim, $child.Pim)) { 'Scheduled' } else { 'Unknown' }
                Evidence = if ($entry.State -eq 'Eligible') { 'Eligible through a nested group.' } else { '' }
                NestedVia = $entry.Subject
                Via = $GroupId.ToString()
                Key = "$($entry.Key)/$($child.Key)"
            })
        }
    }
    Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Excluded -SubjectType ServicePrincipal -Message 'Graph v1.0 does not return service principals that are members or owners of a group. Check them separately.'
    [pscustomobject]@{ Members = $members.ToArray(); Owners = $owners.ToArray(); Problems = $inventory.Problems.ToArray() }
}
