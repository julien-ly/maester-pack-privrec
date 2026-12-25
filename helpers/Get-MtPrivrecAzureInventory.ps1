function Get-MtPrivrecAzureInventory {
    <#
    .SYNOPSIS
    Reads Azure grants at their original scope, then links current activations and eligibilities.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [datetimeoffset] $At,
        [string[]] $Scopes = @()
    )

    $inventory = Get-MtPrivrecEmptyInventory -Family '1005'
    $context = Get-AzContext -ErrorAction Stop
    $endpoint = [uri] $context.Environment.ResourceManagerUrl
    if (-not $context.Tenant.Id -or $endpoint.Scheme -ne 'https') {
        Add-MtPrivrecProblem -Inventory $inventory -Kind Denied -Message 'The Azure tenant or Resource Manager endpoint is unavailable.'
        return $inventory
    }
    $cache = @{ Graph = $false; Subjects = @{}; Groups = @{} }
    try {
        if (Test-MtConnection -Service Graph) {
            $cache.Graph = (Get-MgContext -ErrorAction Stop).TenantId -eq $context.Tenant.Id
        }
    } catch { $cache.Graph = $false }

    $targets = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($value in $Scopes) {
        try {
            $null = $targets.Add((Get-MtPrivrecAzureScope -Scope $value))
        } catch {
            Add-MtPrivrecProblem -Inventory $inventory -Kind Error -Message 'Invalid review scope. Use an Azure resource ID, a management group ID or /.'
        }
    }
    if ($Scopes.Count -eq 0) {
        foreach ($subscription in Get-MtPrivrecAzurePage -Inventory $inventory -Scope '/' -Collection subscriptions -Endpoint $endpoint) {
            if (-not $subscription.state -or -not $subscription.tenantId -or -not ($subscription.subscriptionId -as [guid])) {
                Add-MtPrivrecProblem -Inventory $inventory -Kind Error -Message 'Invalid ARM subscription record.'
            } elseif ($subscription.tenantId -ne $context.Tenant.Id -or $subscription.state -in 'Disabled','Deleted') {
                Add-MtPrivrecProblem -Inventory $inventory -Kind Note -Message 'Discovery left out disabled or deleted subscriptions and subscriptions in other tenants.'
            } else {
                $null = $targets.Add("/subscriptions/$([guid]$subscription.subscriptionId)")
            }
        }
        if ($targets.Count -eq 0 -and -not $inventory.Problems.Count) {
            Add-MtPrivrecProblem -Inventory $inventory -Kind Denied -Message 'No subscriptions were visible to the Azure reader.'
        }
    }
    $data = @{
        roleAssignments = @{}
        roleAssignmentSchedules = @{}
        roleAssignmentScheduleInstances = @{}
        roleEligibilityScheduleInstances = @{}
        roleDefinitions = @{}
        denyAssignments = @{}
    }
    $incomplete = @{}
    $blockedOmissions = @{}
    $scheduleViews = @{}
    $readers = @{}
    $denied = @{ roleAssignments = @{}; roleDefinitions = @{} }
    $parentGaps = @{}
    $completeScopes = @{}
    $childRoles = @{}
    $comparisons = [Collections.Generic.List[string]]::new()
    foreach ($target in ($targets | Sort-Object)) {
        $scope = "azure:$target"
        $parents = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $gaps = [Collections.Generic.List[object]]::new()
        $targetAssignments = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $targetLinks = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $originIssue = $null
        $assignmentsComplete = $true
        $targetStart = $inventory.Problems.Count
        $separateRoot = $Scopes.Count -gt 0 -and $target -like '/subscriptions/*'
        $note = if ($target -eq '/') { 'Direct root assignments only. PIM schedules and descendants were not queried at /.' }
                elseif ($target -like '/providers/Microsoft.Management/managementGroups/*') { 'Shows the assignments made at this management group and above. Subscriptions below it may be missing. Add each one as its own target.' }
                elseif ($separateRoot) { 'Includes the inherited and child assignments you can read. Assignments made at the Azure root are left out. Review / separately.' }
                else { 'Includes visible inherited and child assignments. Other branches and direct root coverage are not inferred.' }
        Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Note -Message $note
        foreach ($collection in ($data.Keys | Sort-Object)) {
            if ($target -eq '/' -and $collection -like '*Schedule*') { continue }
            $firstProblem = $inventory.Problems.Count
            # The unfiltered list covers visible child rows. Query the selected
            # scope and its ancestors explicitly as well. Deduplicate by ARM ID.
            $filters = if ($collection -eq 'roleDefinitions') { '' }
                       elseif ($target -eq '/') { 'atScope()' }
                       else { '', 'atScope()' }
            foreach ($filter in $filters) {
                $rows = Get-MtPrivrecAzurePage -Inventory $inventory -Scope $target -Collection $collection -Endpoint $endpoint -Filter $filter
                foreach ($row in $rows) {
                    try {
                        $index = $data[$collection]
                        # atScope() can project root grants at a subscription. Keep the
                        # direct root review independent, including schedules and denies.
                        if ($collection -ne 'roleDefinitions' -and $row.properties.scope) {
                            if ($separateRoot -and $row.properties.scope -eq '/') { continue }
                            if ($target -eq '/' -and $row.properties.scope -ne '/') { continue }
                            # ARM can return an inherited grant from a management
                            # group even though its ID is not a prefix of the target.
                            $rowScope = Get-MtPrivrecAzureScope -Scope $row.properties.scope
                            if ($rowScope -ne $target -and ($rowScope -like '/providers/Microsoft.Management/managementGroups/*' -or
                                $target.StartsWith($rowScope.TrimEnd('/') + '/', [StringComparison]::OrdinalIgnoreCase))) {
                                $null = $parents.Add($rowScope)
                            }
                        }
                        if ($collection -eq 'roleDefinitions') {
                            $id = ([guid] ($row.id -split '/')[-1]).ToString()
                            $index[$id] = $row
                        } elseif ($collection -eq 'denyAssignments') {
                            if (!$row.properties.scope) { throw 'Missing deny assignment scope.' }
                            $index[$row.id] = $rowScope
                        } else {
                            $view = $null
                            if ($collection -in 'roleAssignmentScheduleInstances', 'roleAssignmentSchedules') {
                                $key = Get-MtPrivrecAzureScheduleKey -Row $row -Collection $collection
                                $null = $targetLinks.Add($key)
                                Assert-MtPrivrecAzureView -Properties $row.properties -Key $key -Views $scheduleViews
                                $view = $scheduleViews[$key]
                            }
                            $record = Get-MtPrivrecAzureRecord -Row $row -Collection $collection -At $At -View $view
                            if ($null -eq $record) { continue }
                            # Store every source before deduplicating the two views.
                            if ($collection -ne 'roleAssignmentSchedules') {
                                if (!$readers.ContainsKey($record.Id)) { $readers[$record.Id] = @{} }
                                $readers[$record.Id][$target] = $true
                            }
                            if ($collection -in 'roleAssignments','roleEligibilityScheduleInstances' -and
                                $record.Scope.StartsWith("$target/", [StringComparison]::OrdinalIgnoreCase)) {
                                $childRoles[$record.Role] = $record.Scope
                            }
                            if ($record.InvalidParent) {
                                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Error -Message 'The current ARM instance has an invalid parent schedule reference.'
                            }
                            if ($collection -eq 'roleAssignments') { $null = $targetAssignments.Add($record.Id) }
                            if ($index.ContainsKey($record.Id)) {
                                $prior = $index[$record.Id]
                                if ($prior.Match -ne $record.Match -or $prior.Mode -ne $record.Mode -or
                                    $prior.Origin -ne $record.Origin -or $prior.Parent -ne $record.Parent -or
                                    $prior.Pim -ne $record.Pim -or ($collection -eq 'roleAssignmentSchedules' -and
                                    $prior.Properties.roleAssignmentScheduleRequestId -ne $record.Properties.roleAssignmentScheduleRequestId)) {
                                    $prior.Pim = 'Unknown'
                                    $prior.Parent = $null
                                    throw 'Inconsistent ARM rows.'
                                }
                                continue
                            }
                            $index[$record.Id] = $record
                        }
                    } catch {
                        Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Error -Message "Invalid or inconsistent ARM $collection record." -ModeOnly:($collection -eq 'roleAssignmentScheduleInstances')
                    }
                }
            }
            if ($collection -eq 'roleAssignmentScheduleInstances') {
                foreach ($id in $targetLinks) {
                    if ($scheduleViews[$id].Unresolved -and !$scheduleViews[$id].StatusChanged) {
                        Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Error -ModeOnly -Message 'The state of an ARM assignment instance could not be established.'
                    }
                }
            }
            # A partial page or a denied projection cannot establish origin, even
            # when the other filter returned a matching schedule.
            for ($i = $firstProblem; $i -lt $inventory.Problems.Count; $i++) {
                $issue = $inventory.Problems[$i]
                if ($issue.Kind -eq 'Note' -and $issue.OriginOnly) {
                    if (!$originIssue) { $originIssue = $issue }
                    continue
                }
                if ($issue.Kind -notin 'Error','Denied') { continue }
                if ($collection -eq 'roleAssignments') { $assignmentsComplete = $false }
                if ($issue.Kind -eq 'Denied' -and $denied.ContainsKey($collection)) {
                    $denied[$collection][$target] = $true
                }
                if ($collection -in 'roleAssignmentSchedules', 'roleAssignmentScheduleInstances') {
                    if ($issue.Kind -eq 'Error' -or !$originIssue -or $originIssue.Kind -eq 'Note' -or
                        ($originIssue.Kind -eq 'Denied' -and $originIssue.OriginOnly)) { $originIssue = $issue }
                } elseif (!$issue.ModeOnly -and !$issue.OriginOnly) {
                    $gaps.Add($issue)
                }
            }
        }
        # A complete read by another target can cover the same parent.
        # Defer these gaps until all targets have been read.
        if (!$gaps.Count) { $completeScopes[$target] = $true }
        foreach ($parentScope in $parents) {
            if (!$gaps.Count) { $completeScopes[$parentScope] = $true }
            else { $parentGaps[$parentScope] += $gaps.ToArray() }
        }
        if ($originIssue) {
            foreach ($id in $targetAssignments) {
                if (!$incomplete[$id] -or $incomplete[$id].Kind -ne 'Error') { $incomplete[$id] = $originIssue }
            }
        }
        # A failed target can supply a schedule for an assignment seen on
        # another target. Block each participating ID, including duplicates.
        for ($i = $targetStart; $i -lt $inventory.Problems.Count; $i++) {
            if ($inventory.Problems[$i].Kind -in 'Error','Denied') {
                foreach ($id in $targetAssignments) { $blockedOmissions[$id] = $true }
                foreach ($id in $targetLinks) { $blockedOmissions[$id] = $true }
                break
            }
        }
        if ($target -match '^/subscriptions/[^/]+$') {
            if (!$assignmentsComplete) {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Note -Message 'Resource Graph comparison skipped. The ARM assignment list for this subscription is incomplete.'
            } elseif ($Scopes.Count -gt 0) {
                Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -Kind Note -Message 'Resource Graph comparison skipped. Maester cannot restrict the query request to the selected subscription.'
            } else {
                $comparisons.Add($target)
            }
        }
    }

    foreach ($parentScope in $parentGaps.Keys) {
        if ($completeScopes[$parentScope]) { continue }
        foreach ($gap in $parentGaps[$parentScope]) {
            Add-MtPrivrecProblem -Inventory $inventory -Scope "azure:$parentScope" -ExactScope -Kind $gap.Kind -Message $gap.Message
        }
    }

    # A role assignable only below a target may be absent from its catalogue.
    # Use a validated child scope and canonical role ID, once per missing role.
    $definitionFailures = @{}
    foreach ($roleId in $childRoles.Keys) {
        if ($data.roleDefinitions.ContainsKey($roleId) -or (Get-MtPrivrecAzureRole -Id $roleId -KnownOnly)) { continue }
        $rolePath = "$($childRoles[$roleId])/providers/Microsoft.Authorization/roleDefinitions/$roleId".TrimStart('/')
        try {
            $definition = Invoke-MtAzureRequest -RelativeUri $rolePath -ApiVersion '2022-04-01' -Method GET -ErrorAction Stop
            if ($null -eq $definition -or $definition.error.code -in 'AuthorizationFailed','Forbidden','Unauthorized') {
                $definitionFailures[$roleId] = 'Denied'
            } elseif ($definition.error -or !$definition.properties -or $definition.id -isnot [string] -or
                ($definition.id -split '/')[-1] -ne $roleId) {
                $definitionFailures[$roleId] = 'Error'
            } else {
                $data.roleDefinitions[$roleId] = $definition
            }
        } catch {
            $definitionFailures[$roleId] = Get-MtPrivrecFailureKind -Exception $_.Exception
        }
    }

    # Use the same catalogue, including child definitions, for all three checks.
    foreach ($subscription in $comparisons) {
        Get-MtPrivrecAzureComparison -Inventory $inventory -Scope $subscription -Assignments $data.roleAssignments -Definitions $data.roleDefinitions -At $At
    }

    $active = $data.roleAssignments
    $eligible = $data.roleEligibilityScheduleInstances
    $byOrigin = @{}
    $byTuple = @{}
    $sources = @{}
    $activated = @{}
    foreach ($source in $eligible.Values) {
        foreach ($reference in $source.Id, $source.Properties.roleEligibilityScheduleId) {
            if ($reference) { $sources[($reference -split '/')[-1]] = $source }
        }
    }
    foreach ($instance in $data.roleAssignmentScheduleInstances.Values) {
        $origin = $instance.Origin
        if ($origin) {
            if (!$active.ContainsKey($origin) -and
                (Test-MtPrivrecAzureDenied -Readers $readers[$instance.Id] -Denied $denied.roleAssignments)) { continue }
            if (-not $active.ContainsKey($origin) -or $active[$origin].Match -ne $instance.Match) {
                $blockedOmissions[$origin] = $true
                # A mismatched instance can point to a selected grant of another role.
                foreach ($conflict in $instance, $active[$origin]) {
                    if (!$conflict -or (Test-MtPrivrecAzureRoleExcluded -Id $conflict.Role -Definitions $data.roleDefinitions)) { continue }
                    $type = if ($conflict.SubjectType -in 'User','ServicePrincipal') { $conflict.SubjectType }
                    Add-MtPrivrecProblem -Inventory $inventory -Scope "azure:$($conflict.Scope)" -ExactScope -Kind Error -Right "azure:$($conflict.Role)" -SubjectType $type -Message 'An active schedule and its original ARM assignment could not be reconciled.'
                }
                continue
            }
            $byOrigin[$origin] += @($instance)
        } else {
            $byTuple[$instance.Match] += @($instance)
        }
    }
    # Process active rows first. Only suppress a second projection of a
    # directly linked eligibility for the same right, subject and scope.
    $ordered = @($active.Values | Sort-Object Id) + @($eligible.Values | Sort-Object Id)
    foreach ($grant in $ordered) {
        if ($grant.Mode -eq 'Eligible' -and $activated.ContainsKey($grant.Id)) { continue }
        $gap = $null
        $evidence = 'ARM assignment.'
        if ($grant.Mode -eq 'Eligible') { $evidence = 'Current eligibility. No active grant is inferred.' }
        else {
            $gap = $incomplete[$grant.Id]
            $matchesForGrant = $byOrigin[$grant.Id]
            if (-not $matchesForGrant) { $matchesForGrant = $byTuple[$grant.Match] }
            if ($matchesForGrant.Count -gt 1) {
                $grant.Mode = 'Ambiguous'
                $evidence = 'Several current schedules match this assignment.'
            } elseif ($matchesForGrant.Count -eq 1) {
                $schedule = $matchesForGrant[0]
                $grant.Mode = $schedule.Mode
                $evidence = 'ARM assignment and current schedule.'
                $omitted = $false
                # Tuple-only matching may explain duration, never provenance.
                # Require both links and verify the holder, role and original scope.
                $statusChanged = $scheduleViews[$schedule.Id].StatusChanged -or
                    ($schedule.Parent -and $scheduleViews[$schedule.Parent].StatusChanged)
                if (!$gap -and !$statusChanged -and $schedule.Origin -eq $grant.Id -and $schedule.Parent) {
                    $parent = $data.roleAssignmentSchedules[$schedule.Parent]
                    if ($parent -and $parent.Subject -eq $grant.Subject -and $parent.Role -eq $grant.Role -and
                        $parent.Scope -eq $grant.Scope) {
                        $grant.Pim = if ($schedule.Mode -eq 'Activated' -and $parent.Pim -eq 'ProbableOutside') { 'Unknown' } else { $parent.Pim }
                        $ip = $schedule.Properties
                        $pp = $parent.Properties
                        if ($parent.OmittedRequest -and !$blockedOmissions[$grant.Id] -and
                            !$blockedOmissions[$schedule.Id] -and !$blockedOmissions[$parent.Id] -and
                            $schedule.Mode -eq 'Permanent' -and $ip.assignmentType -eq 'Assigned' -and
                            $ip.memberType -eq 'Direct' -and $null -eq $ip.endDateTime -and
                            ($null -eq $pp.assignmentType -or $pp.assignmentType -eq 'Assigned') -and
                            ($null -eq $pp.memberType -or $pp.memberType -eq 'Direct') -and
                            $null -eq $pp.endDateTime -and
                            ($null -eq $pp.status -or $pp.status -in 'Accepted','Granted','Provisioned','ScheduleCreated','PendingRevocation')) {
                            $grant.Pim = 'ProbableOutside'
                            $omitted = $true
                        }
                    }
                }
                $evidence += switch ($grant.Pim) {
                    'Managed' { ' The parent schedule references a PIM request.' }
                    'ProbableOutside' {
                        if ($omitted) { ' The linked parent has no PIM request reference (field omitted). This direct, permanent assignment may have been created outside PIM.' }
                        else { ' The parent schedule has an explicit null request reference. This suggests an assignment outside PIM.' }
                    }
                    default {
                        if ($statusChanged) { ' Schedule status differs between ARM views. The origin is unknown.' }
                        else { ' The origin of the assignment could not be established.' }
                    }
                }
                # Resolve linkage before selecting roles. PIM permits a narrower
                # role or scope on activation, even when its source is out of scope.
                $sourceId = $schedule.Properties.linkedRoleEligibilityScheduleInstanceId
                if (-not $sourceId) { $sourceId = $schedule.Properties.linkedRoleEligibilityScheduleId }
                if ($sourceId -and $grant.Mode -eq 'Activated') {
                    $source = $sources[($sourceId -split '/')[-1]]
                    if ($source -and $source.Subject -eq $grant.Subject) {
                        $evidence += " Linked eligibility for azure:$($source.Role) at $($source.Scope)."
                        if ($source.Match -eq $grant.Match) { $activated[$source.Id] = $true }
                    } else { $evidence += ' The source eligibility could not be resolved.' }
                }
            } else {
                $evidence = 'ARM assignment. No matching current schedule was established.'
            }
        }

        $scope = 'azure:' + $grant.Scope
        $name = $null
        try {
            $name = Get-MtPrivrecAzureRole -Id $grant.Role -Definition $data.roleDefinitions[$grant.Role]
        } catch {
            $failure = if ($definitionFailures.ContainsKey($grant.Role)) { $definitionFailures[$grant.Role] }
            elseif (!$data.roleDefinitions.ContainsKey($grant.Role) -and
                (Test-MtPrivrecAzureDenied -Readers $readers[$grant.Id] -Denied $denied.roleDefinitions)) { 'Denied' } else { 'Error' }
            $type = if ($grant.SubjectType -in 'User','ServicePrincipal') { $grant.SubjectType }
            Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -ExactScope -Kind $failure -Right "azure:$($grant.Role)" -SubjectType $type -Message 'An assigned role definition was unavailable or malformed.'
            continue
        }
        if (-not $name) { continue }
        if ($gap -and $gap.Scope -ne $scope) {
            Add-MtPrivrecProblem -Inventory $inventory -Scope $scope -ExactScope -Kind $gap.Kind -Message $gap.Message -ModeOnly:$gap.ModeOnly -OriginOnly:$gap.OriginOnly
        }
        if ($data.denyAssignments.Count) {
            $evidence += ' Deny assignments were found in the review. This row concerns entitlement, not unrestricted use.'
        }
        Get-MtPrivrecAzurePath -Inventory $inventory -Record $grant -RoleName $name -At $At -Cache $cache -Evidence $evidence
    }
    foreach ($group in ($data.denyAssignments.Values | Group-Object)) {
        Add-MtPrivrecProblem -Inventory $inventory -Scope "azure:$($group.Name)" -Kind Note -Message "$($group.Count) deny assignments found. Check who they apply to, their exceptions and their inheritance before you conclude what a holder can do."
    }
    return $inventory
}

function Test-MtPrivrecAzureDenied {
    <#
    .SYNOPSIS
    Checks whether every target that returned a row was denied its supporting collection.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([hashtable] $Readers, [hashtable] $Denied)

    foreach ($target in $Readers.Keys) {
        if (!$Denied.ContainsKey($target)) { return $false }
    }
    return ($Readers.Count -gt 0)
}

function Test-MtPrivrecAzureRoleExcluded {
    <#
    .SYNOPSIS
    Suppresses a discrepancy only when the role is known to be outside the selection.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Id, [Parameter(Mandatory)] [hashtable] $Definitions)

    try {
        $name = Get-MtPrivrecAzureRole -Id $Id -Definition $Definitions[$Id]
        return !$name
    } catch {
        # An unreadable or malformed definition is not proof of exclusion.
        return $false
    }
}

function Get-MtPrivrecAzureComparison {
    <#
    .SYNOPSIS
    Compares ARM IDs with the Resource Graph projection at or below one validated subscription.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] [string] $Scope,
        [Parameter(Mandatory)] [hashtable] $Assignments,
        [Parameter(Mandatory)] [hashtable] $Definitions,
        [Parameter(Mandatory)] [datetimeoffset] $At
    )

    $prefix = "$Scope/"
    $query = "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | where id startswith '$prefix' | project id | order by id asc"
    try {
        $rows = @(Invoke-MtAzureResourceGraphRequest -Query $query -ErrorAction Stop)
    } catch {
        Add-MtPrivrecProblem -Inventory $Inventory -Scope "azure:$Scope" -Kind Note -Message 'The supplementary Resource Graph comparison was unavailable. ARM remains the source of the inventory.'
        return
    }
    $arm = @($Assignments.Keys | Where-Object { $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
    $arg = @{}
    foreach ($row in $rows) {
        if (-not $row.id -or -not ([string] $row.id).StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            Add-MtPrivrecProblem -Inventory $Inventory -Scope "azure:$Scope" -Kind Error -Message 'Invalid Resource Graph assignment projection.'
            return
        }
        $arg[$row.id] = $true
    }
    # Resource Graph may still list a deleted grant. Only an explicit ARM
    # NotFound code can dismiss it. Never send an unchecked projection as a URL.
    $extra = 0
    foreach ($id in $arg.Keys) {
        if ($Assignments.ContainsKey($id)) { continue }
        try {
            if ($id -notmatch '^(.+)/providers/Microsoft\.Authorization/roleAssignments/[^/]+$') { throw 'Invalid assignment ID.' }
            $origin = Get-MtPrivrecAzureScope -Scope $Matches[1]
            $path = Get-MtPrivrecAzureLink -Value $id -Scope $origin -Collection roleAssignments
        } catch {
            Add-MtPrivrecProblem -Inventory $Inventory -Scope "azure:$Scope" -Kind Error -Message 'Invalid Resource Graph assignment projection.'
            continue
        }
        $extra++
        $live = $null
        $code = $null
        try {
            $live = Invoke-MtAzureRequest -RelativeUri $path.TrimStart('/') -ApiVersion '2022-04-01' -Method GET -ErrorAction Stop
            $code = $live.error.code
        } catch {
            if ($_.ErrorDetails.Message) {
                try { $code = (ConvertFrom-Json -InputObject $_.ErrorDetails.Message -ErrorAction Stop).error.code }
                catch { $code = $null }
            }
        }
        if ($code -is [string] -and $code -like '*NotFound') { continue }
        $gap = @{ Scope = "azure:$origin"; Kind = 'Ambiguous'; ExactScope = $true }
        if (!$live.error -and $live.id -eq $path -and $live.properties.scope -eq $origin) {
            # Apply the same validation as the list before trusting a point read.
            try {
                $record = Get-MtPrivrecAzureRecord -Row $live -Collection roleAssignments -At $At
            } catch {
                $record = $null
            }
            if ($record) {
                if (Test-MtPrivrecAzureRoleExcluded -Id $record.Role -Definitions $Definitions) { continue }
                $gap.Right = "azure:$($record.Role)"
                if ($record.SubjectType -in 'User','ServicePrincipal') { $gap.SubjectType = $record.SubjectType }
            }
        }
        Add-MtPrivrecProblem -Inventory $Inventory @gap -Message 'Resource Graph lists an assignment missing from the ARM list. ARM did not confirm its deletion.'
    }
    $missing = @($arm | Where-Object { -not $arg.ContainsKey($_) }).Count
    Add-MtPrivrecProblem -Inventory $Inventory -Scope "azure:$Scope" -Kind Note -Message "This subscription and everything below it: $($arm.Count) assignment IDs in ARM, $($arg.Count) in Resource Graph, $missing only in ARM, $extra only in Resource Graph."
}
