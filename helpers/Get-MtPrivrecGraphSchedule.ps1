function Get-MtPrivrecGraphSchedule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] [datetimeoffset] $At,
        [string] $GroupId,
        [switch] $Eligibility
    )

    $request = @{ Inventory = $Inventory; ModeOnly = -not $Eligibility }
    $scope = '*'
    if ($GroupId) {
        $scope = "group:$GroupId"
        $request.Scope = $scope
        $request.Filter = "groupId eq '$GroupId'"
        $collection = if ($Eligibility) { 'eligibilityScheduleInstances' } else { 'assignmentScheduleInstances' }
        $request.Uri = "identityGovernance/privilegedAccess/group/$collection"
    } else {
        $collection = if ($Eligibility) { 'roleEligibilityScheduleInstances' } else { 'roleAssignmentScheduleInstances' }
        $request.Uri = "roleManagement/directory/$collection"
    }
    if ($Eligibility) { $request.Expand = 'principal' }
    foreach ($row in Get-MtPrivrecGraphCollection @request) {
        try {
            if (-not $row.principalId -or -not $row.PSObject.Properties['startDateTime'] -or -not $row.PSObject.Properties['endDateTime']) {
                throw 'Missing schedule fields.'
            }
            # Graph documents assigned instances with both timestamps explicitly null.
            $start = if ($null -ne $row.startDateTime) { [datetimeoffset]$row.startDateTime }
            $end = if ($null -ne $row.endDateTime) { [datetimeoffset]$row.endDateTime }
            if (-not $start -and ($end -or $Eligibility -or $row.assignmentType -ne 'Assigned')) { throw 'Invalid start.' }
            if ($end -and $end -le $start) { throw 'Invalid schedule interval.' }
            if (($start -and $At -lt $start) -or ($end -and $At -ge $end)) { continue }
            if ($GroupId -and ($row.groupId -ne $GroupId -or $row.accessId -notin 'member', 'owner')) {
                throw 'Unexpected group relationship.'
            }
            if (-not $GroupId -and ((!$row.directoryScopeId -and !$row.appScopeId) -or !$row.roleDefinitionId)) {
                throw 'Missing directory role or scope.'
            }
            if ($row.memberType -in 'Group', 'Inherited') {
                # The origin is evaluated separately. A projection must not become
                # another direct assignment to a person.
                Add-MtPrivrecProblem -Inventory $Inventory -Scope $scope -Kind Note -Message 'Indirect schedule projections are excluded from direct assignments.'
                continue
            }
            if ($row.memberType -ne 'Direct') { throw 'Unknown schedule source.' }
            $mode = if ($Eligibility) { 'Eligible' }
                    elseif ($row.assignmentType -eq 'Activated') { 'Activated' }
                    elseif ($row.assignmentType -ne 'Assigned') { throw 'Unexpected assignment type.' }
                    elseif ($end) { 'TimeBound' }
                    else { 'Permanent' }
            [pscustomobject]@{
                Row = $row
                Mode = $mode
                Subject = ([guid]$row.principalId).ToString()
                Access = [string]$row.accessId
            }
        } catch {
            Add-MtPrivrecProblem -Inventory $Inventory -Scope $scope -Kind Error -ModeOnly:(-not $Eligibility) -Message "An instance in $collection could not be validated."
        }
    }
}
