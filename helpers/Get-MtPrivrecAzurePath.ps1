function Get-MtPrivrecAzurePath {
    <#
    .SYNOPSIS
    Adds a direct Azure grant and any distinct group paths without turning owners into members.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] $Record,
        [Parameter(Mandatory)] [string] $RoleName,
        [Parameter(Mandatory)] [datetimeoffset] $At,
        [Parameter(Mandatory)] [hashtable] $Cache,
        [string] $Evidence
    )

    $subject = $Record.Subject
    $scope = 'azure:' + $Record.Scope
    $foreign = $Record.Properties.principalType -eq 'ForeignGroup'
    if (!$foreign -and $Cache.Graph -and -not $Cache.Subjects.ContainsKey($subject)) {
        try {
            $Cache.Subjects[$subject] = Get-MtPrivrecGraphPrincipal -Id $subject -Type $Record.SubjectType
        } catch { $Cache.Subjects[$subject] = $null }
    }
    $account = if (!$foreign) { $Cache.Subjects[$subject].Account }
    $issueScope = @{ Inventory = $Inventory; Scope = $scope; Right = 'azure:' + $Record.Role; ExactScope = $true }
    $hiddenMessage = 'A group with hidden membership holds this right. Neither the group nor its members were compared with the mandates.'
    if (!$foreign -and $Record.SubjectType -eq 'Group' -and ($Cache.Subjects[$subject].Object.visibility -eq 'HiddenMembership' -or $Inventory.HiddenGroupIds.Contains($subject))) {
        $null = $Inventory.HiddenGroupIds.Add($subject)
        Add-MtPrivrecProblem @issueScope -Kind Excluded -Message $hiddenMessage
        return
    }
    if ($foreign) {
        Add-MtPrivrecProblem @issueScope -Kind Note -Message 'This group belongs to another tenant, usually a CSP partner. Its members cannot be read from this tenant.'
    } elseif (-not $account -or $account -eq $subject) {
        Add-MtPrivrecProblem -Inventory $Inventory -Scope $scope -Kind Note -Message 'One or more Azure principals are shown by object ID because Graph names were unavailable.'
    }
    $state = if ($Record.Mode -eq 'Eligible') { 'Eligible' } else { 'Active' }
    $pim = $Record.Pim
    if ($Record.Properties.condition) { $Evidence += ' Conditional assignment. The condition is not evaluated.' }
    $grant = @{
        Inventory = $Inventory
        Scope = $scope
        Right = 'azure:' + $Record.Role
        RoleName = $RoleName
        Mode = $Record.Mode
        Evidence = $Evidence.Trim()
    }
    Add-MtPrivrecPath @grant -Subject $subject -SubjectType $Record.SubjectType -Account $account -State $state -Pim $pim -Key $Record.Id
    if ($Record.SubjectType -eq 'Unknown') {
        $type = if ($Record.Properties.principalType) { $Record.Properties.principalType } else { 'not supplied' }
        Add-MtPrivrecProblem @issueScope -Kind Ambiguous -Message "Unrecognized ARM principal type ($type). Group membership coverage is unknown."
        return
    }
    if ($foreign -or $Record.SubjectType -ne 'Group') { return }
    if (-not $Cache.Graph) {
        Add-MtPrivrecProblem @issueScope -Kind Denied -Message 'Group beneficiaries were not read. A Graph session for the Azure tenant is required.'
        return
    }
    if (-not $Cache.Groups.ContainsKey($subject)) {
        try {
            $group = Get-MtPrivrecGraphGroup -GroupId $subject -At $At -HiddenGroupIds $Inventory.HiddenGroupIds -Metadata $Cache.Subjects[$subject].Object
            if ($null -eq $group -or $null -eq $group.Members) { throw 'Invalid group result.' }
            $Cache.Groups[$subject] = $group
        } catch {
            $kind = Get-MtPrivrecFailureKind -Exception $_.Exception
            Add-MtPrivrecProblem @issueScope -Kind $kind -Message 'The Azure role group could not be expanded.'
            return
        }
    }

    # The group metadata read may be the first response to reveal hidden membership.
    if ($Inventory.HiddenGroupIds.Contains($subject)) {
        Add-MtPrivrecProblem @issueScope -Kind Excluded -Message $hiddenMessage
        return
    }
    $group = $Cache.Groups[$subject]
    foreach ($issue in $group.Problems) {
        Add-MtPrivrecProblem @issueScope -Kind $issue.Kind -Message $issue.Message -ModeOnly:$issue.ModeOnly -SubjectType $issue.SubjectType
    }
    foreach ($member in $group.Members) {
        $pathState = if ($state -eq 'Eligible' -or $member.State -eq 'Eligible') { 'Eligible' } else { 'Active' }
        $grant.Evidence = "$Evidence $($member.Evidence)".Trim()
        Add-MtPrivrecPath @grant -Subject $member.Subject -SubjectType $member.SubjectType -Account $member.Account -State $pathState -Pim $pim -Via $subject -ViaMode $member.Mode -ViaPim $member.Pim -Key "$($Record.Id)|$($member.Key)"
    }
}
