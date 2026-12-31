function Format-MtPrivrecCell {
    <#
    .SYNOPSIS
    Keeps directory values inside a single Markdown table cell.
    #>
    [CmdletBinding()]
    param([string] $Text)
    ($Text -replace '[\r\n\t]+', ' ').Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('|', '&#124;').Replace('[', '&#91;').Replace(']', '&#93;').Replace('`', '&#96;').Replace('%TestResult%', '%TestResult&#37;')
}

function Get-MtPrivrecResult {
    <#
    .SYNOPSIS
    Reconciles a single slice and composes its inventory in the native report.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Data)

    $active = 0
    $permanent = 0
    $managed = 0
    $probable = 0
    $outside = 0
    $unknown = 0
    $eligible = 0
    $controllers = 0
    $names = @{}
    $outcomes = [System.Collections.Generic.List[string]]::new()
    $rows = [System.Collections.Generic.List[string]]::new()
    $reminders = [System.Collections.Generic.List[string]]::new()
    $limits = [System.Collections.Generic.List[string]]::new()
    $hasReference = $Data.Reference.HasMandates
    foreach ($path in $Data.Paths) {
        switch ($path.State) {
            'Active' {
                $active++
                # The beneficiary of a permanent group grant may have only
                # time-limited membership. Count the whole active path once.
                if ($path.Mode -eq 'Permanent' -and (!$path.Via -or $path.ViaMode -eq 'Permanent')) { $permanent++ }
                if ($path.Pim -eq 'Outside' -or $path.ViaPim -eq 'Outside') { $outside++ }
                elseif ($path.Pim -eq 'ProbableOutside' -or $path.ViaPim -eq 'ProbableOutside') { $probable++ }
                elseif ($path.Pim -eq 'Managed' -and (!$path.Via -or $path.ViaPim -eq 'Managed')) { $managed++ }
                else { $unknown++ }
            }
            'Eligible' { $eligible++ }
            'Controller' { $controllers++ }
        }
        if ($path.Subject -and !$names.ContainsKey($path.Subject)) {
            $type = switch ($path.SubjectType) {
                'User' { '#microsoft.graph.user' }
                'Group' { '#microsoft.graph.group' }
                'ServicePrincipal' { '#microsoft.graph.servicePrincipal' }
                default { '#microsoft.graph.directoryObject' }
            }
            $person = [ordered]@{ id = $path.Subject; displayName = $path.Account; '@odata.type' = $type }
            if ($path.SubjectType -eq 'User' -and $path.Account -match '^[^\s@]+@[^\s@]+$') {
                $person.userPrincipalName = $path.Account
            }
            $names[$path.Subject] = [pscustomobject]$person
        }
        if ($path.State -eq 'Controller') {
            $finding = 'Indirect control only. This path does not give this identity the role.'
        } elseif ($hasReference) {
            $decision = Test-MtPrivrecMandate -Reference $Data.Reference -Path $path
            $outcomes.Add($decision.Verdict)
            $finding = "$($decision.Verdict). $($decision.Reason)"
            if ($decision.Verdict -eq 'Failed' -and $decision.Reason -match 'descendant scopes') {
                $reminders.Add($decision.Reason)
            }
        } else {
            $finding = 'Inventory only. Mode not evaluated.'
        }
        $via = if ($path.Via) {
            $label = $path.Via
            if ($path.ViaMode) { $label += " (mode $($path.ViaMode))" }
            if ($path.ViaPim) { $label += " (PIM $($path.ViaPim))" }
            $label
        } else { 'Direct' }
        $cells = @($path.Account, $path.State, $path.RoleName, $path.Right, $path.Scope, $via, $path.Mode, $path.Pim, $path.Evidence, $finding)
        $rows.Add('| ' + (($cells | ForEach-Object { Format-MtPrivrecCell -Text $_ }) -join ' | ') + ' |')
    }
    $assessed = $outcomes.Count
    foreach ($problem in $Data.Problems) {
        $message = $problem.Message
        if ($problem.ExcludedRoleRows) { $message = "Excluded role rows: $($problem.ExcludedRoleRows). $message" }
        $limits.Add((Format-MtPrivrecCell -Text $message))
        if ($problem.Kind -eq 'Note' -or ($problem.OriginOnly -and $problem.Kind -eq 'Denied')) { continue }
        # A missing optional schedule does not change a proven, unconstrained right.
        if ($problem.ModeOnly -and $problem.Kind -ne 'Error' -and $assessed -gt 0 -and
            $outcomes -notcontains 'Skipped' -and $outcomes -notcontains 'Investigate') { continue }
        switch ($problem.Kind) {
            'Denied' { $outcomes.Add('Denied') }
            'Excluded' { $outcomes.Add('Skipped') }
            'Error' { $outcomes.Add('Error') }
            'Ambiguous' { $outcomes.Add('Investigate') }
        }
    }

    $noun = if ($active -eq 1) { 'path' } else { 'paths' }
    $permanentNoun = if ($permanent -eq 1) { 'path' } else { 'paths' }
    $counts = "$permanent active permanent $permanentNoun, $active active $noun in total."
    $origins = [System.Collections.Generic.List[string]]::new()
    if ($managed) { $origins.Add("PIM: $managed") }
    if ($outside) { $origins.Add("confirmed outside PIM: $outside") }
    if ($probable) { $origins.Add("probably outside PIM: $probable") }
    if ($unknown) { $origins.Add("unknown origin: $unknown") }
    if ($origins.Count) {
        $origins[0] = $origins[0].Substring(0, 1).ToUpperInvariant() + $origins[0].Substring(1)
        $counts += " $($origins -join ', ')."
    }
    if (!$rows.Count -and $outcomes -contains 'Denied') {
        $counts = '0 active permanent paths readable. Access denied. Totals are unknown.'
    }
    $invitation = 'See the inventory under "What Maester found" in this result. Add approved mandates to compare it with what was approved.'
    $reason = $null
    $notApplicable = $false
    if ($outcomes -contains 'Failed') {
        $verdict = 'Failed'
        $count = @($outcomes | Where-Object { $_ -eq 'Failed' }).Count
        $summary = "$count path(s) go beyond the approved mandates. Review these assignments, or get them approved at their original scope."
        foreach ($message in ($reminders | Sort-Object -Unique)) { $summary += ' ' + (Format-MtPrivrecCell -Text $message) }
    } elseif ($outcomes -contains 'Error') {
        $verdict = 'Error'
        $summary = 'The inventory is incomplete. The coverage notes below show what could not be read. Check how the service responded.'
    } elseif (!$hasReference) {
        $verdict = 'Skipped'
        $summary = "$counts $invitation"
        if ($rows.Count -and $outcomes -contains 'Denied') { $summary += ' Access was denied. Counts reflect only readable paths.' }
        $reason = $summary
    } elseif ($outcomes -contains 'Denied') {
        $verdict = 'Skipped'
        $summary = 'Access was denied to data this check needs. See the coverage notes.'
        $reason = $summary
    } elseif ($outcomes -contains 'Investigate') {
        $verdict = 'Investigate'
        $summary = 'The evidence is incomplete or contradictory, so there is no verdict. See the coverage notes below.'
    } elseif (!$assessed -and $outcomes -notcontains 'Skipped') {
        $verdict = 'Skipped'
        $notApplicable = $true
        $summary = 'No assignment was observed in this scope. Check that this run read it.'
    } elseif ($outcomes -contains 'Skipped') {
        $verdict = 'Skipped'
        $summary = 'The mandates, the declared coverage or the collected data do not cover every path. Check the inventory before you conclude.'
        $reason = $summary
    } else {
        $verdict = 'Passed'
        $summary = 'Well done. Every evaluated path matches an approved mandate in this scope.'
    }

    $detail = [System.Collections.Generic.List[string]]::new()
    $detail.Add($summary)
    if ($rows.Count -or $notApplicable) {
        if (!$summary.StartsWith($counts)) { $detail.Add($counts) }
        $detail.Add("These counts cover active paths only. Eligible paths: $eligible. Indirect controllers: $controllers.")
        if ($probable) {
            if ($Data.Scope -like 'azure:*') {
                $detail.Add('ProbableOutside means the assignment may have been created outside PIM. The Evidence column shows what each linked parent schedule says about the request. Confirm the origin before you call it a bypass.')
            } else {
                $detail.Add('ProbableOutside means the matched parent schedule has a null creation reference. Confirm the origin before you call it a bypass.')
            }
        }
        if ($unknown) { $detail.Add('Unknown origin means the data does not show how the access was created.') }
        if ($outside) { $detail.Add('A path counts as confirmed outside PIM when at least one of its links is proven to be outside PIM. Check Via for the membership and PIM for the assigned right.') }
    }
    if ($rows.Count) {
        $header = '| Account | State | Right | Right ID | Original scope | Via | Mode | PIM | Evidence | Reconciliation |'
        $line = '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |'
        $detail.Add((@($header, $line) + $rows.ToArray()) -join "`n")
    }
    if ($limits.Count) { $detail.Add("#### Coverage notes`n`n- " + (($limits | Sort-Object -Unique) -join "`n- ")) }
    [pscustomobject]@{
        Verdict = $verdict
        Result = $detail -join "`n`n"
        Reason = $reason
        NotApplicable = $notApplicable
        Objects = @($names.Values)
    }
}

function Write-MtPrivrecResult {
    <#
    .SYNOPSIS
    Registers accounts and the complete table together, including for skipped results.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] $Data)

    $result = Get-MtPrivrecResult -Data $Data
    $detail = @{ Result = $result.Result }
    if ($result.Objects.Count) {
        $detail.GraphObjects = $result.Objects
        $types = @($result.Objects.'@odata.type' | Sort-Object -Unique)
        if ($types.Count -eq 1 -and $types[0] -eq '#microsoft.graph.user') { $detail.GraphObjectType = 'Users' }
        if ($types.Count -eq 1 -and $types[0] -eq '#microsoft.graph.group') { $detail.GraphObjectType = 'Groups' }
    }
    switch ($result.Verdict) {
        'Skipped' {
            if ($result.NotApplicable) { Add-MtTestResultDetail @detail -SkippedBecause NotApplicable }
            else { Add-MtTestResultDetail @detail -SkippedBecause Custom -SkippedCustomReason $result.Reason }
            return $null
        }
        'Error' { Add-MtTestResultDetail @detail -SkippedBecause Error; return $null }
        'Investigate' { Add-MtTestResultDetail @detail -Investigate; return $null }
        default { Add-MtTestResultDetail @detail; return $result.Verdict -eq 'Passed' }
    }
}
