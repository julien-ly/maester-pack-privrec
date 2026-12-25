function Test-MtPrivrecMandate {
    <#
    .SYNOPSIS
    Checks one observed path against a validated reference at the audit time.

    .DESCRIPTION
    A coverage record establishes completeness. Only the mandates can authorize
    the path. Check alternatives before drawing a conclusion from a missing match.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Reference,

        [Parameter(Mandatory)]
        [object] $Path
    )

    if ($Path.State -eq 'Controller') {
        return [pscustomobject]@{ Verdict = 'Skipped'; Reason = 'Indirect control does not establish a role assignment to this subject.' }
    }
    if (-not $Reference.HasMandates) {
        return [pscustomobject]@{ Verdict = 'Skipped'; Reason = 'No approved mandates were supplied.' }
    }
    if (-not $Path.Subject -or -not $Path.Right -or -not $Path.Scope) {
        return [pscustomobject]@{ Verdict = 'Skipped'; Reason = 'The subject, right or original scope could not be established.' }
    }
    $complete = $false
    $empty = $false
    foreach ($slice in $Reference.Coverage) {
        if ($slice.Family -ne $Path.Family -or ($slice.Right -and $slice.Right -ne $Path.Right) -or
            ($slice.SubjectType -and $slice.SubjectType -ne $Path.SubjectType)) { continue }
        $relation = Get-MtPrivrecMandateScope -Origin $Path.Scope -Scope $slice.Scope
        if ($relation -eq 'Exact' -or ($relation -eq 'Below' -and $slice.Descendants)) {
            $complete = $true
            if ($slice.Empty) { $empty = $true }
        }
    }

    $right = if ($Path.RoleName) { $Path.RoleName } else { $Path.Right }
    $origin = $Path.Scope
    $approved = $null
    $unknownMode = $false
    $ambiguousMode = $false
    $unknownScope = $false
    $approvedModes = [Collections.Generic.List[string]]::new()
    $observedModes = [Collections.Generic.List[string]]::new()
    $differentGroup = $false
    $outsidePeriod = $false
    $excluded = $null
    $candidates = $Reference.Index["$($Path.Subject)/$($Path.Right)"]
    foreach ($mandate in $candidates) {
        $relation = Get-MtPrivrecMandateScope -Origin $origin -Scope $mandate.Scope
        if ($relation -eq 'Other' -or ($relation -eq 'Unknown' -and -not $mandate.Descendants)) { continue }
        $inScope = $relation -eq 'Exact' -or ($relation -eq 'Below' -and $mandate.Descendants)
        if (($mandate.From -and $Reference.At -lt $mandate.From) -or
            ($mandate.Until -and $Reference.At -ge $mandate.Until)) {
            if ($inScope) { $outsidePeriod = $true }
            continue
        }
        if ($inScope -and $empty) {
            throw 'An approved mandate contradicts an Empty coverage record for this subject, right and scope.'
        }

        # A beneficiary can activate membership in the group that holds the role.
        # For a relationship in its own right, check that relationship's mode.
        $required = $mandate.Mode
        $observed = $Path.Mode
        if ($required -eq 'Eligible' -and $Path.State -eq 'Eligible') {
            # Only the group link may be eligible even when its role is permanent.
            $observed = 'Eligible'
        } elseif ($required -match '^(Member|Owner)Activated:(.+)$') {
            $required = 'Activated'
            if ($Path.Family -ne '1004') {
                $observed = if ($Path.Via -eq $Matches[2]) { $Path.ViaMode } else { 'DifferentPath' }
            }
        }
        if ($required -and $required -ne $observed) {
            if ($relation -eq 'Unknown' -and (-not $observed -or $observed -in 'Unknown', 'Ambiguous')) {
                $unknownScope = $true
            } elseif ($inScope) {
                if (-not $observed -or $observed -eq 'Unknown') { $unknownMode = $true }
                elseif ($observed -eq 'Ambiguous') { $ambiguousMode = $true }
                else {
                    if ($mandate.Mode -notin $approvedModes) { $approvedModes.Add($mandate.Mode) }
                    if ($observed -eq 'DifferentPath') { $differentGroup = $true }
                    elseif ($observed -notin $observedModes) { $observedModes.Add($observed) }
                }
            }
            continue
        }
        if ($relation -eq 'Unknown') {
            $unknownScope = $true
        } elseif (-not $inScope) {
            $excluded = $mandate
        } elseif (-not $approved -or $mandate.Mode) {
            $approved = $mandate
        }
    }

    if ($approved) {
        $reason = if ($approved.Mode) { "Mandate matches, including mode $($approved.Mode)." }
        else { 'Subject, right and scope match. Mode not evaluated.' }
        if (-not $approved.From -and -not $approved.Until) { $reason += ' Applies to this snapshot only.' }
        if ($complete) { return [pscustomobject]@{ Verdict = 'Passed'; Reason = $reason } }
        return [pscustomobject]@{ Verdict = 'Skipped'; Reason = "$reason This path could not be matched to a coverage entry." }
    }
    if (-not $complete) {
        return [pscustomobject]@{ Verdict = 'Skipped'; Reason = 'This path could not be matched to a coverage entry.' }
    }
    if ($empty) {
        return [pscustomobject]@{ Verdict = 'Failed'; Reason = "The approved review allows no holders of $right at $origin." }
    }
    if ($unknownScope) {
        return [pscustomobject]@{ Verdict = 'Skipped'; Reason = 'The data does not show whether this scope sits under the approved management group.' }
    }
    if ($unknownMode) {
        return [pscustomobject]@{ Verdict = 'Skipped'; Reason = 'The mandate requires a mode, but the data needed to check it is missing.' }
    }
    if ($ambiguousMode) {
        return [pscustomobject]@{ Verdict = 'Investigate'; Reason = 'Conflicting evidence prevents a decision on the required mode.' }
    }
    $reason = if ($approvedModes.Count) {
        if (!$observedModes.Count) { $observedModes.Add($Path.Mode) }
        $explanation = "$right at $origin is approved, but only in mode $($approvedModes -join ', '). Observed mode: $($observedModes -join ', ')."
        if ($differentGroup) { $explanation += ' This path does not go through the approved group.' }
        $explanation
    } elseif ($outsidePeriod) {
        "The mandate for $right at $origin was outside its validity period at the audit time."
    } elseif ($excluded) {
        $rule = if ($excluded.DescendantsSpecified) { 'The mandate explicitly excludes descendant scopes.' }
        else { 'Descendant scopes are excluded by default.' }
        "$right was assigned directly at $origin. The mandate covers $($excluded.Scope) only. $rule Review the direct assignment or obtain approval for the narrower scope."
    } elseif ($candidates) {
        "This subject has mandates for $right, but none applies at the original scope $origin."
    } else {
        "No mandate authorizes this subject to hold $right at $origin."
    }
    [pscustomobject]@{ Verdict = 'Failed'; Reason = $reason }
}
