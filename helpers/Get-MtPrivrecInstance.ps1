function Get-MtPrivrecInstance {
    <#
    .SYNOPSIS
    Creates a row for each observed or declared scope. Empty and unreadable slices remain visible.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Family
    )

    $at = [DateTimeOffset]::UtcNow
    $rows = Get-MtSetting -Name 'PRIVREC.Mandates' -Default @()
    $csv = Get-MtSetting -Name 'PRIVREC.MandateCsv' -Default ''
    if ($csv) {
        if ($rows) { throw 'Supply either PRIVREC.MandateCsv or PRIVREC.Mandates.' }
        $rows = @(ConvertFrom-MtPrivrecMandateCsv -Text $csv)
    }
    $coverage = Get-MtSetting -Name 'PRIVREC.Coverage' -Default @()
    if ($null -eq $rows) { $rows = @() }
    if ($null -eq $coverage) { $coverage = @() }
    $reference = Get-MtPrivrecMandateSet -Mandates $rows -Coverage $coverage -At $at
    try {
        if ($Family -eq '1005') {
            $azure = Get-MtSetting -Name 'PRIVREC.AzureScopes' -Default @()
            $inventory = Get-MtPrivrecAzureInventory -At $at -Scopes @($azure)
        } else {
            $inventory = Get-MtPrivrecGraphInventory -Family $Family -At $at
        }
    } catch {
        $inventory = Get-MtPrivrecEmptyInventory -Family $Family
        $kind = Get-MtPrivrecFailureKind -Exception $_.Exception
        $message = if ($kind -eq 'Denied') { 'The service denied access to the inventory.' } else { 'The service request or response could not be processed.' }
        Add-MtPrivrecProblem -Inventory $inventory -Kind $kind -Message $message
    }
    if ($null -eq $inventory -or $null -eq $inventory.Paths) { throw 'No inventory was returned.' }
    Get-MtPrivrecSlice -Inventory $inventory -Reference $reference
}

function Get-MtPrivrecSlice {
    <#
    .SYNOPSIS
    Separates scopes, rights and subject types so one slice cannot clear another.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Inventory, [Parameter(Mandatory)] $Reference)

    $family = $Inventory.Family
    $buckets = @{}
    if ($Inventory.HiddenGroupIds.Count) {
        $count = $Inventory.HiddenGroupIds.Count
        $noun = if ($count -eq 1) { 'group' } else { 'groups' }
        Add-MtPrivrecProblem -Inventory $Inventory -Kind Note -Message "Test $family left out $count distinct $noun with hidden membership. Every result of this test shows the same count, and the real number can be higher."
    }
    foreach ($path in $Inventory.Paths) {
        if ($Inventory.HiddenGroupIds.Count -and ($Inventory.HiddenGroupIds.Contains($path.Subject) -or $Inventory.HiddenGroupIds.Contains($path.Via))) { continue }
        $key = "$($path.Scope)|$($path.Right)|$($path.SubjectType)"
        if (-not $buckets.ContainsKey($key)) {
            $buckets[$key] = [pscustomobject]@{
                Scope = $path.Scope
                Right = $path.Right
                Type = $path.SubjectType
                Name = $path.RoleName
                Paths = [System.Collections.Generic.List[object]]::new()
            }
        }
        $buckets[$key].Paths.Add($path)
    }
    foreach ($expected in $Reference.Coverage) {
        if ($expected.Family -ne $family) { continue }
        # A declared group can also be the hidden holder discovered at run time.
        # Keep the original reference for matching, never in the exported title.
        $sliceScope = $expected.Scope
        if ($family -eq '1004' -and $sliceScope -like 'group:*' -and
            $Inventory.HiddenGroupIds.Contains($sliceScope.Substring(6))) {
            $sliceScope = 'group:hidden'
        }
        $found = $false
        foreach ($bucket in $buckets.Values) {
            if ($bucket.Scope -eq $sliceScope -and (!$expected.Right -or $expected.Right -eq $bucket.Right) -and
                (!$expected.SubjectType -or $expected.SubjectType -eq $bucket.Type)) {
                $found = $true
                break
            }
        }
        if (!$found) {
            $key = "$sliceScope|$($expected.Right)|$($expected.SubjectType)"
            $buckets[$key] = [pscustomobject]@{
                Scope = $sliceScope
                Right = $expected.Right
                Type = $expected.SubjectType
                Name = $expected.Right
                Paths = @()
            }
        }
    }
    foreach ($problem in $Inventory.Problems) {
        if ($problem.Scope -eq '*') { continue }
        # The Graph v1.0 limitation qualifies existing slices only.
        if ($problem.Kind -eq 'Excluded' -and $problem.SubjectType -eq 'ServicePrincipal' -and !$problem.ExcludedRoleRows) { continue }
        $found = $false
        foreach ($bucket in $buckets.Values) {
            if ($bucket.Scope -ne $problem.Scope) { continue }
            if ($problem.Right -and $bucket.Right -and $problem.Right -ne $bucket.Right) { continue }
            if ($problem.SubjectType -and $bucket.Type -and $problem.SubjectType -ne $bucket.Type) { continue }
            $found = $true
            break
        }
        if (!$found) {
            $key = "$($problem.Scope)|$($problem.Right)|$($problem.SubjectType)"
            $buckets[$key] = [pscustomobject]@{
                Scope = $problem.Scope
                Right = $problem.Right
                Type = [string]$problem.SubjectType
                Name = $problem.Right
                Paths = @()
            }
        }
    }
    if (!$buckets.Count) { $buckets['*'] = [pscustomobject]@{ Scope = '*'; Paths = @() } }
    $familyName = @{ '1001' = 'Entra roles'; '1004' = 'Group access'; '1005' = 'Azure roles' }[$family]
    foreach ($key in ($buckets.Keys | Sort-Object)) {
        $bucket = $buckets[$key]
        $notes = @(foreach ($problem in $Inventory.Problems) {
            if ($problem.Right -and $bucket.Right -and $problem.Right -ne $bucket.Right) { continue }
            if ($problem.Scope -ne '*' -and $problem.Scope -ne $bucket.Scope) {
                if ($problem.ExactScope -or $family -ne '1005' -or $problem.Scope -notlike 'azure:/subscriptions/*' -or
                    (Get-MtPrivrecMandateScope -Origin $bucket.Scope -Scope $problem.Scope) -ne 'Below') { continue }
            }
            if ($problem.SubjectType -and $problem.SubjectType -ne $bucket.Type) {
                if ($problem.Kind -eq 'Excluded' -and $problem.SubjectType -eq 'ServicePrincipal' -and !$problem.ExcludedRoleRows) {
                    [pscustomobject]@{ Kind = 'Note'; Message = $problem.Message }
                }
                if ($bucket.Type -or ($problem.Kind -eq 'Excluded' -and !$problem.ExcludedRoleRows)) { continue }
            }
            $problem
        })
        # A stable suffix avoids collisions between scopes with identical last segments.
        $bytes = [Text.Encoding]::UTF8.GetBytes($key.ToLowerInvariant())
        $suffix = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).Substring(0, 24).ToLowerInvariant()
        $title = @($familyName, $bucket.Name, $bucket.Type, $bucket.Scope) | Where-Object { $_ -and $_ -ne '*' }
        [pscustomobject]@{
            Id = $suffix
            Title = $title -join ' / '
            Fields = @{ Scope = $bucket.Scope; Right = [string]$bucket.Right; SubjectType = [string]$bucket.Type }
            Data = [pscustomobject]@{
                Scope = $bucket.Scope
                Paths = @($bucket.Paths)
                Problems = $notes
                Reference = $Reference
            }
        }
    }
}
