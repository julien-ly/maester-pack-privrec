function Get-MtPrivrecMandateSet {
    <#
    .SYNOPSIS
    Prepares a reference for all the paths in a snapshot.

    .DESCRIPTION
    Coverage records declare which parts of the review are complete. An empty
    source cannot justify an absence unless each slice explicitly approves it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]] $Mandates = @(),

        [AllowEmptyCollection()]
        [object[]] $Coverage = @(),

        [datetimeoffset] $At = [datetimeoffset]::UtcNow
    )

    $index = @{}
    $records = @(for ($i = 0; $i -lt $Mandates.Count; $i++) {
        $record = ConvertTo-MtPrivrecMandateRow -Row $Mandates[$i] -Number ($i + 1)
        $key = "$($record.Subject)/$($record.Right)"
        if (-not $index.ContainsKey($key)) { $index[$key] = [System.Collections.Generic.List[object]]::new() }
        $index[$key].Add($record)
        $record
    })
    $slices = @(for ($i = 0; $i -lt $Coverage.Count; $i++) {
        $slice = ConvertTo-MtPrivrecMandateRow -Row $Coverage[$i] -Number ($i + 1) -Coverage
        if (-not $records.Count -and -not $slice.Empty) {
            throw 'Coverage needs at least one approved mandate. Set Empty to true only where the reviewer approved that nobody holds the right.'
        }
        # With a type filter, the contradiction can only be established once
        # the inventory identifies the holder. Otherwise reject it immediately.
        if ($slice.Empty -and -not $slice.SubjectType) {
            foreach ($record in $records) {
                if ($slice.Right -and $slice.Right -ne $record.Right) { continue }
                if (($record.From -and $record.From -gt $At) -or ($record.Until -and $record.Until -le $At)) { continue }
                $relation = Get-MtPrivrecMandateScope -Origin $record.Scope -Scope $slice.Scope
                if ($relation -eq 'Exact' -or ($relation -eq 'Below' -and $slice.Descendants) -or
                    ($record.Descendants -and (Get-MtPrivrecMandateScope -Origin $slice.Scope -Scope $record.Scope) -eq 'Below')) {
                    throw "Coverage row $($i + 1) declares an Empty slice that includes an approved mandate."
                }
            }
        }
        $slice
    })
    [pscustomobject]@{
        At          = $At.ToUniversalTime()
        HasMandates = $records.Count -gt 0 -or $slices.Count -gt 0
        Mandates    = $records
        Coverage    = $slices
        Index       = $index
    }
}
