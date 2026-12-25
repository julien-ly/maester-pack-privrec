function Get-MtPrivrecGraphCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] [string] $Uri,
        [string] $Filter,
        [string] $Expand,
        [string] $Scope = '*',
        [string] $Right,
        [string] $OptionalLabel,
        [switch] $ModeOnly,
        [switch] $OriginOnly,
        [ValidateSet('v1.0', 'beta')] [string] $ApiVersion = 'v1.0',
        [string] $Select
    )

    $pimCollection = $Uri -match '^(roleManagement/directory/role(AssignmentSchedules|(Assignment|Eligibility)ScheduleInstances)|identityGovernance/privilegedAccess/group/(assignment|eligibility)ScheduleInstances)$'
    $initial = @{}
    if ($Select) { $initial['$select'] = $Select }
    if ($Expand) { $initial['$expand'] = $Expand }
    if ($Filter) { $initial['$filter'] = $Filter }
    $query = $initial
    $rows = [Collections.Generic.List[object]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $origin = $null
    try {
        # Inspect the envelope before unwrapping it. Automatic item output cannot
        # distinguish a missing body from a valid empty collection. Every page
        # still goes through Maester's tenant-scoped session cache.
        do {
            $page = Invoke-MtGraphRequest -Method GET -RelativeUri $Uri -ApiVersion $ApiVersion -QueryParameters $query -DisablePaging -ErrorAction Stop
            if ($pimCollection -and ($page.error.code -eq 'AadPremiumLicenseRequired' -or
                $page.error.details.code -contains 'AadPremiumLicenseRequired' -or
                $page.error.message -match '\bAadPremiumLicenseRequired\b')) { throw 'AadPremiumLicenseRequired' }
            if ($null -eq $page -or $page -is [array] -or $page.error -or $page.value -isnot [Collections.IList]) {
                throw 'Expected a Graph collection.'
            }
            foreach ($row in $page.value) {
                if ($row.id -isnot [string] -or [string]::IsNullOrWhiteSpace($row.id) -or $row.error -or $row.'@odata.nextLink') {
                    throw 'Expected an individual Graph object with an identifier.'
                }
                $rows.Add($row)
            }
            $link = $page.'@odata.nextLink'
            if ($null -eq $link) { break }
            if (-not $origin) {
                $context = [uri]$page.'@odata.context'
                $clouds = 'graph.microsoft.com', 'graph.microsoft.us', 'dod-graph.microsoft.us', 'microsoftgraph.chinacloudapi.cn'
                if ($context.Scheme -ne 'https' -or -not $context.IsDefaultPort -or $context.UserInfo -or $context.Host -notin $clouds) {
                    throw 'Unknown Graph response origin.'
                }
                $origin = $context.GetLeftPart([UriPartial]::Authority)
            }
            $next = [uri]$link
            if ($link -isnot [string] -or $next.GetLeftPart([UriPartial]::Authority) -ne $origin -or
                $next.UserInfo -or $next.Fragment -or $next.AbsolutePath -ne "/$ApiVersion/$Uri" -or -not $next.Query) {
                throw 'Invalid Graph continuation.'
            }
            # Keep the original selection and endpoint. Paging may add parameters
            # such as $top, but must not change which objects or fields we read.
            $query = $initial.Clone()
            $cursor = $null
            foreach ($pair in $next.Query.TrimStart('?').Split('&')) {
                $key, $encoded = $pair -split '=', 2
                $name = [uri]::UnescapeDataString($key)
                $value = [uri]::UnescapeDataString(($encoded -replace '\+', ' '))
                if ($name -in '$skiptoken', '$skip') {
                    if ($cursor -or -not $value -or ($name -eq '$skip' -and $value -notmatch '^\d+$')) { throw 'Invalid paging token.' }
                    $cursor = $value
                    $query[$name] = $value
                } elseif ($initial.ContainsKey($name)) {
                    if ($initial[$name] -cne $value) { throw 'Changed selection on a subsequent page.' }
                } elseif (!$name -or $name.TrimStart('$') -in 'filter', 'select', 'expand', 'search', 'orderby', 'apply') {
                    throw 'Unexpected selection on a subsequent page.'
                } else {
                    $query[$name] = $value
                }
            }
            if (-not $cursor -or -not $seen.Add($cursor) -or $seen.Count -gt 10000) {
                throw 'Incomplete or repeated Graph continuation.'
            }
        } while ($true)
        $rows.ToArray()
    } catch {
        if ($pimCollection -and ($_.ErrorDetails.Message -match '\bAadPremiumLicenseRequired\b' -or
                $_.Exception.Message -match '\bAadPremiumLicenseRequired\b')) {
            Add-MtPrivrecProblem -Inventory $Inventory -Scope $Scope -Right $Right -Kind Note -Message 'PIM is not licensed in this tenant. There are no eligible paths to read, and the origin of active paths is unknown.'
        } elseif ($OptionalLabel) {
            Add-MtPrivrecProblem -Inventory $Inventory -Scope $Scope -Kind Note -Message "$OptionalLabel enrichment was incomplete. A local registration or permission may be unavailable."
        } else {
            $kind = Get-MtPrivrecFailureKind -Exception $_.Exception
            $message = if ($OriginOnly -and $kind -eq 'Denied') {
                'The parent schedules could not be read, so the origin of active paths is unknown. The verdict does not depend on it.'
            } else { "Could not read the complete Graph collection $Uri." }
            Add-MtPrivrecProblem -Inventory $Inventory -Scope $Scope -Right $Right -Kind $kind -ModeOnly:$ModeOnly -OriginOnly:$OriginOnly -Message $message
        }
    }
}
