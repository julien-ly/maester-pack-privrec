function Get-MtPrivrecAzureScope {
    <#
    .SYNOPSIS
    Checks a scope before using it as part of a relative Resource Manager path.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $Scope)

    if ($Scope -eq '/') { return '/' }
    $value = $Scope.TrimEnd('/') -replace '^/providers/Microsoft\.Subscription/subscriptions/', '/subscriptions/'
    if ($value -match '[\x00-\x1f\\?#%]|//|/(?:\.|\.\.)(?:/|$)') { throw 'Invalid Azure scope.' }
    if ($value -match '^/providers/Microsoft\.Management/managementGroups/[\w.()-]+$') { return $value }
    if ($value -match '^/subscriptions/([^/]+)(?:/resourceGroups/[^/]+)?(?:/providers/[^/]+(?:/[^/]+/[^/]+)+)?$' -and
        [guid]::TryParseExact($Matches[1], 'D', [ref]([guid]::Empty))) { return $value }
    throw 'Invalid Azure scope.'
}

function Get-MtPrivrecAzurePage {
    <#
    .SYNOPSIS
    Reads an ARM collection through Maester, retaining valid earlier rows on a later failure.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] [string] $Scope,
        [Parameter(Mandatory)] [string] $Collection,
        [Parameter(Mandatory)] [uri] $Endpoint,
        [string] $Filter
    )

    $path = $Scope.Trim('/') + '/providers/Microsoft.Authorization/' + $Collection
    $path = $path.TrimStart('/')
    $version = '2022-04-01'
    $reportScope = "azure:$Scope"
    if ($Collection -eq 'subscriptions') {
        $path = 'subscriptions'
        $version = '2022-12-01'
        $reportScope = '*'
    }
    $isPim = $Collection -like '*ScheduleInstances' -or $Collection -eq 'roleAssignmentSchedules'
    if ($isPim) { $version = '2020-10-01' }
    $query = $version
    $seen = [Collections.Generic.HashSet[string]]::new()
    $kind = 'Error'
    do {
        $problem = 'The response did not contain a valid collection.'
        try {
            $page = Invoke-MtAzureRequest -RelativeUri $path -ApiVersion $query -Filter $Filter -Method GET -ErrorAction Stop
        } catch {
            if ($isPim -and ($_.ErrorDetails.Message -match '\bAadPremiumLicenseRequired\b' -or
                $_.Exception.Message -match '\bAadPremiumLicenseRequired\b')) {
                $kind = 'Note'
                break
            }
            $kind = Get-MtPrivrecFailureKind -Exception $_.Exception
            $problem = 'The request failed.'
            break
        }
        if ($isPim -and ($page.error.code -eq 'AadPremiumLicenseRequired' -or
            $page.error.details.code -contains 'AadPremiumLicenseRequired' -or
            $page.error.message -match '\bAadPremiumLicenseRequired\b')) {
            $kind = 'Note'
            break
        }
        # The Maester 3.0 transport returns null for a denied ARM GET.
        if ($null -eq $page -or $page.error.code -in 'AuthorizationFailed', 'Forbidden', 'Unauthorized') {
            $kind = 'Denied'
            $problem = 'Access was denied or unavailable.'
            break
        }
        if ($page.error -or $page.value -isnot [array]) { break }
        foreach ($item in $page.value) {
            $namedParent = $Collection -eq 'roleAssignmentSchedules' -and $item.name
            if ($null -eq $item -or ($Collection -ne 'subscriptions' -and
                ((-not $item.id -and -not $namedParent) -or -not $item.properties))) {
                Add-MtPrivrecProblem -Inventory $Inventory -Scope $reportScope -Kind Error -Message "Invalid row in ARM $Collection."
            } else { $item }
        }
        if ($null -eq $page.nextLink -or ($page.nextLink -is [string] -and !$page.nextLink.Length)) { return }

        # Never pass a server-provided URL to a network client. Only replay the
        # query for this exact collection and ARM cloud. Maester appends ?api-version=.
        $problem = 'Invalid or repeated ARM continuation.'
        $link = $null
        if ($page.nextLink -isnot [string] -or
            -not [uri]::TryCreate($page.nextLink, [UriKind]::Absolute, [ref] $link) -or
            $link.Scheme -ne 'https' -or $link.Authority -ne $Endpoint.Authority -or $link.UserInfo -or $link.Fragment -or
            -not $seen.Add($link.Query)) { break }
        $nextPath = [uri]::UnescapeDataString($link.AbsolutePath) -replace '^/providers/Microsoft\.Subscription/subscriptions/', '/subscriptions/'
        if ($nextPath -ne "/$path") { break }
        $parts = $link.Query.TrimStart('?') -split '&'
        $versions = @($parts | Where-Object { $_ -match '^api-version=' })
        $extra = @($parts | Where-Object { $_ -notmatch '^api-version=' })
        if ($versions.Count -ne 1 -or $versions[0] -ne "api-version=$version" -or
            -not ($extra -match '^(\$|%24)?(skiptoken|continuationtoken|skip)=.+$') -or
            ($extra -notmatch '^(\$|%24)?(skiptoken|continuationtoken|skip|filter)=.+$')) { break }
        $Filter = ''
        $query = $version + '&' + ($extra -join '&')
    } while ($true)

    if ($kind -eq 'Note') {
        Add-MtPrivrecProblem -Inventory $Inventory -Scope $reportScope -Kind Note -OriginOnly -Message 'PIM is not licensed in this tenant. There are no eligible paths to read, and the origin of active paths is unknown.'
    } elseif ($kind -eq 'Denied' -and $Collection -eq 'roleAssignmentSchedules') {
        Add-MtPrivrecProblem -Inventory $Inventory -Scope $reportScope -Kind Denied -OriginOnly -Message 'The parent schedules could not be read, so the origin of active paths is unknown. The verdict does not depend on it.'
    } else {
        Add-MtPrivrecProblem -Inventory $Inventory -Scope $reportScope -Kind $kind -Message "ARM $Collection. $problem" -ModeOnly:($Collection -eq 'roleAssignmentScheduleInstances')
    }
}
