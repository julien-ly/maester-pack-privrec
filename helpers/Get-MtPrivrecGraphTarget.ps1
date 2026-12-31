function Get-MtPrivrecGraphTarget {
    <#
    .SYNOPSIS
    Reads an optional label for one directory object without directory-wide permissions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Inventory,
        [Parameter(Mandatory)] [guid] $Id
    )

    $target = [pscustomobject]@{
        Evidence = 'Limited to an object that was not found. It may have been deleted.'
        Collection = $null
        AppId = $null
        Audience = $null
        Unreadable = $false
    }
    $labels = [ordered]@{
        applications = 'app registration'
        servicePrincipals = 'enterprise application'
        groups = 'group'
    }
    foreach ($collection in $labels.Keys) {
        $fields = switch ($collection) {
            'applications' { 'id', 'displayName', 'appId', 'signInAudience' }
            'servicePrincipals' { 'id', 'displayName', 'appId' }
            'groups' { 'id', 'displayName', 'visibility', 'groupTypes' }
        }
        try {
            $row = Invoke-MtGraphRequest -Method GET -RelativeUri "$collection/$Id" -Select $fields -ErrorAction Stop
            if ($row -is [array] -or $row.id -ne $Id.ToString() -or $row.error -or $row.'@odata.nextLink') {
                throw 'Invalid directory object response.'
            }
        } catch {
            $status = @($_.Exception.Response.StatusCode, $_.Exception.StatusCode, $_.Exception.ResponseStatusCode) |
                Where-Object { $null -ne $_ } | Select-Object -First 1
            if ($status -in '404', 'NotFound' -or
                (!$status -and "$($_.ErrorDetails.Message) $($_.Exception.Message)" -match '\b(404|Request_ResourceNotFound)\b')) {
                continue
            }
            $target.Unreadable = $true
            $target.Evidence = 'Limited to one directory object.'
            Add-MtPrivrecProblem -Inventory $Inventory -Scope "entra:/$Id" -Kind Note -Message 'The directory object could not be read. Use the original scope ID to identify it.'
            break
        }

        $target.Evidence = 'Limited to one directory object.'
        if ($collection -eq 'groups') {
            $security = $row.groupTypes -is [Collections.IList] -and 'Unified' -notin $row.groupTypes
            if ($row.visibility -eq 'HiddenMembership' -or ($row.visibility -notin 'Private','Public' -and !$security)) { break }
        } elseif ($row.appId -as [guid] -and [guid]$row.appId -ne [guid]::Empty) {
            $target.AppId = ([guid]$row.appId).ToString()
            $target.Audience = $row.signInAudience
        }
        $target.Collection = $collection
        if ($row.displayName -is [string] -and ![string]::IsNullOrWhiteSpace($row.displayName)) {
            $target.Evidence = 'Limited to the {0} "{1}".' -f $labels[$collection], $row.displayName
        }
        break
    }
    return $target
}
