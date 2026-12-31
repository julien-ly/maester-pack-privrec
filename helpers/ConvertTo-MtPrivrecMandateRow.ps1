function ConvertTo-MtPrivrecMandateRow {
    <#
    .SYNOPSIS
    Validates one approval or coverage record before any absence can count as a finding.

    .DESCRIPTION
    Both CSV rows and settings objects use the same schema. Diagnostics identify the
    field and row without copying accounts or the contents of a settings record.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Row,

        [Parameter(Mandatory)]
        [int] $Number,

        [switch] $Coverage
    )

    if ($Coverage) {
        $label = "Coverage row $Number"
        $columns = 'Family', 'Scope', 'Right', 'SubjectType', 'Descendants', 'Empty'
    } else {
        $label = "Mandates row $Number"
        $columns = 'Subject', 'Right', 'Scope', 'Mode', 'From', 'Until', 'Descendants'
    }

    if ($Row -is [System.Collections.IDictionary]) {
        $keys = $Row.psbase.Keys
    } elseif ($Row -is [pscustomobject]) {
        $keys = $Row.PSObject.Properties.Name
    } else {
        throw "$label must be an object."
    }
    $fields = @{}
    foreach ($key in $keys) {
        if ($key -isnot [string] -or $key -notin $columns -or $fields.ContainsKey($key)) {
            throw "$label has an unrecognized or duplicate column. Check the column names."
        }
        $value = $Row.$key
        if ($value -is [string]) {
            $value = $value.Trim()
        } elseif ($null -ne $value) {
            if ($key -in 'Descendants', 'Empty' -and $value -is [bool]) {
                $value = $value.ToString()
            } elseif ($key -in 'From', 'Until' -and ($value -is [datetimeoffset] -or $value -is [datetime])) {
                $value = $value.ToString('o', [cultureinfo]::InvariantCulture)
            } elseif ($key -eq 'Subject' -and $value -is [guid]) {
                $value = $value.ToString()
            } else {
                throw "$label requires a text value for $key."
            }
        }
        $fields[$key] = [string]$value
    }
    foreach ($key in 'Descendants', 'Empty') {
        if ($fields[$key] -and $fields[$key] -notin 'true', 'false') {
            throw "$label requires true or false for $key."
        }
    }

    $id = '(?!00000000-0000-0000-0000-000000000000)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
    $right = [string]$fields['Right']
    $scope = ([string]$fields['Scope']).TrimEnd('/')
    if ($fields['Scope'] -in 'entra:/', 'azure:/') { $scope = $fields['Scope'] }
    $family = [string]$fields['Family']
    if ($Coverage) {
        if ($family -notin '1001', '1004', '1005') { throw "$label requires Family 1001, 1004 or 1005." }
        if ($fields['SubjectType'] -and $fields['SubjectType'] -notin 'User', 'Group', 'ServicePrincipal', 'Unknown') {
            throw "$label has an invalid SubjectType."
        }
    } else {
        if ($fields['Subject'] -notmatch "^$id$") { throw "$label needs an object ID (GUID) in Subject, not a name or a UPN." }
        if (-not $right) { throw "$label requires a Right." }
    }

    if ($right) {
        $system = switch -Regex ($right) {
            "^entra:$id$"           { '1001' }
            '^group:(member|owner)$' { '1004' }
            "^azure:$id$"           { '1005' }
            default                 { throw "$label has an invalid Right. Use entra:<guid>, azure:<guid>, group:member or group:owner." }
        }
        if ($Coverage -and $system -ne $family) { throw "$label has a Right outside its Family." }
        $family = $system
    }
    $descendants = $fields['Descendants'] -eq 'true'
    $validScope = switch ($family) {
        '1001' { $scope -match "^entra:/(?:(?:administrativeUnits/)?$id)?$" }
        '1004' { $scope -match "^group:$id$" }
        '1005' {
            # A resource ID consists of provider namespaces and type/name pairs.
            $segment = '[^/?#*\\\x00-\x1f]+'
            $resource = "(?:/providers/$segment(?:/$segment/$segment)+)?"
            $scope -eq 'azure:/' -or
                $scope -match "^azure:/providers/Microsoft\.Management/managementGroups/$segment$" -or
                $scope -match "^azure:/subscriptions/$id(?:/resourceGroups/$segment)?$resource$"
        }
    }
    if (-not $validScope -or $scope -match '/\.{1,2}(/|$)' -or $fields['Scope'] -match '//') {
        throw "$label requires a valid Scope in the same system as the right."
    }
    if ($family -eq '1004' -and $descendants) { throw "$label cannot include descendants of a group relationship." }

    if ($Coverage) {
        return [pscustomobject]@{
            Family      = $family
            Right       = $right
            Scope       = $scope
            SubjectType = [string]$fields['SubjectType']
            Descendants = $descendants
            Empty       = $fields['Empty'] -eq 'true'
        }
    }

    $mode = [string]$fields['Mode']
    if ($mode -and $mode -notin 'Permanent', 'TimeBound', 'Eligible', 'Activated') {
        if ($mode -notmatch "^(Member|Owner)Activated:($id)$") { throw "$label has an invalid Mode." }
        if ($family -eq '1004' -and ($right -ne "group:$($Matches[1])" -or $scope -ne "group:$($Matches[2])")) {
            throw "$label requires a Mode for the same relationship and group."
        }
        if ($family -ne '1004' -and $Matches[1] -eq 'Owner') {
            throw "$label cannot use group ownership as evidence of a role assignment."
        }
    }
    foreach ($key in 'From', 'Until') {
        if (-not $fields[$key]) {
            $fields[$key] = $null
            continue
        }
        $date = [datetimeoffset]::MinValue
        if ($fields[$key] -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?(Z|[+-]\d{2}:\d{2})$' -or
            -not [datetimeoffset]::TryParse($fields[$key], [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$date)) {
            throw "$label needs seconds and a time zone in $key, for example 2026-12-31T23:59:59Z or 2026-12-31T23:59:59+01:00."
        }
        $fields[$key] = $date.ToUniversalTime()
    }
    if ($fields['From'] -and $fields['Until'] -and $fields['From'] -ge $fields['Until']) {
        throw "$label requires From to precede Until."
    }
    [pscustomobject]@{
        Subject              = $fields['Subject']
        Right                = $right
        Scope                = $scope
        Mode                 = $mode
        From                 = $fields['From']
        Until                = $fields['Until']
        Descendants          = $descendants
        DescendantsSpecified = [bool]$fields['Descendants']
    }
}
