function Get-MtPrivrecGraphPrincipal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [guid] $Id,
        [ValidateSet('Unknown', 'User', 'Group', 'ServicePrincipal')] [string] $Type = 'Unknown',
        [object] $Object
    )

    # Expanded directory objects can be limited to their type and id. Never infer
    # the type from a name, or request directory-wide read access for a label.
    if ($null -eq $Object -and $Type -ne 'Unknown') {
        $endpoint = @{ User = 'users'; Group = 'groups'; ServicePrincipal = 'servicePrincipals' }[$Type]
        $fields = switch ($Type) {
            'User'             { 'id', 'displayName', 'userPrincipalName' }
            'Group'            { 'id', 'displayName', 'isAssignableToRole', 'groupTypes', 'onPremisesSyncEnabled', 'visibility' }
            'ServicePrincipal' { 'id', 'displayName', 'appId' }
        }
        $Object = Invoke-MtGraphRequest -Method GET -RelativeUri "$endpoint/$Id" -Select $fields -ErrorAction Stop
        if ($null -eq $Object) { throw 'Directory lookup returned no object.' }
    }
    if ($null -ne $Object) {
        if ($Object -is [array] -or [string]$Object.id -ne $Id.ToString() -or $Object.error -or $Object.'@odata.nextLink') {
            throw 'Directory lookup returned an unexpected object.'
        }
        $observedType = switch ($Object.'@odata.type') {
            '#microsoft.graph.user'             { 'User' }
            '#microsoft.graph.group'            { 'Group' }
            '#microsoft.graph.servicePrincipal' { 'ServicePrincipal' }
            '#microsoft.graph.agentIdentity'    { 'ServicePrincipal' }
            '#microsoft.graph.agentIdentityBlueprintPrincipal' { 'ServicePrincipal' }
            '#microsoft.graph.agentUser'        { 'User' }
            default                             { 'Unknown' }
        }
        if ($Type -ne 'Unknown' -and $Object.'@odata.type' -and $observedType -ne $Type) {
            throw 'Directory principal type mismatch.'
        }
        if ($Type -eq 'Unknown') { $Type = $observedType }
    }

    $account = if ($Type -eq 'User' -and [string]::IsNullOrWhiteSpace($Object.userPrincipalName)) { $Id.ToString() }
               elseif ($Type -eq 'User') { $Object.userPrincipalName }
               elseif ($Object.displayName) { $Object.displayName }
               else { $Id.ToString() }
    [pscustomobject]@{
        Subject = $Id.ToString()
        SubjectType = $Type
        Account = [string]$account
        Object = $Object
    }
}
