function Get-MtPrivrecDirectoryRoleInstance {
    <#
    .SYNOPSIS
    Builds the inventory before evaluating each scope, even without a reference.
    #>
    [CmdletBinding()]
    param()
    Get-MtPrivrecInstance -Family '1001'
}

function Test-MtPrivrecDirectoryRole {
    <#
    .SYNOPSIS
    Checks direct and group paths to privileged Entra roles, including eligible assignments.

    .DESCRIPTION
    Reports evidence per scope, right and subject type. Only a declared complete reference
    can establish a missing authorization. The inventory is available without a reference.
    #>
    [MaesterTest(
        Id = 'MP.PRIVREC.1001',
        Title = 'Microsoft Entra role assignments match approved mandates',
        Product = 'entra',
        Feature = 'roles',
        Area = 'privileged-access',
        ResourceType = 'User',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1098.003',
        Service = 'Graph',
        Permission = ('Graph:Scope:RoleManagement.Read.Directory', 'Graph:Scope:GroupMember.Read.All',
                      'Graph:Scope:PrivilegedAssignmentSchedule.Read.AzureADGroup', 'Graph:Scope:PrivilegedEligibilitySchedule.Read.AzureADGroup'),
        InstanceSource = 'Get-MtPrivrecDirectoryRoleInstance',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Inventory and approval evidence for this scope.
        $Instance
    )
    Write-MtPrivrecResult -Data $Instance.Data
}
