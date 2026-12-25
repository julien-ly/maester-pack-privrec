function Get-MtPrivrecGroupAccessInstance {
    <#
    .SYNOPSIS
    Builds the inventory before evaluating each scope, even without a reference.
    #>
    [CmdletBinding()]
    param()
    Get-MtPrivrecInstance -Family '1004'
}

function Test-MtPrivrecGroupAccess {
    <#
    .SYNOPSIS
    Checks members and owners separately for role-assignable groups on privileged Entra role paths.

    .DESCRIPTION
    Reports evidence per scope, right and subject type. Only a declared complete reference
    can establish a missing authorization. The inventory is available without a reference.
    #>
    [MaesterTest(
        Id = 'MP.PRIVREC.1004',
        Title = 'Membership and ownership of privileged groups match approved mandates',
        Product = 'entra',
        Feature = 'groups',
        Area = 'privileged-access',
        ResourceType = 'Group',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1098.003',
        Service = 'Graph',
        Permission = ('Graph:Scope:RoleManagement.Read.Directory', 'Graph:Scope:GroupMember.Read.All',
                      'Graph:Scope:PrivilegedAssignmentSchedule.Read.AzureADGroup', 'Graph:Scope:PrivilegedEligibilitySchedule.Read.AzureADGroup'),
        InstanceSource = 'Get-MtPrivrecGroupAccessInstance',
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
