function Get-MtPrivrecAzureRoleInstance {
    <#
    .SYNOPSIS
    Builds the inventory before evaluating each scope, even without a reference.
    #>
    [CmdletBinding()]
    param()
    Get-MtPrivrecInstance -Family '1005'
}

function Test-MtPrivrecAzureRole {
    <#
    .SYNOPSIS
    Checks administrative Azure roles at their assignment scopes, including PIM activations and eligibilities.

    .DESCRIPTION
    Reports evidence per scope, right and subject type. Only a declared complete reference
    can establish a missing authorization. The inventory is available without a reference.
    #>
    [MaesterTest(
        Id = 'MP.PRIVREC.1005',
        Title = 'Azure role assignments match approved mandates at their original scope',
        Product = 'azure',
        Feature = 'access-management',
        Area = 'privileged-access',
        ResourceType = 'RoleAssignment',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1098.003',
        Service = 'Azure',
        Permission = 'Azure:Role:Reader',
        InstanceSource = 'Get-MtPrivrecAzureRoleInstance',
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
