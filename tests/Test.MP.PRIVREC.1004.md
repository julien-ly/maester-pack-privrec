Checks members and owners separately for role-assignable groups on privileged Entra role paths.

[EntraOps traces privileged group membership](https://github.com/Cloud-Architekt/EntraOps/blob/4cf2535664d5cd383f6ab8cfea05b1789685b6b5/EntraOps/Public/PrivilegedAccess/Get-EntraOpsPrivilegedTransitiveGroupMember.ps1#L116-L144). An approved member is not automatically an approved owner. Owner activation is evaluated on the ownership link only.

Review permanent membership and ownership separately under **What Maester found**. A group relationship instance supplies schedule evidence only. The excluded role row count applies only to this group. Membership and ownership are separate rights. A gap in the member list alone does not affect the owner result.

#### Remediation action

1. Check who the reference owner approved, for which right and at which original scope. Check any dates and activation conditions.
2. Review each unexpected path with the service owner. Request an amendment if the reference is incomplete, or have the owner remove an unauthorized assignment through the usual change process.
3. Run the test again with the updated independent export. Do not use the inventory itself as the approval.

#### Related links

- [Microsoft documentation for this inventory](https://learn.microsoft.com/graph/api/privilegedaccessgroup-list-assignmentscheduleinstances?view=graph-rest-1.0)
- [EntraOps Maester Pack](https://github.com/Cloud-Architekt/EntraOps-MaesterPack)

<!--- Results --->
%TestResult%
