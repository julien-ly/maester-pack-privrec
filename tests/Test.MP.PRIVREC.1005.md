Checks administrative Azure roles at their assignment scopes, including PIM activations and eligibilities.

[EntraOps analyzes Azure privilege and duration](https://github.com/Cloud-Architekt/EntraOps/blob/4cf2535664d5cd383f6ab8cfea05b1789685b6b5/EntraOps/Public/PrivilegedAccess/Get-EntraOpsPrivilegedAzureRoles.ps1#L233-L282). A valid activation at subscription level can still exceed a resource group mandate. Descendant scopes are excluded by default. Inherited access retains the assignment's original scope.

The first count includes active permanent paths. For a current assigned instance, an omitted or null end date indicates permanent access. On the [parent schedule](https://learn.microsoft.com/rest/api/authorization/role-assignment-schedules/list-for-scope?view=rest-authorization-2020-10-01), a populated `roleAssignmentScheduleRequestId` indicates a PIM request. Explicit null suggests creation outside PIM for an assigned role. A null reference on an activation leaves the origin unknown. An omitted field suggests creation outside PIM only for a direct, permanent assigned instance with both links verified, matching subject, role and scope, and complete, consistent reads. Check **What Maester found** for the exact evidence and coverage limits.

To check the origin of an assignment created in the last 90 days, open the [Azure activity log](https://learn.microsoft.com/azure/role-based-access-control/change-history-report) and look for **Create role assignment**. A direct write shows the person or application that made it.

The PIM service principal, MS-PIM, normally holds User Access Administrator on the subscriptions it manages, and PIM needs it. Add a mandate for it. Do not remove it because this test fails. See [Troubleshoot PIM](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-troubleshoot).

#### Remediation action

1. Check who the reference owner approved, for which right and at which original scope. Check any dates and activation conditions.
2. Review each unexpected path with the service owner. Request an amendment if the reference is incomplete, or have the owner remove an unauthorized assignment through the usual change process.
3. Run the test again with the updated independent export. Do not use the inventory itself as the approval.

#### Related links

- [Microsoft documentation for this inventory](https://learn.microsoft.com/azure/role-based-access-control/scope-overview)
- [EntraOps Maester Pack](https://github.com/Cloud-Architekt/EntraOps-MaesterPack)

<!--- Results --->
%TestResult%
