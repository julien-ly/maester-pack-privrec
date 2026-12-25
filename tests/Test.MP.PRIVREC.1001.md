Checks direct and group paths to privileged Entra roles, including eligible assignments.

See [EntraOps checks for standing privileges and custom roles](https://github.com/Cloud-Architekt/EntraOps-MaesterPack/tree/2fca42a01a3b81a8a61cf4a66afed22cc11102f7/tests) for policy findings. This check compares the actual subject, role and original directory scope with the approved reference.

The first count includes active permanent paths. Check the linked [parent schedule](https://learn.microsoft.com/graph/api/resources/unifiedroleassignmentschedule?view=graph-rest-1.0). A populated `createdUsing` indicates PIM. Explicit null suggests creation outside PIM for an assigned role. A null reference on an activation leaves the origin unknown. A missing reference field or unreadable parent leaves the origin unknown. Review excluded role row counts under **What Maester found**.

To check the origin of a recent permanent assignment, open the [Microsoft Entra audit logs](https://learn.microsoft.com/entra/identity/monitoring-health/howto-access-activity-logs) and look for **Add member to role outside of PIM (permanent)** under [RoleManagement](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities). Match the user or group, role and time. A missing event does not establish that PIM was used.

#### Remediation action

1. Check who the reference owner approved, for which right and at which original scope. Check any dates and activation conditions.
2. Review each unexpected path with the service owner. Request an amendment if the reference is incomplete, or have the owner remove an unauthorized assignment through the usual change process.
3. Run the test again with the updated independent export. Do not use the inventory itself as the approval.

#### Related links

- [Microsoft documentation for this inventory](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0)
- [EntraOps Maester Pack](https://github.com/Cloud-Architekt/EntraOps-MaesterPack)

<!--- Results --->
%TestResult%
