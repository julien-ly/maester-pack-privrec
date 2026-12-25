# Azure role assignments and eligibility

**MP.PRIVREC.1005** checks whether the organization approved each holder of an administrative Azure role at the scope where Azure granted it. For example, an approved Owner assignment on a resource group cannot justify an Owner activation on the subscription, even if the reviewer first saw it on a resource in that group.

[EntraOps already identifies Azure privileged roles and their duration](https://github.com/Cloud-Architekt/EntraOps/blob/4cf2535664d5cd383f6ab8cfea05b1789685b6b5/EntraOps/Public/PrivilegedAccess/Get-EntraOpsPrivilegedAzureRoles.ps1#L233-L282). PRIVREC compares each observed path with an independent authorization record. It can run alongside the [EntraOps Maester Pack](https://github.com/Cloud-Architekt/EntraOps-MaesterPack/tree/2fca42a01a3b81a8a61cf4a66afed22cc11102f7).

## Choose the review scope

With `PRIVREC.AzureScopes` omitted or set to an empty array, the test discovers visible subscriptions in the active Azure tenant. It excludes `Disabled` and `Deleted` subscriptions and subscriptions belonging to a different tenant. It includes `PastDue` and `Warned` subscriptions. An empty list of visible subscriptions leaves coverage unknown. An array with a null entry is invalid.

To limit discovery, supply raw [Azure Resource Manager (ARM) scope IDs](https://learn.microsoft.com/azure/role-based-access-control/scope-overview) in `PRIVREC.AzureScopes`. Explicit targets replace subscription discovery. Use targets from the same tenant.

| Target | Example format |
| --- | --- |
| Management group and above | `/providers/Microsoft.Management/managementGroups/{id}` |
| Subscription | `/subscriptions/{id}` |
| Resource group | `/subscriptions/{id}/resourceGroups/{name}` |
| Resource | `/subscriptions/{id}/resourceGroups/{name}/providers/{namespace}/{type}/{resource}` |
| Azure root | `/` |

**Management group.** This target shows the assignments made at this management group and above. Subscriptions below it may be missing. Add each one as its own target.

[Reader](https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/general#reader) grants control plane read access at its assigned scope and below. Reader on the tenant root management group covers that management hierarchy. It does not grant access above it at `/`. The test never elevates access.

At `/` the test requests direct role assignments, deny assignments and role definitions only. It skips PIM schedules, descendants and Resource Graph there. A User Access Administrator assignment at `/` can result from [Global Administrator elevation](https://learn.microsoft.com/azure/role-based-access-control/elevate-access-global-admin). The assignment alone cannot establish its origin.

## Azure requests and permissions

The test uses the Resource Manager endpoint from the active Azure context. Each scoped collection GET uses `{scope}/providers/Microsoft.Authorization/{collection}`. At the root the path starts with `/providers/`. The table lists the [Azure operations](https://learn.microsoft.com/azure/role-based-access-control/permissions/management-and-governance) for each read.

| GET path or scoped collection | API version | Required action |
| --- | --- | --- |
| [`/subscriptions`](https://learn.microsoft.com/rest/api/resources/subscriptions/list) for discovery | `2022-12-01` | `Microsoft.Resources/subscriptions/read` |
| [`roleAssignments`](https://learn.microsoft.com/rest/api/authorization/role-assignments/list-for-scope?view=rest-authorization-2022-04-01) | `2022-04-01` | `Microsoft.Authorization/roleAssignments/read` |
| [`roleDefinitions`](https://learn.microsoft.com/rest/api/authorization/role-definitions/list?view=rest-authorization-2022-04-01) | `2022-04-01` | `Microsoft.Authorization/roleDefinitions/read` |
| [`denyAssignments`](https://learn.microsoft.com/rest/api/authorization/deny-assignments/list-for-scope) | `2022-04-01` | `Microsoft.Authorization/denyAssignments/read` |
| [`roleAssignmentScheduleInstances`](https://learn.microsoft.com/rest/api/authorization/role-assignment-schedule-instances/list-for-scope?view=rest-authorization-2020-10-01) | `2020-10-01` | `Microsoft.Authorization/roleAssignmentScheduleInstances/read` |
| [`roleAssignmentSchedules`](https://learn.microsoft.com/rest/api/authorization/role-assignment-schedules/list-for-scope?view=rest-authorization-2020-10-01) | `2020-10-01` | `Microsoft.Authorization/roleAssignmentSchedules/read` |
| [`roleEligibilityScheduleInstances`](https://learn.microsoft.com/rest/api/authorization/role-eligibility-schedule-instances/list-for-scope?view=rest-authorization-2020-10-01) | `2020-10-01` | `Microsoft.Authorization/roleEligibilityScheduleInstances/read` |

Below `/`, the test combines unfiltered lists with `$filter=atScope()` to collect visible assignments at and above each target. For a subscription, resource group or resource, unfiltered lists can also return assignments below that target. A management group target does not establish coverage of its subscriptions. The test reads role definitions once per target without a filter. If an assignment or eligibility below the target references a missing definition outside the three selected built-in roles, it reads that definition once per role with `GET {childScope}/providers/Microsoft.Authorization/roleDefinitions/{roleGuid}?api-version=2022-04-01`. It follows ARM continuation links for the same endpoint, collection and API version. A failed page leaves earlier observations available and flags the gap. A failed or denied list of assignments, eligibilities, role definitions or deny assignments also affects inherited scopes seen from that target unless another target supplies complete evidence for the same scope. Overlapping targets can return the same assignment. The test counts each ARM ID once and keeps its original scope.

Explicit subscription targets skip Resource Graph. Maester 3.0.0 scopes the query results with a filter but does not bind the request body to a single subscription. It still uses a separate subscription metadata GET when probing the Azure connection. Root grants returned by ARM in an explicit subscription review are excluded. Review `/` separately.

For subscriptions found by automatic discovery, the test compares assignments only after both ARM assignment lists for that subscription have been read in full. If either read fails or is denied, the report says “Resource Graph comparison skipped. The ARM assignment list for this subscription is incomplete.” The test skips the query and all follow-up reads by assignment ID for that subscription.

For a complete assignment list, Maester issues a read-only [Resource Graph query](https://learn.microsoft.com/rest/api/azureresourcegraph/resourcegraph/resources/resources) using `POST /providers/Microsoft.ResourceGraph/resources`, API `2021-03-01`. This needs `Microsoft.ResourceGraph/resources/read` and read access to the underlying resources. The query compares role assignment IDs in [`authorizationresources`](https://learn.microsoft.com/azure/governance/resource-graph/reference/supported-tables-resources) with ARM IDs at or below that subscription. It excludes inherited IDs from higher scopes. For an ID seen only in Resource Graph, the test issues `GET {roleAssignmentId}?api-version=2022-04-01` against ARM. An error code ending in `NotFound` indicates a stale index entry. A confirmed assignment for a role known to be outside the selection does not create a result. In all other cases, the difference remains open for investigation, including when a role definition is missing or unreadable. An unavailable comparison or an ID visible only in ARM produces a note. ARM remains the source for assignments and PIM schedules.

## Group beneficiaries and names

A Microsoft Graph session for the Azure tenant allows the test to resolve names and expand groups. These are Microsoft Graph `v1.0` GET requests. Graph permissions are separate from Azure Reader.

| Path | Permission used |
| --- | --- |
| `/users/{id}` | `User.ReadBasic.All` |
| [`/groups/{id}`](https://learn.microsoft.com/graph/api/group-get?view=graph-rest-1.0) | `GroupMember.Read.All` |
| `/servicePrincipals/{id}` | `Application.Read.All` |
| [`/groups/{id}/members`](https://learn.microsoft.com/graph/api/group-list-members?view=graph-rest-1.0) | `GroupMember.Read.All` for visible membership. Hidden membership is excluded. |
| [`/identityGovernance/privilegedAccess/group/assignmentScheduleInstances`](https://learn.microsoft.com/graph/api/privilegedaccessgroup-list-assignmentscheduleinstances?view=graph-rest-1.0) | `PrivilegedAssignmentSchedule.Read.AzureADGroup` |
| [`/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances`](https://learn.microsoft.com/graph/api/privilegedaccessgroup-list-eligibilityscheduleinstances?view=graph-rest-1.0) | `PrivilegedEligibilitySchedule.Read.AzureADGroup` |

The schedule requests filter by `groupId` and expand the principal for eligibility. Delegated readers also need the directory role or group rights described for each operation. [PIM licensing](https://learn.microsoft.com/entra/id-governance/licensing-fundamentals) applies to Azure resource roles and PIM for Groups. Check Microsoft Entra ID P2 or Microsoft Entra ID Governance entitlements for the users in scope. Reading ordinary Azure RBAC assignments requires no PIM license. When a PIM API reports `AadPremiumLicenseRequired`, the test keeps ordinary assignments and explains the missing schedule evidence. If Maester returns only a denial without the error code, the test cannot infer a licensing issue.

Missing names leave the principal object ID available. If Graph cannot read a group, the assignment to the group remains visible and the member list may be incomplete. An unreadable list can hide nested groups, so the group result can also be **Skipped**. A group that Graph reports as deleted has no current members. Azure may retain the assignment. A partner group (`ForeignGroup`) appears as a group without a membership lookup in the other tenant.

ARM `AgentUser` and Graph `agentUser` count as `User`. ARM `AgentServicePrincipal`, Graph `agentIdentity` and Graph `agentIdentityBlueprintPrincipal` count as `ServicePrincipal`. The test ignores devices and organizational contacts in group membership lists.

Graph v1.0 does not return service principals that are members or owners of a group. Check them separately. When the test lists a group's members or owners, this gap affects the service principal result for that right and scope. The test follows nested groups and flags cycles or chains beyond its depth limit of 20. It does not infer membership from ownership or inspect who can change the group.

## Interpret an observation

- **Role selection.** The test identifies [Owner, User Access Administrator and Role Based Access Control Administrator](https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/privileged) by role ID. Other built-in roles are excluded, even when they can change authorization. Examples include Security Admin, Resource Policy Contributor and Key Vault Data Access Administrator. For [custom roles](https://learn.microsoft.com/azure/role-based-access-control/role-definitions), it checks explicit `Microsoft.Authorization/*/write` actions after subtracting matching `NotActions` in the same permissions block. It tests wildcards against writes to `roleAssignments`, `roleDefinitions`, `roleManagementPolicies`, `roleManagementPolicyAssignments`, `policyAssignments`, `policyDefinitions`, `policySetDefinitions`, `policyExemptions` and `locks`. Other wildcard matches and data actions fall outside this check.
- **Active access.** An ARM role assignment establishes an active grant. The test matches current schedule instances by `originRoleAssignmentId` and verifies principal, role, original scope and condition. When the origin ID is absent, it uses those four fields for duration only. For a valid current `Assigned` instance, the pack treats both omitted and [null end dates](https://learn.microsoft.com/azure/role-based-access-control/pim-integration) as `Permanent`. A future end gives `TimeBound`. An activation remains `Activated`. A missing instance leaves the mode `Unknown`. Multiple matches are `Ambiguous`.
- **Origin.** Verify both links from the current instance, `originRoleAssignmentId` to the assignment and `roleAssignmentScheduleId` to its parent. All three must agree on principal, role and original scope. A populated `properties.roleAssignmentScheduleRequestId` means the assignment was created through a PIM request. The Azure **Access control (IAM)** page can create one too, so the field does not tell which page was used. An explicit null suggests creation outside PIM for an assigned role. A null reference on an activation leaves the origin unknown. The evidence reads “explicit null request reference”. The collector never retrieves the request or reports its ID. It skips schedule reads at the root.
- **Omitted field.** “No PIM request reference” means the linked parent lacks the field. Count the origin as `ProbableOutside` only for an active `Assigned`, `Direct` instance with no end date. A denied or incomplete read, an ambiguous match, a missing parent, an activation or a time limit leaves the origin `Unknown`. A 401 or 403 on a parent schedule leaves the origin unknown without changing the verdict. Other failures still count as errors. Two successful, fully paged reads can show the parent in just one view. Verify the origin independently before treating an assignment as a bypass.
- **Comparing ARM views.** Ignore differences in start times. The parent start never establishes origin. Each instance must still be current at the inventory snapshot. If both instance starts fall after the snapshot, the grant remains visible with unknown duration and origin. A difference in status alone leaves the origin unknown. Conflicting assignment types, membership types, end dates or request references still produce an error.
- **Evidence limits.** We compared four assignments in one lab tenant with the Azure activity log. The three created through a PIM request had the reference, including one made from the IAM page. The one written directly did not. Holder self-activation has only been simulated. The origin estimate does not determine whether an assignment matches a mandate.
- **Eligibility.** A current eligibility alone establishes no active access. The test combines it with an activation only when Azure links them and the four fields match. A [narrower activation](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-resource-roles-configure-role-settings#allow-least-privilege-role-activation-preview) can differ from its source in role or scope. The role selection rules apply independently to both.
- **Group paths.** Each member has a separate path. Eligibility on either the role or the membership makes the path eligible. The PIM column describes the role. Via identifies the group, membership mode and its own PIM evidence. A direct membership in a [dynamic or synchronized group](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/groups-discover-groups) is outside PIM for Groups. A permanent assignment or missing schedule cannot establish a PIM bypass. This test does not check PIM-only policy enforcement or exceptions.
- **Limits on use.** The test flags conditions and counts [deny assignments](https://learn.microsoft.com/azure/role-based-access-control/deny-assignments) by scope. It does not evaluate conditions, deny subjects, exclusions or inheritance to decide which operations would succeed. A managed identity can appear as a service principal. This check does not trace control of its host resource.

## Compare with the mandate

Use the principal object ID as `Subject`, `azure:{role-definition-guid}` as `Right` and the original scope prefixed with `azure:` as `Scope`. The root is `azure:/`. A mandate for a group leaves its beneficiaries to be checked separately. `Activated` requires activation of the Azure role. `MemberActivated:{group-id}` requires activation of membership in the group that holds the role. For a path through a nested group, leave `Mode` empty.

`PRIVREC.Mandates` authorizes paths. `PRIVREC.Coverage` states where the reference is complete. Descendants are excluded by default in both. A subscription ID does not encode its management group ancestry, so the test cannot establish that relationship from the ID alone. Without mandates, the test is skipped and the inventory remains available under **What Maester found**.
