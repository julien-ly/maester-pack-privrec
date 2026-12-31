# PRIVREC 0.2.0 · Review one subscription and the Azure root

For a first inventory or an Entra-only run, use the [quick start](../README.md#quick-start). This procedure checks the seven delegated Graph permissions and limits Azure collection to one subscription. A second, optional pass reviews the root separately. Neither pass changes the tenant.

Use the same account in both services, with Global Reader in Microsoft Entra ID and Reader on the selected subscription. Keep the session open until you finish all the checks you choose.

## Seven delegated Microsoft Graph permissions

Six permissions serve the pack. Maester uses the seventh, `User.Read`, for the report. The numbers below refer to MP.PRIVREC.1001 (Entra roles), MP.PRIVREC.1004 (members and owners) and MP.PRIVREC.1005 (Azure roles). Role definitions come from the beta endpoint, because v1.0 did not return `isPrivileged` when we tested it in December 2026. Beta endpoints are [subject to change](https://learn.microsoft.com/graph/versioning-and-support#beta-version). If the field is missing, the test can still recognize a role by the actions it allows. Otherwise the result is Investigate. Every other directory read uses v1.0.

| Delegated permission | Used by | Why this access is needed |
| --- | --- | --- |
| `RoleManagement.Read.Directory` | 1001 and 1004 | Both start from [role definitions](https://learn.microsoft.com/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-beta), [assignments](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0) and [eligibilities](https://learn.microsoft.com/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0). 1001 also reads [active schedule instances](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0) and [parent schedules](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentschedules?view=graph-rest-1.0). Microsoft lists this delegated permission for the parent GET. The narrower `RoleAssignmentSchedule.Read.Directory` alone cannot list role definitions and assignments. The caller also needs a supported Entra role, such as Global Reader. |
| `GroupMember.Read.All` | 1001, 1004 and 1005 | Read [group metadata](https://learn.microsoft.com/graph/api/group-get?view=graph-rest-1.0) and [members](https://learn.microsoft.com/graph/api/group-list-members?view=graph-rest-1.0) for paths through groups. 1004 separately reads [owners](https://learn.microsoft.com/graph/api/group-list-owners?view=graph-rest-1.0). `GroupMember.ReadBasic.All` is enough for the members endpoint alone. The owners endpoint requires `GroupMember.Read.All`. |
| `PrivilegedAssignmentSchedule.Read.AzureADGroup` | 1001, 1004 and 1005 | Read [PIM group assignment instances](https://learn.microsoft.com/graph/api/privilegedaccessgroup-list-assignmentscheduleinstances?view=graph-rest-1.0) filtered by the current group. 1001 and 1005 check membership activation. 1004 also checks owner activation. Ordinary membership cannot establish the activation mode. |
| `PrivilegedEligibilitySchedule.Read.AzureADGroup` | 1001, 1004 and 1005 | Read [PIM group eligibility instances](https://learn.microsoft.com/graph/api/privilegedaccessgroup-list-eligibilityscheduleinstances?view=graph-rest-1.0) for the same relationships. Activation evidence cannot identify eligible-only paths. Each PIM group endpoint requires its own least-privileged read scope. |
| `User.ReadBasic.All` | 1001, 1004 and 1005 | Read [basic user properties](https://learn.microsoft.com/graph/permissions-reference#userreadbasicall) including UPNs on expanded principals and group relationships. 1005 also resolves [other users by ID](https://learn.microsoft.com/graph/api/user-get?view=graph-rest-1.0). `User.Read` alone covers the signed-in user. Missing labels fall back to object IDs. |
| `Application.Read.All` | 1001, 1004 and 1005 | 1001 identifies [app registrations](https://learn.microsoft.com/graph/api/application-get?view=graph-rest-1.0) and [service principals](https://learn.microsoft.com/graph/api/serviceprincipal-get?view=graph-rest-1.0) by object ID. It reads [service principal owners](https://learn.microsoft.com/graph/api/serviceprincipal-list-owners?view=graph-rest-1.0) and [application owners](https://learn.microsoft.com/graph/api/application-list-owners?view=graph-rest-1.0) as indirect controllers. 1004 can use service principal labels. 1005 resolves service principals by ID. This is the least delegated read permission documented for those operations. Owner data is contextual. No credential or consent change. |
| `User.Read` | Maester only | [Organization](https://learn.microsoft.com/graph/api/organization-list?view=graph-rest-1.0) returns ID, display name and verified domains with `User.Read`. This also supports [report branding](https://learn.microsoft.com/graph/api/organizationalbrandinglocalization-get?view=graph-rest-1.0). Full tenant details and licenses are outside the review. |

The manifest lists the six collector permissions. A [Global Reader](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference#global-reader) at directory scope can read the group PIM data across groups. Check [PIM licensing](https://learn.microsoft.com/entra/id-governance/licensing-fundamentals) where applicable. When the service explicitly returns `AadPremiumLicenseRequired`, the test keeps ordinary assignments, notes the missing PIM data and can still compare mandates with no mode requirement. App-only runs are outside this guide.

## What makes the two passes read-only

Microsoft Graph Command Line Tools can receive [previously consented permissions](https://github.com/microsoftgraph/msgraph-sdk-powershell/issues/587) in addition to those requested. A delegated token may therefore permit writes. The reviewed inventory code uses only GET for Graph and ARM data in the two explicit passes. It declares no tenant writes and skips Resource Graph in this mode. Check the installed digest and the **Low** classification from Test-MtPack. The static check supports code review and does not constrain the token or sandbox PowerShell.

The check in this guide requires each of the seven permissions by name. One missing permission stops the run before inventory, even if a different permission is available. Additional permissions do not block collection or expand its scope. Record only their distinct count in the review summary. Exclude the standard sign-in scopes `openid`, `profile`, `email` and `offline_access` from that count. Keep the native files private.

## What Maester and Azure read

- **Context.** Maester [reads organization and attempts subscribedSkus](https://github.com/maester365/maester/blob/3.0.0/powershell/internal/connect/Read-MtTenantContext.ps1#L65-L138). It also uses the [organization name in reporting](https://github.com/maester365/maester/blob/3.0.0/powershell/internal/report/ConvertTo-MtMaesterResult.ps1#L60-L64) and may try to read the banner logo. Without a [license read scope](https://learn.microsoft.com/graph/api/subscribedsku-list?view=graph-rest-1.0), a 403 on subscribedSkus leaves license information unknown. Tenant type can also be unknown. None of the three tests has a license filter. `-SkipGraphConnect` keeps Maester from requesting its general Graph scope set.
- **Azure context.** The [Maester Azure connection probe](https://github.com/maester365/maester/blob/3.0.0/powershell/public/connect/Test-MtConnection.ps1#L109-L127) issues [GET /subscriptions](https://learn.microsoft.com/rest/api/resources/subscriptions/list) for metadata on each pass. It can see subscription names and IDs accessible in the selected tenant. The pack never uses that response to select targets. `-SkipContextPopulation` limits Az context creation. It cannot suppress the Maester probe. No other subscription is targeted for RBAC reads.
- **Subscription.** Only 1005 needs Azure. Use [Reader](https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/general#reader) at the approved subscription, including its descendants. No Reader assignment at a management group or at `/` is requested. If an existing narrower role covers the reads, use it. The probe needs `Microsoft.Resources/subscriptions/read`. The [authorization reads](https://learn.microsoft.com/azure/role-based-access-control/permissions/management-and-governance#microsoftauthorization) are `Microsoft.Authorization/{collection}/read` for `roleDefinitions`, `roleAssignments`, `denyAssignments`, `roleAssignmentScheduleInstances`, `roleAssignmentSchedules` and `roleEligibilityScheduleInstances`. No data-plane access. No custom role creation.
- **Scope isolation.** Before pagination, the first pass normally makes eleven subscription-scoped ARM GETs. It lists definitions once and reads each of the other five collections with and without `atScope()`. If an assignment or eligibility below the target refers to a missing role definition outside the three known built-in roles, 1005 makes one extra `GET {childScope}/providers/Microsoft.Authorization/roleDefinitions/{roleGuid}?api-version=2022-04-01` per missing role. It preserves inherited assignments at their original scope, excluding root projections. Explicit targets skip subscription discovery by PRIVREC and Resource Graph queries. The [3.0.0 Resource Graph wrapper](https://github.com/maester365/maester/blob/3.0.0/powershell/public/services/azure/Invoke-MtAzureResourceGraphRequest.ps1#L57-L76) does not bind the request body to one subscription.
- **Root.** Pass two runs only 1005 on `/`. It requests direct assignments and denies with `atScope()` and reads role definitions. No Azure PIM schedule or Resource Graph request. A [401 or 403 on an ARM GET](https://github.com/maester365/maester/blob/3.0.0/powershell/public/services/azure/Invoke-MtAzureRequest.ps1#L92-L103) is a coverage gap. The expected root 403 yields **Skipped**, with unknown totals. Do not retry with stronger access. The subscription result stays independent.
- **Hidden membership.** PRIVREC identifies groups with hidden members from [visibility and group type](https://learn.microsoft.com/graph/api/resources/group?view=graph-rest-1.0#properties) on the paths encountered. It skips hidden groups before listing members, owners or group PIM schedules, including nested groups. Unknown visibility prevents expansion and leaves a coverage gap. The count is a distinct minimum per family. No tenant-wide group search is performed. Do not add these shared counts across results or infer zero from an absent count.
- **Local reports.** `-ExcludeAffectedObjects` avoids a [separate object index](https://github.com/maester365/maester/blob/3.0.0/powershell/public/run/Invoke-Maester.ps1#L391-L400) that can include group IDs seen during lookup. The native table still contains literal account labels and the pack still supplies `-GraphObjects`. Keep the reports private. The pack does not upload or send them.

## Prepare locally

For this procedure, start PowerShell 7.4 or later in a fresh process. Create a private working folder next to a verified copy of `maester-pack-privrec` and start in that working folder. The commands use Maester 3.0.0, Microsoft.Graph.Authentication 2.41.2 and Az.Accounts 5.5.5. Maester may check its public blocklist when installing or resolving the pack. Compare the version and digest with those of the source you approved before installing or loading the helper.

```powershell
$ErrorActionPreference = 'Stop'
$env:MAESTER_DISABLE_TELEMETRY = '1'
$env:MAESTER_PACK_HOME = Join-Path $PWD 'cache/packs'
Import-Module Maester -RequiredVersion 3.0.0
$source = (Resolve-Path '../maester-pack-privrec').Path
$lock = Join-Path $PWD 'maester-packs.lock.json'
$scan = Test-MtPack -Path $source
$scan | Select-Object Id, Version, Risk, Digest
if (!$scan.IsValid -or $scan.Risk -ne 'Low' -or $scan.Id -ne 'julien-ly.privileged-access-reconciliation') { throw 'Check the local pack.' }
Install-MtPack -Source $source -PackLock $lock -AcceptRisk Low
```

## Get explicit approval before you connect

List the services, the target tenant, the scopes and the commands, and get explicit approval before you continue. An administrator may need to grant consent to Microsoft Graph Command Line Tools for the seven delegated permissions above. If you see a consent prompt, check the tenant, client and permissions against the approved request. Ask your administrator to review any missing or unexpected permissions. Use the same authorized account for both prompts. Never use an emergency account.

```powershell
$tenant = [guid](Read-Host 'Approved tenant GUID')
$subscription = [guid](Read-Host 'Sole approved subscription GUID')
if ([guid]::Empty -in $tenant,$subscription) { throw 'A nonempty tenant and subscription are required.' }
. "$source/helpers/Assert-MtPrivrecGraphScope.ps1"
$scopes = @(Get-MtPrivrecRequiredScope)
$graphConnected = $azureConnected = $false
Connect-MgGraph -TenantId $tenant -Scopes $scopes -ContextScope Process -NoWelcome -ErrorAction Stop
$graphConnected = $true
$graph = Get-MgContext
if ($graph.AuthType -ne 'Delegated' -or $graph.TenantId -ne $tenant -or !$graph.Account) { throw 'Unexpected Graph context.' }
$permissionSummary = Assert-MtPrivrecGraphScope -Granted $graph.Scopes
$permissionSummary | Select-Object RequiredCount, AdditionalCount
Connect-AzAccount -Tenant $tenant -Subscription $subscription -Scope Process -SkipContextPopulation -ErrorAction Stop | Out-Null
$azureConnected = $true
```

[Graph process context](https://learn.microsoft.com/powershell/module/microsoft.graph.authentication/connect-mggraph) and [Azure subscription selection](https://learn.microsoft.com/powershell/module/az.accounts/connect-azaccount) do not replace verification. Check both sessions before each pass. Stop on any mismatch.

```powershell
function Assert-PrivrecReviewContext {
    $mg = Get-MgContext
    $az = Get-AzContext
    $null = Assert-MtPrivrecGraphScope -Granted $mg.Scopes
    if (!$mg.Account -or $mg.Account -ne $graph.Account -or $mg.AuthType -ne 'Delegated' -or $mg.TenantId -ne $tenant) {
        throw 'Check the Graph account, sign-in type and tenant.'
    }
    if ($az.Tenant.Id -ne $tenant -or $az.Subscription.Id -ne $subscription) {
        throw 'Check the Azure tenant and subscription.'
    }
    if ($mg.Account -ne $az.Account.Id) {
        throw 'Sign in to Graph and Azure with the same account.'
    }
}
Assert-PrivrecReviewContext
$run = @{
    Pack = 'PRIVREC'
    PackLock = $lock
    SkipBuiltIn = $true
    Config = @{ GlobalSettings = @{ 'PRIVREC.AzureScopes' = @("/subscriptions/$subscription") } }
    OutputFolder = Join-Path $PWD ('reports/subscription-' + [guid]::NewGuid().ToString())
    ExcludeAffectedObjects = $true
    RedactUserIdentity = 'None'
    DisableTelemetry = $true
    SkipVersionCheck = $true
    SkipGraphConnect = $true
    OutputMode = 'Plain'
}
Invoke-Maester @run
```

Review **What Maester found** in the local report. Without mandates, normal results stay Skipped. Read the active permanent count first, then the active total and available origin counts. Eligible paths are not part of those counts. Excluded role rows are counted before groups are expanded. The same group warning can appear in several results, so do not add them up. This applies to the shared hidden membership count. In 1004, the excluded role row count belongs to the group under review. Graph v1.0 does not return service principals that are members or owners of a group. Check them separately. Stop on unexpected scope or authentication issues.

The two role tests use the linked parent schedule's creation reference. A populated [Graph createdUsing](https://learn.microsoft.com/graph/api/resources/unifiedroleassignmentschedule?view=graph-rest-1.0) indicates PIM. A populated [ARM roleAssignmentScheduleRequestId](https://learn.microsoft.com/rest/api/authorization/role-assignment-schedules/list-for-scope?view=rest-authorization-2020-10-01) indicates a PIM request. The Azure **Access control (IAM)** page can create one too, so the field does not tell which page was used. Explicit null suggests an outside assignment for an assigned role. A null reference on an activation leaves its origin unknown. Omitted Graph fields, missing links and denied parent reads leave the origin unknown. A refusal to read origin alone does not affect the verdict. For an omitted Azure field, see the [rule for direct permanent assignments](azure.md). PRIVREC never reads request history, requests write permissions or treats a reference as evidence of approval.

An administrator can assign an active role for a fixed period. A holder can also activate an eligible role. Activation by the holder has only been simulated.

### Roles limited to one directory object

In 1001, **Limited to** in the **Evidence** column identifies the object the role applies to.
For example, `Limited to the app registration "Payroll".` identifies the registration as the scope of the role.
An enterprise application called Payroll has a separate object ID. Copy **Original scope** (`entra:/<guid>`) for
the exact object into your mandate. Never substitute the application (client) ID.

For each distinct object ID, 1001 looks up the app registration, then the service principal, then the group.
It tries the next type only after a 404. It omits the names of groups with hidden membership. If a lookup fails,
use the ID in **Original scope**. A missing label alone does not affect the verdict.

A role assignment can remain after its application is deleted. **Evidence** then says that the object was not found.
The comparison with your mandates stays the same. Check whether the assignment is still needed.

If a service principal holds an Entra role, check **Controller** rows for its owners and for anyone whose role,
limited to the registration or the service principal, lets them change it. PRIVREC uses the shared `appId` to link
the two objects for this purpose only. Actions under `applications.myOrganization` apply only to
[single-tenant registrations](https://learn.microsoft.com/entra/identity/role-based-access-control/custom-available-permissions#update).
A holder with an eligible role must activate it before using it. A group appears as one controller.
The pack compares the group's own role and its members separately.

### How 1001 matches active schedules

When `roleAssignmentOriginId` identifies an assignment, the subject, role and original scope must also match.
If the field is absent, PRIVREC uses those three values only when they identify a single assignment. If the ID
is present but matches no assignment, the same fallback applies only to a role explicitly marked `isBuiltIn: false`.
An unresolved match leaves the mode and origin unknown.

A new assignment can appear in the role list before the PIM lists. In our lab, a new custom role took about five
minutes. Until then, its mode is `Unknown`. Run the test again before you conclude.

## Separate root read

This optional pass runs only 1005 without mandates. It does not change the subscription settings in `$run`.

```powershell
Assert-PrivrecReviewContext
$rootRun = $run.Clone()
$rootRun.TestId = 'MP.PRIVREC.1005'
$rootRun.Config = @{ GlobalSettings = @{ 'PRIVREC.AzureScopes' = @('/') } }
$rootRun.OutputFolder = Join-Path $PWD ('reports/root-' + [guid]::NewGuid().ToString())
Invoke-Maester @rootRun
```

Maester can show 1001 and 1004 as NotRun in the second report. Without read access at `/`, a 403 produces **Skipped** for 1005. This denial is expected. It does not prove that nobody has privileged access at the root. Keep the reports private under `reports/`.

## Compare approved mandates

Before disconnecting, you can rerun the subscription review using the [CSV or JSON example](../README.md#run-with-mandates). Stay in the same private working directory and PowerShell session. Use your approved `mandates.csv` or `mandates.json` and, for declared completeness, `coverage.json`. The example checks the session again, sets a new output folder and keeps the root review separate.

## Disconnect on success or failure

Run cleanup even if a check fails. For an automated procedure, initialize both connection flags before an outer `try` block, put sign-ins and all your checks inside it, and put the following cleanup in its `finally` block.

```powershell
try {
    if ($azureConnected) { Disconnect-AzAccount -Scope Process -Confirm:$false | Out-Null }
} finally {
    if ($graphConnected) { Disconnect-MgGraph | Out-Null }
}
```

Set each corresponding flag immediately after a successful sign-in. Close the isolated process after disconnection.
