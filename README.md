# Privileged Access Reconciliation

**PRIVREC 0.2.0** is a read-only Maester pack. Start with the inventory of who holds privileged access. Then compare each path with the access an independent reviewer approved. An activation through PIM can still go beyond that approval.

For example, a reviewer approved Owner on one resource group. The user activates Owner on the subscription. The two scopes differ. The subscription result is Failed only if you declared the reference complete for that subscription.

## Quick start

Use PowerShell 7.4 or later and Maester 3.0.0 or later. Start in a private working folder with no active Azure context. Replace the tenant ID in both commands. The default Azure run discovers visible subscriptions in that tenant. See [the inventory guide](docs/inventory.md) for a single subscription and a separate root review.

```powershell
Install-Module Maester, Az.Accounts -Scope CurrentUser
Install-MtPack julien-ly/maester-pack-privrec

$scopes = 'RoleManagement.Read.Directory', 'GroupMember.Read.All', 'Application.Read.All',
    'PrivilegedAssignmentSchedule.Read.AzureADGroup', 'PrivilegedEligibilitySchedule.Read.AzureADGroup',
    'User.ReadBasic.All', 'User.Read'
Connect-MgGraph -TenantId '<tenant ID>' -Scopes $scopes
Connect-AzAccount -Tenant '<tenant ID>'
Invoke-Maester -Pack PRIVREC -SkipBuiltIn -SkipGraphConnect -ExcludeAffectedObjects
```

The report opens in your browser. On a first run, **Skipped is the normal result** because there is nothing to compare with
yet. Open a result and read **What Maester found** to see who holds the right.

- **Account.** Global Reader in Microsoft Entra ID and Reader on the subscriptions are enough. An administrator may have
  to approve the Graph permissions once. They are all read-only.
- **Entra only.** Leave out `Connect-AzAccount`. Maester skips `MP.PRIVREC.1005`.
- **One subscription only.** Add
  `-Config @{ GlobalSettings = @{ 'PRIVREC.AzureScopes' = @('/subscriptions/<subscription ID>') } }`.
- **Keep the report private.** It lists accounts and their privileged access.

Maester holds a new release back for 72 hours by default. Until then, `Install-MtPack` installs the newest release
that is at least 72 hours old and names the newer one. `-Version <tag> -IncludeRecent` installs that one, and in a
console you confirm it by typing the pack code, `PRIVREC`. When no release is 72 hours old yet, it offers the newest and
asks for the code too.

## What the tests check

| Test | What it compares | Existing analysis |
| --- | --- | --- |
| [MP.PRIVREC.1001](tests/Test.MP.PRIVREC.1001.md) | Roles that Microsoft Entra marks as [privileged](https://learn.microsoft.com/entra/identity/role-based-access-control/privileged-roles-permissions) or that can change credentials, owners, role assignments or role definitions. Includes direct and group assignments across the directory, within an administrative unit or on a single directory object. | Use [EntraOps](https://github.com/Cloud-Architekt/EntraOps-MaesterPack/tree/2fca42a01a3b81a8a61cf4a66afed22cc11102f7/tests) for standing access, tiering and custom role policy. |
| [MP.PRIVREC.1004](tests/Test.MP.PRIVREC.1004.md) | Membership and ownership of role-assignable groups on these paths, as two separate rights | See [EntraOps group analysis](https://github.com/Cloud-Architekt/EntraOps/blob/4cf2535664d5cd383f6ab8cfea05b1789685b6b5/EntraOps/Public/PrivilegedAccess/Get-EntraOpsPrivilegedTransitiveGroupMember.ps1#L116-L144). |
| [MP.PRIVREC.1005](tests/Test.MP.PRIVREC.1005.md) | Azure Owner, User Access Administrator, Role Based Access Control Administrator and selected custom authorization writers at their original scope. [Other built-in roles are outside this review](#not-covered-yet). | See [EntraOps Azure role analysis](https://github.com/Cloud-Architekt/EntraOps/blob/4cf2535664d5cd383f6ab8cfea05b1789685b6b5/EntraOps/Public/PrivilegedAccess/Get-EntraOpsPrivilegedAzureRoles.ps1#L233-L282). |

## Read the inventory

You can run PRIVREC without mandates, EntraOps or an IGA connector. The [inventory guide](docs/inventory.md) includes a [delegated permission check](helpers/Assert-MtPrivrecGraphScope.ps1) that requires all seven requested permissions. A missing permission stops that procedure. The quick start and the pack itself do not run this check. Microsoft Graph Command Line Tools can also receive previously consented permissions. Extra permissions do not stop the run. The check reports how many there are, not their names.

**What keeps this pack read-only is its code, not your permissions.** The explicit subscription and root passes use GET requests only for Graph and ARM inventory data. Test-MtPack rates this build **Low**. This static check cannot restrict the session. The token can still carry write permissions. The separate automatic discovery mode can use a read-only Resource Graph query via POST. No tenant write is declared or required.

Open **What Maester found** for each native result, including **Skipped**. A typical inventory begins with “4 active permanent paths, 4 active paths in total. PIM: 1, probably outside PIM: 3.” Each count belongs to that scope, right and subject type. One user can have several paths. A beneficiary's path is permanent only when both the group grant and membership are permanent. Eligible-only paths and indirect controllers have separate counts. Adding counts across tests would count some relationships twice.

PRIVREC excludes hidden membership. Use `-ExcludeAffectedObjects` to prevent Maester from indexing group IDs seen during visibility checks. The coverage note gives a single distinct count for the family when hidden groups are observed. Never sum this count across results. Review a single Azure subscription and the root separately as shown in the guide.

**Origin and duration are independent.** [Schedule instances also cover assignments created outside PIM](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/pim-apis#relationship-between-pim-entities-and-role-assignment-entities). For active roles, PRIVREC follows the instance to the parent schedule. It reads [createdUsing in Graph](https://learn.microsoft.com/graph/api/resources/unifiedroleassignmentschedule?view=graph-rest-1.0) or [roleAssignmentScheduleRequestId in ARM](https://learn.microsoft.com/rest/api/authorization/role-assignment-schedules/list-for-scope?view=rest-authorization-2020-10-01). No request history is read.

| Parent evidence for an active role | Inventory interpretation |
|---|---|
| Nonempty creation reference | `Managed` counts as PIM. This does not show that anyone approved it or that a mandate allows it. |
| Explicit null for an assigned role | `ProbableOutside` counts as probably outside PIM. Verify the origin before treating it as a bypass. |
| Omitted ARM request field on a linked parent | `ProbableOutside`, only for a direct, permanent `Assigned` instance after complete and consistent reads. See [Azure origin](docs/azure.md). |
| Other omissions, including Graph `createdUsing`, a null reference on an activation, missing parents or uncertain links | `Unknown` contributes to `unknown origin: N`. The duration can still be known. |

**Group paths.** Check **Via** for membership and **PIM** for the assigned right. A direct membership in a [group that cannot use PIM](https://learn.microsoft.com/entra/id-governance/privileged-identity-management/groups-discover-groups) can establish an outside link. A group relationship instance alone is shown as `Scheduled` and leaves its creation channel unknown. Each path is counted once. One confirmed outside link is enough to count it as outside PIM, then one probable link as probably outside PIM. It counts as PIM only when every active link has PIM evidence. Only positive origin counts are shown. If no rows are readable after a denial, the total remains unknown.

**Coverage notes.** “Excluded role rows” is the number of assignments and eligibilities left out before the pack looks up who holds them. A repeated note can represent multiple rows. For 1004, this count applies only to the group under review. It does not count members or owners.

## Supply approved mandates

Use one independently approved export per resource tenant. Keep its origin, owner, approval date, target tenant and scope with the review. Map external identities to that tenant's object IDs first. The inventory itself cannot establish approval.

A [UTF-8 CSV](examples/mandates.csv) with one approval per row is the primary format. [JSON](examples/mandates.json) carries exactly the same fields. The examples use fictional objects.

```csv
Subject,Right,Scope
11111111-1111-4111-8111-111111111111,group:member,group:22222222-2222-4222-8222-222222222222
```

| Required column | Accepted value |
| --- | --- |
| Subject | Resource tenant object ID of a user, group or service principal. Use the guest object's ID for a guest. For an application, use the object ID of the enterprise application, not the client ID. |
| Right | `entra:<role-definition-guid>`, `azure:<role-definition-guid>`, `group:member` or `group:owner`. |
| Scope | `entra:/`, `entra:/administrativeUnits/<guid>`, `entra:/<guid>` for one directory object, `group:<guid>`, or `azure:` followed by the original [ARM scope](docs/azure.md), including `azure:/` for the root. |

Use the object ID for `Subject` even when the report shows a sign-in name. You can copy **Right ID** and **Original scope** directly from the report.

**For a role limited to one application, copy Original scope from the report.** Never use the client ID for `Scope`.
The [app registration and enterprise application](https://learn.microsoft.com/entra/identity-platform/app-objects-and-service-principals) have different object IDs. Approval on one does not cover the other, even when both have the same name.
Likewise, `entra:/<guid>` covers [the object itself](https://learn.microsoft.com/entra/identity/role-based-access-control/manage-roles-portal#assign-roles-with-app-registration-scope). With the same GUID, `entra:/administrativeUnits/<guid>` covers the members of that administrative unit.

**Descendant scopes are excluded by default.** Each new direct assignment below an approved scope needs its own mandate unless `Descendants` is true on that mandate. Inheritance keeps the original scope. A child mandate never covers its parent or siblings. If exclusion causes a failure, the result names the right and both scopes and explains the default or the explicit exclusion. Management group ancestry requires separate proof and cannot be inferred from a subscription ID.

| Optional column | Interpretation |
| --- | --- |
| Mode | Omit for no mode check. Use `Permanent`, `TimeBound`, `Eligible` or `Activated`. Use `MemberActivated:<group-guid>` for activation on the specified membership link. `OwnerActivated:<group-guid>` applies only to the 1004 ownership right for that group. Use another row for an alternative. |
| From, Until | ISO 8601 instants with seconds and Z or an offset. From is inclusive, Until exclusive. Without bounds, assess the snapshot only. |
| Descendants | `true` or `false`. A group relationship cannot include descendants. |

To approve an eligible role and its activation, use two rows, one with `Eligible` and one with `Activated`. When a role is held through a group, `Mode` describes the role assignment. An eligible membership counts as `Eligible`, but a time-limited membership does not count as `TimeBound`.

A mandate for the group covers the group's role assignment. Each user needs a separate mandate when reviewing beneficiaries. Approving a member gives no approval for ownership. A controller of an application does not thereby hold its role.

## Declare which slices are complete

Each result covers one scope, right and subject type. Together they form a slice. A missing mandate is evidence of a mismatch only if you declared that slice complete.

An [example coverage file](examples/coverage.json) shows how the source owner can attest completeness. Each entry requires `Family` as a string and `Scope`. Narrow it with `Right` and/or `SubjectType` (`User`, `Group`, `ServicePrincipal`, `Unknown`). Omitted filters include all corresponding rights or types. Use `Descendants: true` only if the reference covers all included children. This only says where the reference is complete. `Descendants` in a mandate is a separate setting. To attest that no holders are allowed, use `Empty: true` on that specific slice. A missing file, an empty CSV or a failed read cannot establish this.

The [example mandates](examples/mandates.csv) approve a user as a member. The [coverage file](examples/coverage.json) omits `Right`, so the review covers both members and owners of type `User`. If this user is also an owner, the member result is **Passed** and the owner result is **Failed**. To declare only membership complete, use this coverage instead.

```json
[
  {
    "Family": "1004",
    "Scope": "group:22222222-2222-4222-8222-222222222222",
    "SubjectType": "User",
    "Right": "group:member"
  }
]
```

With this narrower declaration, the owner result is **Skipped** unless a separate entry covers ownership.

### Run with mandates

Follow the [single-subscription procedure](docs/inventory.md#prepare-locally) up to [Compare approved mandates](docs/inventory.md#compare-approved-mandates) **before disconnecting**. It sets `$run` and `$subscription` and defines the context check. In the same PowerShell session and private working folder, load the approved files locally. The pack accepts text through `PRIVREC.MandateCsv`. It never opens a path supplied in a setting.

```powershell
$csv = Get-Content -LiteralPath ./mandates.csv -Encoding utf8 -Raw -ErrorAction Stop
if ([string]::IsNullOrWhiteSpace($csv)) { throw 'Empty mandate export.' }
$settings = @{ 'PRIVREC.MandateCsv' = $csv }
# Only when the reviewer has explicitly attested completeness
$settings['PRIVREC.Coverage'] = @(Get-Content -LiteralPath ./coverage.json -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
$settings['PRIVREC.AzureScopes'] = @("/subscriptions/$subscription")
$run.Config = @{ GlobalSettings = $settings }
$run.OutputFolder = Join-Path $PWD ('reports/' + [guid]::NewGuid().ToString())
Assert-PrivrecReviewContext
Invoke-Maester @run
```

For partial coverage omit the coverage line. For JSON, replace the CSV loading lines with the following and use the same coverage and run commands.

```powershell
$rows = @(Get-Content -LiteralPath ./mandates.json -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop)
if (!$rows.Count) { throw 'Empty mandate export.' }
$settings = @{ 'PRIVREC.Mandates' = $rows }
```

## Interpret results

| Result | Evidence |
| --- | --- |
| Passed | All applicable observed paths in the complete slice match. The message starts with “Well done.” |
| Failed | At least one proven mismatch in a complete slice. Other gaps stay visible. |
| Skipped | Inventory only, partial coverage, missing required evidence, 401/403 on data required for the verdict, or no applicable paths. Matches in a partial export are shown individually. |
| Error | Malformed input, invalid required data, a broken page or service error. A rejected setting can stop the run before discovery. |
| Investigate | Conflicting or ambiguous evidence prevents a decision and no stronger rule applies. |

A known mismatch takes precedence over a gap in the same result. If a name cannot be read, the object ID is shown instead. If reading the mode is denied, a mandate that requires no mode is still checked. A 401 or 403 on a parent schedule leaves the origin unknown and does not change the verdict. Review coverage notes before relying on any result.

**Required evidence.** If one page of a Graph list fails, the whole list is left out and the result is Error or Skipped. A proven mismatch from another list still takes precedence.

This is an inventory of assignments and relationships at review time. It does not simulate a token, a sign-in, a resource operation or the full effect of conditions and deny assignments. See [collection limits](docs/inventory.md), [Azure details](docs/azure.md), [report handling](SECURITY.md), [changes](CHANGELOG.md) and the [MIT license](LICENSE).

## What has run on a real tenant

In December 2026 we ran the pack, read-only, in one lab tenant with Microsoft Entra ID P2 and one Azure subscription.

- **Seen there.** Active permanent assignments of built-in roles across the directory, and of a built-in and a custom
  role limited to one application. That application also held a role. A role-assignable group with one member and one
  owner. The Azure subscription, found automatically and then named as the only target. The runs were done with and
  without mandates.
- **Only simulated.** Eligible paths and activations, administrative units, nested groups, groups with hidden members,
  lists longer than one page, management groups, partner subscriptions, and tenants without Microsoft Entra ID P2.

If your tenant has one of these cases, compare the first report with the portal. If something looks wrong,
[open an issue](https://github.com/julien-ly/maester-pack-privrec/issues) without names or IDs.

## Not covered yet

- **Service principals that belong to a group or own it.** Graph v1.0 does not return them. When the test lists a group's
  members or owners, this gap alone leaves the service principal result Skipped for that right and scope.
- **Other built-in Azure roles that can change authorization**, such as Security Admin, Resource Policy Contributor or
  Key Vault Data Access Administrator.
- **Entra assignments with a populated `appScopeId`.** The single-object check uses `directoryScopeId`.
- **Access given to a service provider.** Azure Lighthouse delegations, and the members of a partner group on a CSP
  subscription. We have not checked how GDAP roles appear.
- **Owners of an application that holds an Azure role.** They may be able to add a credential and sign in as the
  application. `MP.PRIVREC.1001` lists them for Entra roles, `MP.PRIVREC.1005` does not.
- **Subscriptions below a management group target.** Add each subscription as its own target.
- **Activation through a nested group.** `MemberActivated` checks only the group that holds the role. For a nested
  group, leave Mode empty.
