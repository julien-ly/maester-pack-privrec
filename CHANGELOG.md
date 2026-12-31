# Changelog

## 0.2.0

**Review coverage before upgrading.** Coverage on `entra:/` with `Descendants: true` now includes roles limited to
one directory object. A result that was **Skipped** in 0.1 can become **Failed** if the reference is complete for
that role and holder type but no mandate covers the assignment. Check that the approved export includes these
scopes. Coverage and approval have separate `Descendants` settings.

- **Fixed an undercount of permanent access.** For a custom role, Graph can return a different assignment ID in the
  schedule instance. In 0.1, PRIVREC then reported `Unknown`, missed the parent schedule's origin evidence and could
  skip a check that required `Mode=Permanent`. If that ID matches no assignment, 1001 now links an explicitly
  identified custom role only when exactly one assignment has the same subject, role and original scope.
- 1001 compares active and eligible assignments on individual objects. 1004 checks the members and owners of
  role-assignable groups that hold these roles.
- Both tests recognize more role permissions that can change an app registration or enterprise application.
  When an application holds an Entra role, 1001 shows who can manage it through a role limited to that application.
  These indirect paths provide context only.

## 0.1.1

- Add a banner for the pack index. The tests and their results are the same as in 0.1.0.

## 0.1.0

First release. PRIVREC lists who holds privileged access in Microsoft Entra ID and Azure, then compares it with the
access someone approved.

- `MP.PRIVREC.1001`: privileged Microsoft Entra roles, held directly or through a group.
- `MP.PRIVREC.1004`: members and owners of the role-assignable groups that hold these roles. Approving a member does
  not approve an owner.
- `MP.PRIVREC.1005`: Azure Owner, User Access Administrator, Role Based Access Control Administrator and some custom
  roles, at the scope where they were assigned.

Without mandates, every result is an inventory and stays Skipped. With mandates in a CSV or JSON, a test can pass or
fail only where you say the list is complete.

The inventory starts with active permanent access and shows what was probably created outside PIM. If something could
not be read, the result says so.

The pack is read-only. See [what has run on a real tenant](README.md#what-has-run-on-a-real-tenant) and
[the current limits](README.md#not-covered-yet).
