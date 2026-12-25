# Changelog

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
[what 0.1 does not cover](README.md#not-covered-in-01).
