# Security and privacy

Report a security issue in this pack privately, through [GitHub private vulnerability reporting](https://github.com/julien-ly/maester-pack-privrec/security/advisories/new), not in a public issue. Include the pack and Maester versions, a synthetic reproduction, the expected result and the observed result. Keep tenant exports, sign-in details, access tokens, names and object IDs out of reports sent for support.

Use existing delegated read access. Have an administrator review requests for consent. Verify the tenant and account before running any checks. Verify the source and risk classification before installation. The local scan cannot certify the behavior of a PowerShell session or a third-party module.

Store the approved reference, the Maester config, logs, native reports and affected-object files in a private location outside the pack. Maester receives literal account labels and Graph objects. Choose `-RedactUserIdentity AllOutputs` for a separate masked run. Inspect the result before sharing. Group and resource names, identifiers, conditions, role names and free text may remain identifiable. Treat masked files as sensitive too.

The pack uses Maester transports for Graph, ARM and Resource Graph. It declares no tenant writes and sends no reference file to a separate service. Keep the report local.
