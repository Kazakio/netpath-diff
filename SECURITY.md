# Security Policy

`netpath-diff` runs completely offline against local configuration snapshots. It never connects to live routers or firewalls.

- Scrub secrets, SNMP community strings, and pre-shared keys from production configs before storing them in any git repository.
- Use this as a pre-change safety check alongside normal peer review and lab validation.
