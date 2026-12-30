# Attack surface operating model

1. Asset owner approves exact IPs/domains, scan window, permitted methods and exclusions.
2. Scan operator uses a conservative Nmap profile on approved targets only.
3. Export Nmap XML (`-oX`) and retain scan timestamp and tool version.
4. Ingest XML into normalized inventory.
5. Compare with the last accepted baseline.
6. Investigate newly exposed services and metadata changes.
7. Validate service ownership and business need.
8. Assign remediation or formally accept risk.
9. Retest and update the baseline.

Example conservative Nmap command for an approved lab target:
`nmap -sT -sV --version-light -T2 --top-ports 100 -oX approved-lab.xml <approved-host>`
Do not use this command outside written scope. Do not use evasion or denial-of-service options.

## Risk interpretation
A newly observed open port is an exposure change, not proof of vulnerability. Prioritize using external reachability, asset criticality, service purpose, patch state, identity controls and known vulnerabilities.
