# Detection and Remediation Library

Detections for the threat actors that target life sciences, manufacturing, financial services, technology, and
government and education, each paired with the remediation that removes what it finds and the role that owns the fix.
Organized by threat actor and by industry, written in Sigma and Splunk SPL, and mapped to MITRE ATT&CK and MITRE
D3FEND.

Every entry starts from public threat reporting on an actor, not from a generic rule catalog. Some actors go after
anyone running an exposed service rather than a sector; they record who they target instead of an industry.

## How it is organized

Entries are keyed by **behavior**, because one behavior is shared by many actors and many industries. Actors and
industries are views over those entries, so a detection is written once.

| Layer | Where | What it holds |
| --- | --- | --- |
| Entry | `entries/<id>/` | The behavior, the discriminator, log sources, ATT&CK techniques, Sigma rules, SPL searches, D3FEND detect and remediate countermeasures, the owner of each action, sources, validation state |
| Actor | `actors/<id>.yml` | Aliases across vendors, motivation, clusters, reported relationships to other actors, industries targeted (with evidence and date) or, when reporting names no sector, who it targets, and each observed procedure linked to the entries that cover it, or marked as a gap |
| Industry | `industries/<id>.yml` | Subsectors, crown jewels, common platforms, and the actors relevant to the sector |
| Cluster | `clusters.yml` | Families of activity that group actors, such as ransomware as a service |
| Sources | `sources.yml` | One register of public sources, cited by ID everywhere else |

## Download

Each release attaches `detection_remediation_library_v<version>.zip` with:

* `sigma/` all Sigma rules
* `splunk/savedsearches.conf` every search as a saved search, shipped disabled, plus `macros.conf` and lookups
* `splunk/spl/` each search as a plain `.spl` file, and `splunk/spl/tstats/` the same search for CIM accelerated data
  models (Endpoint, Network Resolution, Web, Authentication, Change, Data Access)
* `navigator/` ATT&CK Navigator layers for each actor and each industry, colored by coverage
* `library.json` and `library.csv` everything in one file

### Publishing a release

Change `VERSION` in a pull request and merge it. The release workflow then validates the library, builds the
zip, and publishes release `v<VERSION>` with the zip attached; GitHub creates the tag as part of the release. If
that release already exists, the workflow does nothing.

To build it yourself:

```bash
pip install -r requirements.txt
python tools/validate.py
python tools/build.py
```

## Coverage

Each actor's procedures, the ATT&CK techniques they map to, and whether the library detects them. The Navigator
layers show the same thing in color. They are in the download and also in [`navigator/`](navigator/), so the
Navigator can open one straight from GitHub:
`https://mitre-attack.github.io/attack-navigator/#layerURL=` followed by the URL encoded raw link to the file at a
release tag, for example `https://raw.githubusercontent.com/apskis/detection-remediation-library/v0.7.1/navigator/actor_qilin.json`.
`build.py` writes that folder, and `validate.py` fails if it is out of date.

### Helix

Source: the [Helix case study](https://www.aparker.me/investigations/helix) and the public reporting it cites.

| Stage | ATT&CK | Coverage | Entry |
| --- | --- | --- | --- |
| Vishing call | T1566.004 | Remediation only | Help desk callback and phishing resistant MFA, in the harden steps |
| Credential relay | T1557 | Detected | `phishing_kit_backend_beacon` |
| Device code relay | T1528 | Detected | `entra_device_code_sign_in` |
| Attacker MFA device | T1098.005 | Detected | `okta_mfa_enrolled_after_failed_challenge`, `mfa_method_removed_then_registered` |
| Session cookie replay | T1550.004 | Gap (planned) | |
| Browser extension | T1176.001, T1539 | Detected | `browser_extension_sideloaded` |
| Sensitive keyword search | T1213.002 | Detected | `sharepoint_sensitive_keyword_search` |
| Scripted bulk access | T1530, T1567.002 | Detected | `sharepoint_bulk_access_scripted_client` |
| Notices deleted or hidden | T1070.008, T1564.008 | Detected | `mailbox_security_notice_suppression` |
| Residential proxies | T1090.002 | Gap (planned) | |
| Extortion | T1657 | Remediation only | Response steps in `sharepoint_bulk_access_scripted_client` |

### Storm-0940

Source: public reporting from Microsoft, Google and Wiz. No source names life sciences as a target; the actor is
included for its exposure through manufacturing and trusted vendor applications, and the actor file says so.

| Stage | ATT&CK | Coverage | Entry |
| --- | --- | --- | --- |
| Probing sign in and SSO flows | T1595 | Gap | Belongs in WAF and identity edge rate rules |
| Password spray | T1110.003 | Detected | `entra_password_spray_many_accounts` |
| Trusted vendor application sign in | T1078.004, T1199 | Detected | `entra_service_principal_secret_failure_then_success` |
| Tenant discovery through Graph | T1087.004 | Gap (planned) | |
| Credentials added to applications | T1098.001 | Detected | `entra_app_credential_added_or_role_self_assigned` |
| Application assigns itself a role | T1098.003 | Detected | `entra_app_credential_added_or_role_self_assigned` |
| Bulk Key Vault secret reads | T1555.006 | Detected | `keyvault_bulk_secret_reads` |
| Mail and data read through Graph | T1114.002 | Gap (planned) | |

### Qilin

Source: public reporting from HHS HC3, Cisco Talos, Trend Micro, Microsoft, Sophos, Group-IB, Halcyon, Blackpoint
and Acronis. Healthcare and diagnostics are named targets. Qilin is ransomware as a service, so procedures vary by
affiliate; the entries cover the endpoint steps that recur across reports.

| Stage | ATT&CK | Coverage | Entry |
| --- | --- | --- | --- |
| VPN login with valid credentials, no MFA | T1078, T1133 | Remediation only | MFA on every VPN, in the actor file |
| Edge device exploitation | T1190 | Remediation only | Patch and hide appliance management |
| Remote access tools | T1219.002 | Detected | `remote_access_tool_not_on_allowlist` |
| Local admin accounts | T1136.001 | Gap (planned) | |
| EDR killer drivers | T1685, T1068, T1543.003 | Detected | `kernel_driver_service_created_by_command` |
| Event logs cleared | T1685.005 | Detected | `windows_event_logs_cleared_by_command` |
| WDigest caching, Restricted Admin and RDP turned on | T1112, T1003.001, T1021.001 | Detected | `credential_caching_or_rdp_enabled_by_registry_command` |
| Browser passwords through a GPO logon script | T1555.003, T1484.001 | Gap (planned) | |
| Veeam credentials through encoded PowerShell | T1555 | Detected | `veeam_credentials_read_by_powershell_script` |
| Domain database copied | T1003.003 | Gap (planned) | |
| Encryptor spread with PsExec | T1021.002, T1570, T1569.002 | Detected | `remote_spread_with_psexec_or_share_preparation` |
| Data copied to cloud storage | T1567.002 | Detected | `cloud_storage_exfiltration_tool` |
| Shadow copies deleted, safe mode boot | T1490, T1688 | Detected | `shadow_copy_deletion_or_safe_mode_boot` |
| ESXi encryption | T1675, T1486 | Gap (planned) | |

### Vortex

Source: Unit 42's November 2026 report on Com affiliated vishing, which tracks the cluster as CL-CRI-1264 and says
it mainly targets healthcare, pharmaceutical and other medical organizations. No victims are named here.

| Stage | ATT&CK | Coverage | Entry |
| --- | --- | --- | --- |
| Vishing call as IT support | T1566.004 | Remediation only | Help desk verification and phishing resistant MFA, in the harden steps |
| Credential relay on a lure domain named for the target | T1557 | Detected | `org_named_lure_domain_lookup`, `phishing_kit_backend_beacon` |
| Attacker MFA device | T1098.005, T1078.004 | Detected | `mfa_registered_after_sign_in_from_new_ip`, `mfa_method_removed_then_registered` |
| Scripted file collection | T1059.006, T1213.002, T1530 | Detected | `sharepoint_bulk_access_scripted_client` |
| Scripted mailbox collection | T1114.002 | Gap (planned) | |
| Residential proxies | T1090.002 | Gap (planned) | |
| Extortion over Teams | T1534, T1657 | Remediation only | Response steps in `sharepoint_bulk_access_scripted_client` |

### The Gentlemen

Source: public reporting from Trend Micro, Group-IB, Check Point, Microsoft, ESET, Kaspersky, Unit 42, Sophos and
Acronis. Healthcare is among the three most targeted sectors; no source names other life sciences subsectors. Victims
are chosen by exposed FortiGate devices, so procedures vary by affiliate. No victims are named here.

| Stage | ATT&CK | Coverage | Entry |
| --- | --- | --- | --- |
| FortiGate exploitation (CVE-2024-55591) | T1190 | Remediation only | Patch and hide FortiGate management |
| VPN password guessing, no MFA | T1110.001, T1078, T1133 | Remediation only | MFA on every VPN, in the actor file |
| Network and domain discovery | T1018, T1046, T1087.002, T1069.002 | Gap (planned) | |
| Veeam credential theft | T1555 | Detected | `veeam_credential_database_queried` |
| LSASS and DPAPI credential theft | T1003.001 | Gap (planned) | |
| Remote access tools | T1219.002 | Detected | `remote_access_tool_not_on_allowlist` |
| RDP and Restricted Admin turned on | T1112, T1021.001 | Detected | `credential_caching_or_rdp_enabled_by_registry_command` |
| EDR killer drivers | T1685, T1068, T1543.003 | Detected | `kernel_driver_service_created_by_command` |
| Defender and firewall turned off | T1685, T1686.003 | Detected | `defender_or_firewall_disabled_by_command` |
| Locker spread through PsExec, WMI, tasks and services | T1021.002, T1570, T1569.002, T1047, T1021.006 | Detected | `remote_spread_with_psexec_or_share_preparation`, `gentlemen_locker_task_service_or_run_key` |
| Locker pushed by GPO and NETLOGON | T1484.001, T1570 | Detected | `gpo_or_netlogon_used_to_deploy_executable` |
| Locker persistence | T1053.005, T1547.001 | Detected | `gentlemen_locker_task_service_or_run_key` |
| Data copied out with Rclone, Restic or WinSCP | T1567.002, T1048 | Detected | `cloud_storage_exfiltration_tool` |
| Shadow copies deleted | T1490 | Detected | `shadow_copy_deletion_or_safe_mode_boot` |
| Event logs cleared | T1685.005 | Detected | `windows_event_logs_cleared_by_command` |
| ESXi encryption | T1486 | Gap (planned) | |

### MadPot agent team

Source: AWS's December 2026 MadPot findings. AWS watched one unnamed operator run a team of AI agents on a decoy AI
model server and does not name the operator, its targets or its motive; "MadPot agent team" is this library's
label. No industry is recorded, because the activity was seen on a decoy. The detections are for the owner of a
model server that someone else is using. The cross site scripting tasking, the agents' chat channel and the fraud
brainstorming have no ATT&CK technique that fits, so they are in the actor's summary only.

| Stage | ATT&CK | Coverage | Entry |
| --- | --- | --- | --- |
| Agents run on an exposed model server | T1496.001 | Detected | `model_server_reached_from_internet`, `model_prompt_attack_tasking` |
| Password guessing against FTP servers | T1110.001 | Gap (the order in the prompt is counted with the first row) | |
| Port finding with Telnet | T1595 | Gap (the order in the prompt is counted with the first row) | |

### MadPot MCP agent

Source: AWS's December 2026 MadPot findings, and the [exposed MCP servers case study](https://www.aparker.me/investigations/exposed-mcp-servers)
that weighs them. AWS assesses with moderate confidence that an autonomous AI agent worked one of its decoy MCP
servers and does not name who ran it; "MadPot MCP agent" is this library's label. No industry is recorded, because
the session was on a decoy. AWS does not say how the agent tried to move data out, so those attempts are in the
summary only.

| Stage | ATT&CK | Coverage | Entry |
| --- | --- | --- | --- |
| Credentials taken through an MCP tool | T1552 | Detected | `mcp_tool_calls_at_machine_pace` |
| Credentials tested | T1078.004 | Detected | `aws_key_used_then_cloud_discovery` |
| Second connection over SSH | T1021.004 | Gap (planned) | |
| Scheduled job persistence | T1053 | Gap (planned) | |
| S3, IAM and CloudFront mapped | T1580, T1087.004 | Detected | `aws_key_used_then_cloud_discovery` |
| Bedrock API key requested | T1098.001 | Detected | `bedrock_api_key_created` |

## Industries

Each industry file rates how much of a threat each actor is to the sector (high, medium or low) and says why. Each
actor file records the evidence for every link: **named target** (public reporting names the sector), **lure only**
(the sector appears only in lures) or **adjacent** (this library's analysis, explained in the note).

| Industry | High threat | Medium threat | Low threat |
| --- | --- | --- | --- |
| Life sciences and healthcare | Helix, Qilin, Vortex, The Gentlemen | Storm-0940 | |
| Manufacturing | Qilin, The Gentlemen, Storm-0940 | | Helix |
| Financial services | Helix | Qilin, The Gentlemen, Storm-0940 | |
| Technology and SaaS | Storm-0940 | Helix, The Gentlemen, Qilin | |
| Government and education | | Qilin, The Gentlemen, Storm-0940 | |

Vortex is reported only against healthcare and pharmaceutical organizations, and no source ties Helix to government
or education. The MadPot agent team and the MadPot MCP agent have no industry: they go after any exposed AI model server or MCP server. Most reporting names a sector without a subsector; those links apply to the whole sector.

## Connections

Actors connect in two ways, and the library keeps them apart.

- **Shared detections** are computed, not recorded: two actors are linked by every entry both link from their
  procedures. Shared tradecraft is not evidence of a relationship; most ransomware crews use PsExec and clear logs.
- **Reported relationships** are recorded in an actor's `related` list, once per pair, with a type (`split_from`,
  `rebrand_of`, `overlaps`, `shares_infrastructure`, `sells_access_to` or `affiliate_of`), a confidence and sources.

| Actors | Relationship | Confidence |
| --- | --- | --- |
| The Gentlemen, Qilin | Split from: the operators were the Qilin affiliate group ArmCorp | Moderate |
| Vortex, Helix | Overlaps, through the shared parent cluster UNC6671 | Low |

Each actor also lists one or more `clusters` from `clusters.yml`. An actor that moves between families, such as a
vishing crew that later deploys ransomware, lists both.

## Status

Version 0.11.0. Every Sigma rule passes `sigma check` and converts to SPL. Log field names were checked against vendor
documentation. Every entry has validation state `lab_tested`: in December 2026 the whole library was installed in
Splunk Enterprise 10.6 (free trial, run in Docker inside a Claude Code cloud container) as the bundle ships, macros,
lookups and saved searches included. Each SPL search parsed, ran and fired on synthetic events built from the cited
reporting, and each tstats variant parsed and ran against stand in data models with CIM names. That testing fixed
two searches that fired but reported the wrong detail. **No search has been run against production data yet**, so
the Sigma rules stay `experimental`. Synthetic events show a search can fire, not how noisy it is in your
environment, so treat thresholds as starting points. The Veeam PowerShell entry added in 0.11.0 was lab tested the same way in Splunk Enterprise 10.9.

## Adding to the library

1. Add any new public source to `sources.yml`.
2. Write the entry in `entries/<id>/`: `entry.yml`, one or more Sigma files, and one or more `.spl` files. Every SPL
   search starts with a `drl_` macro from `splunk/macros.conf`, and every SPL search has a twin named
   `<search>_tstats.spl` that reads CIM accelerated data models with `| tstats summariesonly=true`. Its
   `tstats_note` says which data model fields it needs and what it cannot see that the index search can.
3. Link the entry from the actor's procedures, and add the actor to the industry if it is new.
4. Run `python tools/validate.py`. It checks the schemas, every cross reference, every ATT&CK and D3FEND ID against
   the pinned MITRE data in `data/`, and that Sigma tags match the entry.

## Rules

1. Nothing here identifies an employer, its systems, customers or people.
2. Public sources only, each cited. No licensed feed content, no TLP AMBER or RED material.
3. Indicators appear only if already public, with their source.
4. Detection and remediation only: no working attack techniques, payloads or prompts.
5. Owners are roles, never named people.

## License

Licensed under the [Detection Rule License (DRL) 1.1](LICENSE), the license used by the Sigma rule repository.
You may use, change and share the rules, including commercially. If you share them, keep each rule's `author`
field, a link to this repository, and a note that they are under the DRL. If you run them, alerts they produce
must keep the author. Every Sigma rule carries `license: DRL-1.1`, and every Splunk saved search names its author
and license in its description.
