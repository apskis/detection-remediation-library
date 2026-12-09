# Detection and Remediation Library

Detections for the threat actors that target life sciences, each paired with the remediation that removes what it
finds and the role that owns the fix. Organized by threat actor and by industry, written in Sigma and Splunk SPL,
and mapped to MITRE ATT&CK and MITRE D3FEND.

Every entry starts from public threat reporting on a named actor, not from a generic rule catalog.

## How it is organized

Entries are keyed by **behavior**, because one behavior is shared by many actors and many industries. Actors and
industries are views over those entries, so a detection is written once.

| Layer | Where | What it holds |
| --- | --- | --- |
| Entry | `entries/<id>/` | The behavior, the discriminator, log sources, ATT&CK techniques, Sigma rules, SPL searches, D3FEND detect and remediate countermeasures, the owner of each action, sources, validation state |
| Actor | `actors/<id>.yml` | Aliases across vendors, motivation, industries targeted (with evidence and date), and each observed procedure linked to the entries that cover it, or marked as a gap |
| Industry | `industries/<id>.yml` | Subsectors, crown jewels, common platforms, and the actors relevant to the sector |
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
layers in the download show the same thing in color.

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

## Status

Version 0.2.0. Every Sigma rule passes `sigma check` and converts to SPL. Log field names were checked against vendor
documentation. **No search has been run against production data yet**, so each entry is marked `experimental` with
validation state `syntax_checked`. Treat thresholds as starting points.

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
