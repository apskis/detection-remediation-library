Detection and Remediation Library v{version}
Life sciences threat actors: detections in Sigma and Splunk SPL (index and accelerated tstats), each paired
with its remediation.

WHAT IS IN HERE
  sigma/                  Sigma rules (status experimental). Some files hold correlation rules with their base rules.
  splunk/savedsearches.conf  Every SPL search as a saved search. All ship disabled.
  splunk/macros.conf      Data source macros (drl_okta, drl_o365, drl_entra_signin, ...). Edit these first.
  splunk/lookups/         drl_device_code_allowlist.csv (device code search), drl_rmm_allowlist.csv
                          (approved remote access tools, lowercase process names), and drl_org_names.csv
                          plus drl_org_domains.csv (your brand tokens and your own domains, for the lure
                          domain search; fill both before enabling it), and drl_model_servers.csv (your
                          self hosted model servers that listen on a port other than Ollama's 11434),
                          and drl_veeam_servers.csv (your Veeam backup servers, for the tstats variant of
                          the Veeam PowerShell search).
  splunk/spl/             The same searches as plain .spl files, to paste into the search bar.
  splunk/spl/tstats/      Every search again, written for CIM accelerated data models with tstats. Use these
                          when your data is mapped to the CIM and the data models are accelerated. Each saved
                          search named "(tstats)" says in its description what it needs mapped.
  navigator/              ATT&CK Navigator layers: one per actor, one per industry. Green is detected,
                          amber is remediation only, red is a planned gap.
  library.json            Everything: entries, remediation, owners, actors, industries, sources.
  library.csv             One row per entry, for a spreadsheet.

SPLUNK INSTALL
  1. Copy macros.conf, savedsearches.conf and lookups/ into an app, for example
     $SPLUNK_HOME/etc/apps/drl/local/ and $SPLUNK_HOME/etc/apps/drl/lookups/.
  2. Edit macros.conf so each macro points at your index and sourcetype.
  3. Run each search by hand over a few days of data, tune thresholds, then enable it.
  4. Pick one variant per search: the index search (reads raw events through the macros) or the tstats search
     (reads accelerated data model summaries, much faster, but sees only the fields the CIM carries).
     Enable one, not both, or you will get every alert twice.

SIGMA
  Convert with sigma-cli, for example:  sigma convert -t splunk -p splunk_windows sigma/
  The hand written SPL in splunk/ is preferred for correlations, because it keeps event order and sliding windows.

STATUS
  Every rule is syntax checked and converts cleanly. Every SPL search was installed and run in Splunk Enterprise 10.6
  (free trial, in Docker inside a Claude Code cloud container) and fired on synthetic events built from the cited
  reporting; the tstats variants ran against stand in CIM data models. None has been run against production data
  yet; see the validation field of each entry in library.json. Treat thresholds as starting points.

SOURCES
  Public reporting only. Each entry lists its sources in library.json.

LICENSE
  Detection Rule License (DRL) 1.1, in LICENSE. If you share these rules, keep the author field, a link to
  https://github.com/apskis/detection-remediation-library and a note that they are under the DRL. If you run them,
  keep the author in the alerts they produce; each saved search description already carries it.
