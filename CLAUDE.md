# Working in this repo

## Changes go through pull requests

Never push to `main`. Put every change on its own branch, open a pull request against `main`, and merge only when
April asks.

## Keep in mind

- Follow the Rules in `README.md`.
- Never copy anything from `threat-investigations/investigations/<slug>/evidence/` into this repo. Use the published
  case study and the public sources it cites.
- Run `python tools/validate.py` before every commit; it must report 0 errors.
- When a D3FEND or ATT&CK mapping does not fit, leave it out rather than force it. Check definitions in
  `data/d3fend_ids.json` and `data/attack_ids.json`, and refresh them with `python tools/refresh_mitre.py`.
- Validation states: `lab_tested` once its searches have fired in a lab Splunk on synthetic events built from the cited
  reporting; `production_tested` only after it has run against real data. Say how and where in `validation.notes`,
  without naming the organization.
