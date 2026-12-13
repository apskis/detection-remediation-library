#!/usr/bin/env python3
"""Validate the library: schemas, cross references, ATT&CK and D3FEND IDs, and Sigma rule structure.

Exit code 0 when clean, 1 when any error is found. Warnings do not fail the run.
"""
import json
import re
import sys
import uuid

import jsonschema
from lib import ROOT, load_library, load_sigma_docs, strip_private

errors, warnings = [], []


def err(msg):
    errors.append(msg)


def warn(msg):
    warnings.append(msg)


def schema(name):
    return json.load(open(ROOT / "schema" / f"{name}.schema.json"))


def check_schema(obj, name, label):
    v = jsonschema.Draft202012Validator(schema(name), format_checker=jsonschema.FormatChecker())
    for e in v.iter_errors(strip_private(obj)):
        path = "/".join(str(p) for p in e.absolute_path)
        err(f"{label}: schema: {path}: {e.message}")


def norm_dates(obj):
    """YAML turns 2026-12-03 into a date object; the schema expects strings."""
    if isinstance(obj, dict):
        return {k: norm_dates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [norm_dates(v) for v in obj]
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj


def main():
    lib = load_library()
    sources, attack, d3fend = lib["sources"], lib["attack"], lib["d3fend"]

    check_schema(norm_dates(sources), "sources", "sources.yml")

    def check_sources(ids, label):
        for s in ids or []:
            if s not in sources:
                err(f"{label}: unknown source '{s}'")

    def check_attack(ids, label):
        for t in ids or []:
            if t not in attack:
                err(f"{label}: ATT&CK {t} not in pinned ATT&CK data")

    def check_d3(ids, label):
        for t in ids or []:
            if t not in d3fend:
                err(f"{label}: D3FEND {t} not in pinned D3FEND data")

    industries = lib["industries"]
    subsectors = {i: {s["id"] for s in ind["subsectors"]} for i, ind in industries.items()}
    for iid, ind in industries.items():
        label = f"industries/{ind['_file'].name}"
        check_schema(norm_dates(ind), "industry", label)
        if ind["_file"].stem != iid:
            err(f"{label}: file name must match id")
        for a in ind.get("actors", []):
            if a["actor"] not in lib["actors"]:
                err(f"{label}: unknown actor '{a['actor']}'")

    sigma_ids = {}
    for eid, e in lib["entries"].items():
        label = f"entries/{eid}"
        check_schema(norm_dates(e), "entry", label)
        if e["_dir"].name != eid:
            err(f"{label}: directory name must match id")
        check_attack(e.get("attack"), label)
        check_d3(e["detect"].get("d3fend"), label)
        for phase in ("contain", "harden"):
            for a in e["remediate"].get(phase, []):
                check_d3(a.get("d3fend"), f"{label}: remediate.{phase}")
                check_sources(a.get("sources"), f"{label}: remediate.{phase}")
        check_sources(e.get("sources"), label)
        for a in e.get("actors", []):
            if a not in lib["actors"]:
                err(f"{label}: unknown actor '{a}'")
        for i in e.get("industries", []):
            if i not in industries:
                err(f"{label}: unknown industry '{i}'")

        listed = (set(e["detect"]["sigma"]) | {s["file"] for s in e["detect"]["spl"]}
                  | {s["tstats"] for s in e["detect"]["spl"] if s.get("tstats")} | {"entry.yml"})
        on_disk = {p.name for p in e["_dir"].iterdir() if p.is_file()}
        for f in sorted(listed - on_disk):
            err(f"{label}: listed file missing: {f}")
        for f in sorted(on_disk - listed):
            err(f"{label}: file on disk not listed in entry.yml: {f}")

        entry_attack = {t.lower() for t in e.get("attack", [])}
        for sf in e["detect"]["sigma"]:
            p = e["_dir"] / sf
            if not p.exists():
                continue
            docs = load_sigma_docs(p)
            names = {d["name"] for d in docs if "name" in d}
            for d in docs:
                rl = f"{label}/{sf}: '{d.get('title')}'"
                if d.get("license") != "DRL-1.1":
                    err(f"{rl}: license must be DRL-1.1")
                for k in ("title", "id", "status", "author", "date"):
                    if k not in d:
                        err(f"{rl}: missing {k}")
                try:
                    uuid.UUID(str(d.get("id")))
                except ValueError:
                    err(f"{rl}: id is not a UUID")
                if d.get("id") in sigma_ids:
                    err(f"{rl}: duplicate Sigma id, also in {sigma_ids[d['id']]}")
                sigma_ids[d.get("id")] = rl
                if "correlation" in d:
                    for r in d["correlation"].get("rules", []):
                        if r not in names:
                            err(f"{rl}: correlation references unknown rule name '{r}'")
                elif "detection" not in d or "logsource" not in d:
                    err(f"{rl}: needs logsource and detection")
                # Rules meant to alert (those with tags) must only tag techniques the entry claims,
                # and tactic tags must be current ATT&CK tactics that one of the tagged techniques belongs to.
                tags = d.get("tags", [])
                tagged_techs = []
                for t in tags:
                    m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t)
                    if m:
                        tagged_techs.append(m.group(1).upper())
                        if m.group(1) not in entry_attack:
                            err(f"{rl}: tag {t} not in entry attack list")
                tech_tactics = {ta for tt in tagged_techs for ta in lib["attack_technique_tactics"].get(tt, [])}
                for t in tags:
                    m = re.fullmatch(r"attack\.([a-z][a-z-]+)", t)
                    if not m:
                        continue
                    if m.group(1) not in lib["attack_tactics"]:
                        err(f"{rl}: tag {t} is not a current ATT&CK tactic")
                    elif tagged_techs and m.group(1) not in tech_tactics:
                        err(f"{rl}: tactic tag {t} does not match the tactics of {', '.join(tagged_techs)}")
        for s in e["detect"]["spl"]:
            p = e["_dir"] / s["file"]
            if p.exists():
                text = p.read_text()
                if not re.match(r"\s*\(?`drl_[a-z0-9_]+`", text):
                    err(f"{label}/{s['file']}: SPL must start with a drl_ data source macro")
                for m in re.findall(r"`(drl_[a-z0-9_]+)`", text):
                    if f"[{m}]" not in (ROOT / "splunk/macros.conf").read_text():
                        err(f"{label}/{s['file']}: macro {m} not defined in splunk/macros.conf")
            tp = e["_dir"] / s.get("tstats", "")
            if s.get("tstats") and tp.exists():
                text = tp.read_text()
                if not re.match(r"\s*\|\s*tstats\s", text):
                    err(f"{label}/{s['tstats']}: tstats variant must start with | tstats")
                if "summariesonly=true" not in text.split("\n", 1)[0]:
                    err(f"{label}/{s['tstats']}: tstats variant must read accelerated summaries (summariesonly=true)")
                if "datamodel=" not in text:
                    err(f"{label}/{s['tstats']}: tstats variant must name a data model")
                if "`drl_" in text:
                    err(f"{label}/{s['tstats']}: tstats variant reads data models, not drl_ index macros")

    for c in lib["clusters"].values():
        if set(c) != {"id", "name", "summary"}:
            err(f"clusters.yml: '{c.get('id')}' needs exactly id, name and summary")
    seen_pairs = set()
    for aid, a in lib["actors"].items():
        label = f"actors/{a['_file'].name}"
        check_schema(norm_dates(a), "actor", label)
        if a["_file"].stem != aid:
            err(f"{label}: file name must match id")
        check_sources(a.get("sources"), label)
        for al in a.get("aliases", []):
            check_sources(al.get("sources"), f"{label}: alias {al['name']}")
        for c in a.get("clusters", []):
            if c not in lib["clusters"]:
                err(f"{label}: unknown cluster '{c}'")
        for r in a.get("related", []):
            check_sources(r.get("sources"), f"{label}: related {r['actor']}")
            if r["actor"] not in lib["actors"] or r["actor"] == aid:
                err(f"{label}: related actor '{r['actor']}' must be another actor in the library")
                continue
            pair = frozenset((aid, r["actor"]))
            if pair in seen_pairs:
                err(f"{label}: relationship with '{r['actor']}' is recorded twice; keep it on one actor")
            seen_pairs.add(pair)
        if not a.get("industries") and not a.get("targets"):
            err(f"{label}: an actor with no industries needs a targets note saying who it goes after")
        for ind in a.get("industries", []):
            check_sources(ind.get("sources"), f"{label}: industry")
            if ind["industry"] not in industries:
                err(f"{label}: unknown industry '{ind['industry']}'")
            for s in ind.get("subsectors", []):
                if s not in subsectors.get(ind["industry"], set()):
                    err(f"{label}: unknown subsector '{s}' for {ind['industry']}")
        covered = set()
        for pr in a.get("procedures", []):
            pl = f"{label}: procedure '{pr['stage']}'"
            check_attack(pr.get("attack"), pl)
            check_sources(pr.get("sources"), pl)
            for en in pr.get("entries", []):
                if en not in lib["entries"]:
                    err(f"{pl}: unknown entry '{en}'")
                covered.add(en)
            if pr["coverage"] == "detected" and not pr.get("entries"):
                err(f"{pl}: coverage 'detected' needs at least one entry")
            if pr["coverage"] != "detected" and not pr.get("gap_note"):
                err(f"{pl}: coverage '{pr['coverage']}' needs a gap_note")
        for eid, e in lib["entries"].items():
            if aid in e.get("actors", []) and eid not in covered:
                warn(f"{label}: entry '{eid}' names this actor but no procedure links to it")
            if eid in covered and aid not in e.get("actors", []):
                err(f"{label}: procedure links entry '{eid}' but the entry does not list actor '{aid}'")

    from build import navigator_layers
    attack_version = json.load(open(ROOT / "data/attack_ids.json"))["attack_version"]
    want = navigator_layers(lib, attack_version)
    nav = ROOT / "navigator"
    have = {p.name for p in nav.glob("*.json")} if nav.is_dir() else set()
    for f in sorted(set(want) - have):
        err(f"navigator/{f} is missing: run python tools/build.py")
    for f in sorted(have - set(want)):
        err(f"navigator/{f} has no actor or industry behind it: run python tools/build.py")
    for f in sorted(set(want) & have):
        if (nav / f).read_text() != want[f]:
            err(f"navigator/{f} is out of date: run python tools/build.py")

    for w in warnings:
        print(f"WARN  {w}")
    for e in errors:
        print(f"ERROR {e}")
    n = lib["entries"]
    print(f"\n{len(n)} entries, {len(lib['actors'])} actors, {len(industries)} industries, "
          f"{sum(len(e['detect']['sigma']) for e in n.values())} Sigma files, "
          f"{sum(len(e['detect']['spl']) for e in n.values())} SPL searches, "
          f"{sum(1 for e in n.values() for s in e['detect']['spl'] if s.get('tstats'))} tstats variants: "
          f"{len(errors)} errors, {len(warnings)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
