#!/usr/bin/env python3
"""Build the downloadable bundle in dist/.

Output: dist/detection_remediation_library_v<version>.zip plus a SHA256SUMS file. The zip holds:
  sigma/                 every Sigma rule file
  splunk/                savedsearches.conf (all searches, disabled), macros.conf, lookups/, one .spl per search,
                         and spl/tstats/ with the same searches for CIM accelerated data models
  navigator/             ATT&CK Navigator layers per actor and per industry
  library.json           entries, actors, industries and sources in one file
  library.csv            one row per entry
  README.txt             install notes
  LICENSE                Detection Rule License 1.1
"""
import csv
import hashlib
import io
import json
import shutil
import sys
import zipfile

from lib import ROOT, load_library, strip_private

AUTHOR = "April Parker"
REPO_URL = "https://github.com/apskis/detection-remediation-library"

COLORS = {"detected": "#2e7d32", "remediation_only": "#f9a825", "gap": "#c62828"}
SCORES = {"detected": 2, "remediation_only": 1, "gap": 0}


def jsonable(obj):
    if isinstance(obj, dict):
        return {k: jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [jsonable(v) for v in obj]
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj


def conf_search(spl):
    """Format SPL for a .conf value: one physical line per SPL line, continued with a backslash."""
    lines = [l.rstrip() for l in spl.strip().splitlines() if l.strip()]
    return " \\\n".join(lines)


def savedsearches(lib):
    out = ["# Detection and Remediation Library v" + lib["version"],
           "# Every search ships disabled. Review the macros in macros.conf, test each search, then enable it.",
           ""]
    for e in lib["entries"].values():
        for s in e["detect"]["spl"]:
            spl = (e["_dir"] / s["file"]).read_text()
            desc = (f"{e['title']}. ATT&CK {', '.join(e['attack'])}. Entry {e['id']}. "
                    f"Author: {AUTHOR}. License: Detection Rule License 1.1. {REPO_URL}")
            out += [
                f"[{s['name']}]",
                f"description = {desc}",
                f"search = {conf_search(spl)}",
                f"cron_schedule = {s.get('schedule', '*/30 * * * *')}",
                f"dispatch.earliest_time = {s.get('earliest', '-60m')}",
                "dispatch.latest_time = now",
                "enableSched = 0",
                "disabled = 1",
                "alert_type = number of events",
                "alert_comparator = greater than",
                "alert_threshold = 0",
                "alert.track = 1",
                "alert.severity = 4",
                "",
            ]
            if s.get("tstats"):
                tspl = (e["_dir"] / s["tstats"]).read_text()
                note = f" Data model variant: {s['tstats_note'].strip()}" if s.get("tstats_note") else " Data model variant."
                out += [
                    f"[{s['name']} (tstats)]",
                    f"description = {desc}{note}",
                    f"search = {conf_search(tspl)}",
                    f"cron_schedule = {s.get('schedule', '*/30 * * * *')}",
                    f"dispatch.earliest_time = {s.get('earliest', '-60m')}",
                    "dispatch.latest_time = now",
                    "enableSched = 0",
                    "disabled = 1",
                    "alert_type = number of events",
                    "alert_comparator = greater than",
                    "alert_threshold = 0",
                    "alert.track = 1",
                    "alert.severity = 4",
                    "",
                ]
    return "\n".join(out)


def layer(name, description, techniques, attack_version):
    major = attack_version.split(".")[0]
    return {
        "name": name,
        "versions": {"attack": major, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "sorting": 3,
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": [COLORS["gap"], COLORS["remediation_only"], COLORS["detected"]], "minValue": 0, "maxValue": 2},
        "legendItems": [
            {"label": "Detected by a library entry", "color": COLORS["detected"]},
            {"label": "Remediation only (no telemetry to detect)", "color": COLORS["remediation_only"]},
            {"label": "Gap (planned)", "color": COLORS["gap"]},
        ],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def technique_rows(procedures):
    """Merge procedures per technique, keeping the best coverage seen."""
    by_t = {}
    for actor_id, pr in procedures:
        for t in pr["attack"]:
            row = by_t.setdefault(t, {"coverage": "gap", "notes": [], "entries": set()})
            if SCORES[pr["coverage"]] > SCORES[row["coverage"]]:
                row["coverage"] = pr["coverage"]
            row["notes"].append(f"{actor_id}: {pr['stage']}")
            row["entries"].update(pr.get("entries", []))
    out = []
    parents_needed = set()
    for t, row in sorted(by_t.items()):
        if "." in t:
            parents_needed.add(t.split(".")[0])
        comment = "; ".join(row["notes"])
        if row["entries"]:
            comment += ". Entries: " + ", ".join(sorted(row["entries"]))
        out.append({"techniqueID": t, "score": SCORES[row["coverage"]], "color": COLORS[row["coverage"]],
                    "comment": comment, "enabled": True, "showSubtechniques": False})
    for p in sorted(parents_needed - set(by_t)):
        out.append({"techniqueID": p, "enabled": True, "showSubtechniques": True})
    for row in out:
        if row["techniqueID"] in parents_needed:
            row["showSubtechniques"] = True
    return out


def navigator_layers(lib, attack_version):
    """Every Navigator layer as {file name: JSON text}. build.py writes them to dist/ and to navigator/ in the repo,
    where the site links to them by release tag; validate.py checks that the committed copies are current."""
    ver = lib["version"]
    out = {}
    for aid, a in lib["actors"].items():
        techs = technique_rows([(aid, pr) for pr in a["procedures"]])
        out[f"actor_{aid}.json"] = json.dumps(
            layer(f"{a['name']}: library coverage", f"{a['summary'].strip()} Library v{ver}.", techs, attack_version), indent=2) + "\n"
    for iid, ind in lib["industries"].items():
        procs = [(x["actor"], pr) for x in ind["actors"] for pr in lib["actors"][x["actor"]]["procedures"]]
        techs = technique_rows(procs)
        out[f"industry_{iid}.json"] = json.dumps(
            layer(f"{ind['name']}: actor techniques and library coverage",
                  f"Techniques used by actors relevant to {ind['name'].lower()}. Library v{ver}.", techs, attack_version), indent=2) + "\n"
    return out


def main():
    lib = load_library()
    ver = lib["version"]
    attack_version = json.load(open(ROOT / "data/attack_ids.json"))["attack_version"]
    name = f"detection_remediation_library_v{ver}"
    dist = ROOT / "dist"
    stage = dist / name
    if stage.exists():
        shutil.rmtree(stage)
    for d in ("sigma", "splunk/spl", "splunk/spl/tstats", "splunk/lookups", "navigator"):
        (stage / d).mkdir(parents=True)
    (ROOT / "navigator").mkdir(exist_ok=True)
    for p in (ROOT / "navigator").glob("*.json"):
        p.unlink()

    for e in lib["entries"].values():
        for f in e["detect"]["sigma"]:
            shutil.copy(e["_dir"] / f, stage / "sigma" / f)
        for s in e["detect"]["spl"]:
            shutil.copy(e["_dir"] / s["file"], stage / "splunk/spl" / s["file"])
            if s.get("tstats"):
                shutil.copy(e["_dir"] / s["tstats"], stage / "splunk/spl/tstats" / s["tstats"])
    (stage / "splunk/savedsearches.conf").write_text(savedsearches(lib))
    shutil.copy(ROOT / "splunk/macros.conf", stage / "splunk/macros.conf")
    for p in (ROOT / "splunk/lookups").iterdir():
        shutil.copy(p, stage / "splunk/lookups" / p.name)

    for fname, text in navigator_layers(lib, attack_version).items():
        (stage / "navigator" / fname).write_text(text)
        (ROOT / "navigator" / fname).write_text(text)

    data = jsonable(strip_private({
        "version": ver, "attack_version": attack_version,
        "entries": list(lib["entries"].values()), "actors": list(lib["actors"].values()),
        "industries": list(lib["industries"].values()), "clusters": list(lib["clusters"].values()),
        "sources": lib["sources"],
    }))
    (stage / "library.json").write_text(json.dumps(data, indent=2))

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "title", "status", "attack", "d3fend_detect", "d3fend_remediate", "owners", "actors",
                "industries", "sigma_files", "spl_searches", "validation"])
    for e in lib["entries"].values():
        actions = e["remediate"]["contain"] + e["remediate"]["harden"]
        w.writerow([e["id"], e["title"], e["status"], " ".join(e["attack"]), " ".join(e["detect"]["d3fend"]),
                    " ".join(sorted({d for a in actions for d in a.get("d3fend", [])})),
                    "; ".join(sorted({a["owner"] for a in actions})), " ".join(e["actors"]), " ".join(e["industries"]),
                    " ".join(e["detect"]["sigma"]), "; ".join(s["name"] for s in e["detect"]["spl"]),
                    e["validation"]["state"]])
    (stage / "library.csv").write_text(buf.getvalue())

    shutil.copy(ROOT / "LICENSE", stage / "LICENSE")
    shutil.copy(ROOT / "docs/BUNDLE_README.txt", stage / "README.txt")
    (stage / "README.txt").write_text((stage / "README.txt").read_text().replace("{version}", ver))

    zpath = dist / f"{name}.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(stage.rglob("*")):
            if p.is_file():
                info = zipfile.ZipInfo(str(p.relative_to(dist)), date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, p.read_bytes())
    digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
    (dist / "SHA256SUMS").write_text(f"{digest}  {zpath.name}\n")
    print(f"built {zpath.relative_to(ROOT)} ({zpath.stat().st_size} bytes) sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
