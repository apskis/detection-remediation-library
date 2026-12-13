"""Shared loaders for the validator and the build."""
from pathlib import Path
import json
import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_sigma_docs(path):
    with open(path, encoding="utf-8") as f:
        return [d for d in yaml.safe_load_all(f) if d]


def load_library():
    lib = {
        "sources": load_yaml(ROOT / "sources.yml"),
        "entries": {},
        "actors": {},
        "industries": {},
        "clusters": {c["id"]: c for c in load_yaml(ROOT / "clusters.yml")},
        "attack": json.load(open(ROOT / "data/attack_ids.json"))["techniques"],
        "attack_tactics": json.load(open(ROOT / "data/attack_ids.json"))["tactics"],
        "attack_technique_tactics": json.load(open(ROOT / "data/attack_ids.json"))["technique_tactics"],
        "d3fend": json.load(open(ROOT / "data/d3fend_ids.json"))["techniques"],
        "version": (ROOT / "VERSION").read_text().strip(),
    }
    for p in sorted((ROOT / "entries").glob("*/entry.yml")):
        e = load_yaml(p)
        e["_dir"] = p.parent
        lib["entries"][e["id"]] = e
    for p in sorted((ROOT / "actors").glob("*.yml")):
        a = load_yaml(p)
        a["_file"] = p
        lib["actors"][a["id"]] = a
    for p in sorted((ROOT / "industries").glob("*.yml")):
        i = load_yaml(p)
        i["_file"] = p
        lib["industries"][i["id"]] = i
    return lib


def strip_private(obj):
    """Drop keys that start with an underscore (loader bookkeeping) for JSON output."""
    if isinstance(obj, dict):
        return {k: strip_private(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [strip_private(v) for v in obj]
    return obj
