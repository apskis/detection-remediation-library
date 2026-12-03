#!/usr/bin/env python3
"""Refresh the pinned ATT&CK and D3FEND ID lists in data/ from MITRE's public GitHub repositories."""
import datetime
import json
import re
import urllib.request

from lib import ROOT

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
D3FEND_URL = "https://raw.githubusercontent.com/d3fend/d3fend-ontology/master/src/ontology/d3fend-protege.ttl"


def main():
    today = datetime.date.today().isoformat()
    bundle = json.load(urllib.request.urlopen(ATTACK_URL))
    tech, tactics, technique_tactics, version = {}, {}, {}, None
    for o in bundle["objects"]:
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version")
        if o.get("type") == "x-mitre-tactic" and not o.get("x_mitre_deprecated"):
            tactics[o["x_mitre_shortname"]] = o["name"]
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    tech[r["external_id"]] = o["name"]
                    technique_tactics[r["external_id"]] = sorted(p["phase_name"] for p in o.get("kill_chain_phases", []))
    json.dump({"source": "mitre-attack/attack-stix-data enterprise-attack.json", "attack_version": version,
               "retrieved": today, "tactics": tactics, "techniques": tech, "technique_tactics": technique_tactics}, open(ROOT / "data/attack_ids.json", "w"), indent=1, sort_keys=True)

    ttl = urllib.request.urlopen(D3FEND_URL).read().decode()
    d3 = {}
    for block in re.split(r"\n(?=:\S+ (?:rdf:type|a) )", ttl):
        i, l = re.search(r'd3fend-id "(D3-[^"]+)"', block), re.search(r'rdfs:label "([^"]+)"', block)
        if i and l:
            d3[i.group(1)] = l.group(1)
    json.dump({"source": "d3fend/d3fend-ontology src/ontology/d3fend-protege.ttl (master)", "retrieved": today,
               "techniques": d3}, open(ROOT / "data/d3fend_ids.json", "w"), indent=1, sort_keys=True)
    print(f"ATT&CK {version}: {len(tech)} techniques; D3FEND: {len(d3)} techniques")


if __name__ == "__main__":
    main()
