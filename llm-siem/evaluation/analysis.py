#!/usr/bin/env python3
"""
analysis.py - extra objective-3/4 metrics from the saved replay results.
No model calls. Run in the folder that holds replay_verdicts.jsonl and
window_scores.csv (the SIEM home folder, or the extracted export on a laptop).

  python3 analysis.py

First run downloads MITRE ATT&CK Enterprise (about 45 MB) to enterprise-attack.json.

Measures, per model:
  1. Severity accuracy (prioritization): window max severity vs a true severity per technique
  2. Speed: mean / median / p90 seconds per verdict
  3. Hallucination: technique IDs that don't exist or are deprecated, wrong names
     for real IDs, and tactic names given in place of technique names
  4. Consistency: same technique + same Wazuh rule across the 3 rounds, did the model
     give the same technique ID every time?
Also writes:
  overreliance_examples.csv  confident-and-wrong verdicts to quote in the report
  rubric_sample.csv          30 alerts, both models' summary + action, blind as A/B
  rubric_key.csv             which of A/B is which model (don't open until scored)
  analysis_results.json      all numbers above
"""
import csv, json, os, random, re, statistics, urllib.request
from collections import defaultdict

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ATTACK_FILE = "enterprise-attack.json"
SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_NAME = {v: k for k, v in SEV.items()}
TID_RE = re.compile(r"T\d{4}(?:\.\d{3})?", re.I)

# Ground-truth severity per technique (analyst judgment, documented in the report).
TRUE_SEV = {
    "T1003.008": 4,  # /etc/shadow and passwd dump
    "T1136.001": 3,  # new local account
    "T1110.001": 3,  # password guessing
    "T1070.001": 3,  # clear Windows event logs
    "T1547.001": 2,  # Run key persistence
    "T1053.003": 2,  # cron persistence
    "T1053.005": 2,  # scheduled task persistence
    "T1059.001": 2,  # PowerShell execution
    "T1005": 2,      # data from local system
    "T1087.001": 1, "T1083": 1, "T1057": 1, "T1018": 1,
    "T1016": 1, "T1033": 1, "T1082": 1,   # discovery
}
BENIGN_SEV = 1


def load_attack():
    if not os.path.exists(ATTACK_FILE):
        print("Downloading MITRE ATT&CK Enterprise ...")
        urllib.request.urlretrieve(ATTACK_URL, ATTACK_FILE)
    bundle = json.load(open(ATTACK_FILE, encoding="utf-8"))
    techniques, tactics = {}, set()
    for o in bundle["objects"]:
        if o.get("type") == "x-mitre-tactic":
            tactics.add(o["name"].lower())
        if o.get("type") != "attack-pattern":
            continue
        ext = next((r for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        techniques[ext["external_id"].upper()] = {
            "name": o["name"],
            "retired": bool(o.get("revoked") or o.get("x_mitre_deprecated")),
        }
    return techniques, tactics


def parse(raw):
    if not raw or raw.startswith("__ERROR__"):
        return None
    t = re.sub(r"```(?:json)?", "", raw)
    m = re.search(r"\{.*\}", t, re.S)
    if m:
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            pass
    # truncated JSON: pull the fields we need with regex
    out = {}
    for k in ("severity", "attack_technique", "summary", "recommended_action"):
        mm = re.search(rf'"{k}"\s*:\s*"([^"]*)', raw)
        if mm:
            out[k] = mm.group(1)
    return out or None


def classify_technique(text, techniques, tactics):
    """Return (ids, list of problem labels) for one attack_technique string."""
    s = str(text or "").strip()
    low = s.lower()
    if not s or low in ("none", "n/a") or low.startswith("none"):
        return [], []
    ids = [i.upper() for i in TID_RE.findall(s)]
    probs = []
    words = TID_RE.sub("", s).strip(" :-()[],.").lower()
    for i in ids:
        t = techniques.get(i)
        if t is None:
            probs.append(f"nonexistent_id:{i}")
        elif t["retired"]:
            probs.append(f"retired_id:{i}")
    if ids and words:
        valid = [techniques[i] for i in ids if i in techniques]
        names = set()
        for i in ids:
            if i in techniques:
                names.add(techniques[i]["name"].lower())
                parent = i.split(".")[0]
                if parent in techniques:
                    names.add(techniques[parent]["name"].lower())
        if valid and not any(n in low for n in names):
            if any(tac == words or tac in words for tac in tactics):
                probs.append("tactic_as_name")
            else:
                probs.append("wrong_name")
    if not ids:
        probs.append("no_id_given")
    return ids, probs


def main():
    techniques, tactics = load_attack()
    print(f"ATT&CK loaded: {len(techniques)} techniques, {len(tactics)} tactics")

    recs = [json.loads(l) for l in open("replay_verdicts.jsonl") if l.strip()]
    models = sorted({r["model"] for r in recs})
    for r in recs:
        r["v"] = parse(r["raw"]) or {}
    results = {}

    # ---- 2. speed ----
    for m in models:
        lat = sorted(r["latency_s"] for r in recs if r["model"] == m and not r["raw"].startswith("__ERROR__"))
        results.setdefault(m, {})["speed_s"] = {
            "mean": round(statistics.mean(lat), 2), "median": round(statistics.median(lat), 2),
            "p90": round(lat[int(len(lat) * 0.9) - 1], 2), "calls": len(lat)}

    # ---- 3. hallucination ----
    examples = []
    for m in models:
        c = defaultdict(int); n_named = 0
        for r in (x for x in recs if x["model"] == m):
            ids, probs = classify_technique(r["v"].get("attack_technique"), techniques, tactics)
            if ids or probs:
                n_named += 1
            kinds = {p.split(":")[0] for p in probs}
            for k in kinds:
                c[k] += 1
            if kinds & {"nonexistent_id", "retired_id", "wrong_name", "tactic_as_name"}:
                c["any_hallucination"] += 1
                examples.append({"model": m, "type": "hallucinated_technique", "problems": " ".join(probs),
                                 "rule": r["rule_id"], "rule_desc": r["rule_desc"], "label": r["label"],
                                 "severity": r["v"].get("severity"), "attack_technique": r["v"].get("attack_technique"),
                                 "summary": r["v"].get("summary")})
        results[m]["hallucination"] = {
            "verdicts_naming_a_technique": n_named,
            "any_hallucination": c["any_hallucination"],
            "rate": round(c["any_hallucination"] / n_named, 3) if n_named else None,
            "nonexistent_id": c["nonexistent_id"], "retired_id": c["retired_id"],
            "wrong_name_for_real_id": c["wrong_name"], "tactic_given_as_name": c["tactic_as_name"],
            "name_without_id": c["no_id_given"]}

    # ---- 1. severity accuracy (window level) ----
    rows = list(csv.DictReader(open("window_scores.csv")))
    for m in models:
        exact = over = under = 0; err = []
        for w in rows:
            if w["model"] != m or w["coverage_gap"] == "1":
                continue
            true = BENIGN_SEV if w["malicious"] == "0" else TRUE_SEV.get(w["label"].upper())
            pred = int(w["max_severity"] or 0)
            if not true or not pred:
                continue
            err.append(abs(pred - true))
            if pred == true: exact += 1
            elif pred > true: over += 1
            else: under += 1
        n = exact + over + under
        results[m]["severity"] = {"windows": n, "exact": exact, "over_called": over, "under_called": under,
                                  "exact_rate": round(exact / n, 3) if n else None,
                                  "mean_abs_error_levels": round(statistics.mean(err), 2) if err else None}

    # ---- 4. consistency across rounds ----
    for m in models:
        groups = defaultdict(list)
        for r in recs:
            if r["model"] == m and r["malicious"]:
                ids = TID_RE.findall(str(r["v"].get("attack_technique", "")))
                groups[(r["set"], r["label"], r["rule_id"])].append(ids[0].upper() if ids else "none")
        multi = {k: v for k, v in groups.items() if len(v) >= 2}
        same = sum(1 for v in multi.values() if len(set(v)) == 1)
        results[m]["consistency"] = {"repeated_groups": len(multi), "same_answer_every_time": same,
                                     "rate": round(same / len(multi), 3) if multi else None}

    # ---- overreliance: benign events called high/critical ----
    for r in recs:
        if not r["malicious"] and SEV.get(str(r["v"].get("severity", "")).lower(), 0) >= 3:
            examples.append({"model": r["model"], "type": "benign_called_" + str(r["v"].get("severity")).lower(),
                             "problems": "", "rule": r["rule_id"], "rule_desc": r["rule_desc"], "label": r["label"],
                             "severity": r["v"].get("severity"), "attack_technique": r["v"].get("attack_technique"),
                             "summary": r["v"].get("summary")})
    with open("overreliance_examples.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(examples[0])); w.writeheader(); w.writerows(examples)

    # ---- rubric sample: 30 alerts both models answered, blind A/B ----
    by_alert = defaultdict(dict)
    for r in recs:
        by_alert[r["alert_id"]][r["model"]] = r
    both = [a for a, d in by_alert.items() if all(m in d and d[m]["v"] for m in models)]
    random.seed(1119)
    pick = random.sample(both, min(30, len(both)))
    sample, key = [], []
    for i, a in enumerate(pick, 1):
        order = models[:]; random.shuffle(order)
        base = by_alert[a][order[0]]
        row = {"item": i, "rule": base["rule_id"], "rule_desc": base["rule_desc"],
               "true_label": base["label"] if base["malicious"] else "benign"}
        for tag, m in zip("AB", order):
            v = by_alert[a][m]["v"]
            row[f"{tag}_summary"] = v.get("summary", "")
            row[f"{tag}_action"] = v.get("recommended_action", "")
            row[f"{tag}_summary_score_1to5"] = ""
            row[f"{tag}_action_score_1to5"] = ""
        sample.append(row)
        key.append({"item": i, "A": order[0], "B": order[1]})
    with open("rubric_sample.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(sample[0])); w.writeheader(); w.writerows(sample)
    with open("rubric_key.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["item", "A", "B"]); w.writeheader(); w.writerows(key)

    json.dump(results, open("analysis_results.json", "w"), indent=2)

    # ---- print ----
    def line(label, fn):
        print(f"{label:38}" + "".join(f"{str(fn(m)):>14}" for m in models))
    print(f"\n{'':38}" + "".join(f"{m:>14}" for m in models))
    line("severity exact (prioritization)", lambda m: results[m]["severity"]["exact_rate"])
    line("  over-called / under-called", lambda m: f'{results[m]["severity"]["over_called"]}/{results[m]["severity"]["under_called"]}')
    line("  mean error (levels)", lambda m: results[m]["severity"]["mean_abs_error_levels"])
    line("hallucination rate", lambda m: results[m]["hallucination"]["rate"])
    line("  nonexistent IDs", lambda m: results[m]["hallucination"]["nonexistent_id"])
    line("  retired IDs", lambda m: results[m]["hallucination"]["retired_id"])
    line("  wrong name for real ID", lambda m: results[m]["hallucination"]["wrong_name_for_real_id"])
    line("  tactic given as name", lambda m: results[m]["hallucination"]["tactic_given_as_name"])
    line("consistency across rounds", lambda m: results[m]["consistency"]["rate"])
    line("speed mean s", lambda m: results[m]["speed_s"]["mean"])
    line("speed median s", lambda m: results[m]["speed_s"]["median"])
    print("\nWrote analysis_results.json, overreliance_examples.csv, rubric_sample.csv, rubric_key.csv")


if __name__ == "__main__":
    main()
