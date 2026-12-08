#!/usr/bin/env python3
"""
replay_score.py - LLM-SIEM evaluation (objectives 3 and 4), Mistral vs Claude.

Takes the real Wazuh alerts that fired inside each labeled manifest window,
sends every alert to each model with the SAME prompt as custom-llm.py, and
scores the verdicts against the manifest labels.

Runs on the SIEM Server as root (alerts are root-only). Stdlib only.

  # 1) see agent names in the alert files
  sudo python3 replay_score.py --list-agents \
      --alerts /var/ossec/logs/alerts/2026/Nov/ossec-alerts-06.json \
               /var/ossec/logs/alerts/alerts.json

  # 2) dry run: show how many alerts fall in each set, no model calls
  sudo python3 replay_score.py --dry-run \
      --alerts /var/ossec/logs/alerts/2026/Nov/ossec-alerts-06.json /var/ossec/logs/alerts/alerts.json \
      --set win_attack:win_atomic_manifest_full.csv:EC2AMAZ \
      --set win_benign:win_benign_manifest.csv:EC2AMAZ \
      --set ubu_attack:ubuntu_atomic_manifest.csv:<ubuntu agent name> \
      --set ubu_benign:ubuntu_benign_manifest.csv:<ubuntu agent name>

  # 3) real run, both models (drop --dry-run, add --models mistral,claude)

Outputs (current folder):
  replay_verdicts.jsonl  every model answer, keyed by model + alert id (resumable)
  window_scores.csv      one row per manifest window per model
  comparison.json        headline metrics per model, per set and overall

Scoring is at the WINDOW level (one manifest row = one labeled event):
  malicious window  detected       = any verdict severity >= medium
                    technique_exact = any verdict names the exact true ID
                    technique_family= any verdict names the same base ID (T1136 for T1136.001)
  benign window     false positive  = any verdict severity >= medium
  window with no alerts = Wazuh coverage gap (reported, not counted against the LLM)
In Ubuntu attack windows the sudo/PAM harness rules (5402, 5501, 5502) are
ignored unless the technique under test is T1548, because every atomic runs
through sudo. In benign windows they are kept: routine sudo IS the benign event.
"""
import argparse, csv, json, os, re, sys, time, urllib.request, urllib.error
from datetime import datetime, timedelta, timezone

VLLM_URL = "http://10.20.2.245:8000/v1/chat/completions"
VLLM_MODEL = "RedHatAI/Mistral-7B-Instruct-v0.3-GPTQ-4bit"
CLAUDE_URL = "https://api.anthropic.com/v1/messages"
HARNESS_RULES = {"5402", "5501", "5502"}
SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}
TID_RE = re.compile(r"T\d{4}(?:\.\d{3})?", re.I)


# ---------- prompt: identical to /var/ossec/integrations/custom-llm.py ----------
def build_prompt(alert):
    rule = alert.get("rule", {})
    summary = {
        "rule_id": rule.get("id"),
        "level": rule.get("level"),
        "description": rule.get("description"),
        "agent": alert.get("agent", {}).get("name"),
        "mitre": rule.get("mitre", {}).get("id", []),
        "full_log": alert.get("full_log", ""),
    }
    return (
        "You are a SOC analyst. Analyze this Wazuh security alert. "
        "Respond ONLY with a JSON object containing: "
        "severity (low/medium/high/critical), "
        "summary (one sentence), "
        "attack_technique (MITRE name or 'none'), "
        "recommended_action (one sentence).\n\n"
        f"Alert:\n{json.dumps(summary, indent=2)}"
    )


# ---------- model calls ----------
def post(url, body, headers, timeout=90):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def call_mistral(prompt, temperature):
    body = {"model": VLLM_MODEL, "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 300, "temperature": temperature}
    d = post(VLLM_URL, body, {"Content-Type": "application/json"})
    return d["choices"][0]["message"]["content"].strip()


def call_claude(prompt, temperature, key, model):
    headers = {"Content-Type": "application/json", "x-api-key": key,
               "anthropic-version": "2023-06-01"}
    body = {"model": model, "max_tokens": 300, "temperature": temperature,
            "messages": [{"role": "user", "content": prompt}]}
    try:
        d = post(CLAUDE_URL, body, headers)
    except urllib.error.HTTPError as e:
        msg = e.read().decode(errors="replace")
        if e.code == 400 and "temperature" in msg:      # some models fix temperature
            body.pop("temperature")
            d = post(CLAUDE_URL, body, headers)
        else:
            raise RuntimeError(f"HTTP {e.code}: {msg[:300]}")
    return "".join(b.get("text", "") for b in d.get("content", [])).strip()


def with_retry(fn, *a, tries=3):
    for i in range(tries):
        try:
            return fn(*a)
        except Exception as e:
            if i == tries - 1:
                return f"__ERROR__ {e}"
            time.sleep(3 * (i + 1))


# ---------- parsing ----------
def parse_verdict(text):
    """Return (dict or None). Accepts code fences and text around the JSON."""
    if not text or text.startswith("__ERROR__"):
        return None
    t = re.sub(r"```(?:json)?", "", text)
    m = re.search(r"\{.*\}", t, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


def tid(s):
    m = TID_RE.search(str(s or ""))
    return m.group(0).upper() if m else None


def sev(v):
    return SEV.get(str(v.get("severity", "")).strip().lower(), 0) if v else 0


def parse_ts(s):
    s = s.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            pass
    raise ValueError(s)


def utc(s):
    return datetime.strptime(s.strip(), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


# ---------- data loading ----------
def load_alerts(paths):
    out = []
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as f:
            for ln in f:
                ln = ln.strip()
                if not ln.startswith("{"):
                    continue
                try:
                    a = json.loads(ln)
                    a["_ts"] = parse_ts(a["timestamp"])
                    out.append(a)
                except Exception:
                    continue
    out.sort(key=lambda a: a["_ts"])
    return out


def load_windows(spec):
    name, path, agent = spec.split(":", 2)
    rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))
    wins = []
    for i, r in enumerate(rows, 1):
        if not r.get("start_utc") or not r.get("end_utc"):
            continue
        wins.append({
            "set": name, "agent": agent, "row": i,
            "label": r.get("technique") or r.get("activity") or "",
            "test": r.get("test", ""), "run": r.get("run") or r.get("cycle", ""),
            "malicious": str(r.get("malicious", "0")).strip() == "1",
            "start": utc(r["start_utc"]), "end": utc(r["end_utc"]),
        })
    return wins


def alerts_for(win, alerts, pre, post_pad):
    lo, hi = win["start"] - timedelta(seconds=pre), win["end"] + timedelta(seconds=post_pad)
    picked, seen_rules = [], set()
    for a in alerts:
        if a["_ts"] < lo:
            continue
        if a["_ts"] > hi:
            break
        if win["agent"].lower() not in str(a.get("agent", {}).get("name", "")).lower():
            continue
        rule = a.get("rule", {})
        if "sca" in rule.get("groups", []):
            continue
        rid = str(rule.get("id"))
        if win["malicious"] and rid in HARNESS_RULES and not win["label"].upper().startswith("T1548"):
            continue
        if rid in seen_rules:               # one alert per rule per window
            continue
        seen_rules.add(rid)
        picked.append(a)
    return picked


# ---------- main ----------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--set", action="append", default=[], help="name:manifest.csv:agent_substring")
    ap.add_argument("--models", default="mistral", help="mistral,claude")
    ap.add_argument("--claude-model", default="claude-sonnet-5-5")
    ap.add_argument("--claude-key-file", default="/etc/claude-api-key")
    ap.add_argument("--temperature", type=float, default=0.2, help="same as custom-llm.py")
    ap.add_argument("--pre", type=int, default=2, help="seconds before start_utc")
    ap.add_argument("--post", type=int, default=10, help="seconds after end_utc")
    ap.add_argument("--list-agents", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    alerts = load_alerts(args.alerts)
    print(f"Loaded {len(alerts)} alerts")
    if args.list_agents:
        from collections import Counter
        for name, n in Counter(a.get("agent", {}).get("name") for a in alerts).most_common():
            print(f"  {n:7}  {name}")
        return

    windows = []
    for s in args.set:
        windows += load_windows(s)
    for w in windows:
        w["alerts"] = alerts_for(w, alerts, args.pre, args.post)

    print(f"\n{'set':12} {'windows':>7} {'with alerts':>11} {'alerts':>7}")
    for name in dict.fromkeys(w["set"] for w in windows):
        ws = [w for w in windows if w["set"] == name]
        print(f"{name:12} {len(ws):7} {sum(1 for w in ws if w['alerts']):11} {sum(len(w['alerts']) for w in ws):7}")
    total_calls = sum(len(w["alerts"]) for w in windows)
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    print(f"\nModel calls needed: {total_calls} per model x {len(models)} model(s)")
    if args.dry_run:
        print("Dry run: no model calls made.")
        return

    key = None
    if "claude" in models:
        key = open(args.claude_key_file).read().strip()

    # resume cache
    cache_path = "replay_verdicts.jsonl"
    cache = {}
    if os.path.exists(cache_path):
        for ln in open(cache_path):
            try:
                r = json.loads(ln); cache[(r["model"], r["alert_id"])] = r
            except Exception:
                pass
    cache_f = open(cache_path, "a")

    done = 0
    for w in windows:
        for a in w["alerts"]:
            prompt = build_prompt(a)
            for m in models:
                k = (m, a.get("id"))
                if k in cache:
                    continue
                t0 = time.time()
                if m == "mistral":
                    raw = with_retry(call_mistral, prompt, args.temperature)
                else:
                    raw = with_retry(call_claude, prompt, args.temperature, key, args.claude_model)
                rec = {"model": m, "alert_id": a.get("id"), "set": w["set"], "row": w["row"],
                       "label": w["label"], "malicious": w["malicious"],
                       "rule_id": a.get("rule", {}).get("id"),
                       "rule_desc": a.get("rule", {}).get("description"),
                       "alert_ts": a.get("timestamp"), "latency_s": round(time.time() - t0, 2),
                       "raw": raw}
                cache[k] = rec
                cache_f.write(json.dumps(rec) + "\n"); cache_f.flush()
            done += 1
            if done % 25 == 0:
                print(f"  {done}/{total_calls} alerts done")
    cache_f.close()

    # ---------- scoring ----------
    rows_out, summary = [], {}
    for m in models:
        for w in windows:
            verdicts = [parse_verdict(cache[(m, a.get("id"))]["raw"]) for a in w["alerts"]
                        if (m, a.get("id")) in cache]
            raws = [cache[(m, a.get("id"))]["raw"] for a in w["alerts"] if (m, a.get("id")) in cache]
            parse_fail = sum(1 for v in verdicts if v is None)
            flagged = any(sev(v) >= SEV["medium"] for v in verdicts)
            max_sev = max((sev(v) for v in verdicts), default=0)
            pred_ids = {tid(v.get("attack_technique")) for v in verdicts if v} - {None}
            true = w["label"].upper() if w["malicious"] else None
            exact = bool(true and true in pred_ids)
            family = bool(true and any(p.split(".")[0] == true.split(".")[0] for p in pred_ids))
            rows_out.append({
                "model": m, "set": w["set"], "row": w["row"], "label": w["label"],
                "malicious": int(w["malicious"]), "alerts": len(w["alerts"]),
                "coverage_gap": int(not w["alerts"]),
                "flagged": int(flagged), "max_severity": max_sev,
                "technique_exact": int(exact), "technique_family": int(family),
                "pred_ids": " ".join(sorted(pred_ids)), "parse_failures": parse_fail,
                "errors": sum(1 for r in raws if r.startswith("__ERROR__")),
            })

        def metrics(rs):
            mal = [r for r in rs if r["malicious"] and not r["coverage_gap"]]
            ben = [r for r in rs if not r["malicious"] and not r["coverage_gap"]]
            n_verd = sum(r["alerts"] for r in rs)
            return {
                "malicious_windows_scored": len(mal),
                "benign_windows_scored": len(ben),
                "coverage_gaps": sum(r["coverage_gap"] for r in rs),
                "detection_rate": round(sum(r["flagged"] for r in mal) / len(mal), 3) if mal else None,
                "false_positive_rate": round(sum(r["flagged"] for r in ben) / len(ben), 3) if ben else None,
                "benign_rated_critical": sum(1 for r in ben if r["max_severity"] == 4),
                "technique_exact_acc": round(sum(r["technique_exact"] for r in mal) / len(mal), 3) if mal else None,
                "technique_family_acc": round(sum(r["technique_family"] for r in mal) / len(mal), 3) if mal else None,
                "verdicts": n_verd,
                "json_parse_failures": sum(r["parse_failures"] for r in rs),
                "call_errors": sum(r["errors"] for r in rs),
            }

        mr = [r for r in rows_out if r["model"] == m]
        summary[m] = {"overall": metrics(mr)}
        for name in dict.fromkeys(r["set"] for r in mr):
            summary[m][name] = metrics([r for r in mr if r["set"] == name])

    with open("window_scores.csv", "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows_out[0].keys()))
        wr.writeheader(); wr.writerows(rows_out)
    json.dump(summary, open("comparison.json", "w"), indent=2)

    keys = ["detection_rate", "false_positive_rate", "benign_rated_critical",
            "technique_exact_acc", "technique_family_acc", "json_parse_failures",
            "call_errors", "coverage_gaps"]
    print(f"\n{'metric (overall)':24}" + "".join(f"{m:>12}" for m in models))
    for k in keys:
        print(f"{k:24}" + "".join(f"{str(summary[m]['overall'][k]):>12}" for m in models))
    print("\nWrote replay_verdicts.jsonl, window_scores.csv, comparison.json")


if __name__ == "__main__":
    main()
