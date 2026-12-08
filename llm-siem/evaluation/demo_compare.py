#!/usr/bin/env python3
"""
demo_compare.py - live demo: take the most recent Wazuh alert for a rule,
send it to Mistral and Claude with the same prompt as custom-llm.py, and
print the alert and both verdicts side by side.

Needs replay_score.py in the same folder. Run on the SIEM as root:
  sudo python3 demo_compare.py --rule 5902
  sudo python3 demo_compare.py --rule 60109 --agent EC2AMAZ

Every run is also appended to demo_compare.log.
"""
import argparse, json, sys
import replay_score as rs

ap = argparse.ArgumentParser()
ap.add_argument("--rule", required=True, help="Wazuh rule id, e.g. 5902")
ap.add_argument("--agent", default="", help="agent name substring")
ap.add_argument("--alerts", default="/var/ossec/logs/alerts/alerts.json")
ap.add_argument("--claude-model", default="claude-sonnet-5-5")
args = ap.parse_args()

hit = None
with open(args.alerts, encoding="utf-8", errors="replace") as f:
    for ln in f:
        if f'"id":"{args.rule}"' not in ln:
            continue
        try:
            a = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if str(a.get("rule", {}).get("id")) == args.rule and \
           args.agent.lower() in str(a.get("agent", {}).get("name", "")).lower():
            hit = a
if not hit:
    sys.exit(f"No alert for rule {args.rule} yet. Run the attack, wait 10 seconds, try again.")

rule = hit.get("rule", {})
print("=" * 70)
print("WAZUH ALERT")
print(f"  time : {hit.get('timestamp')}")
print(f"  agent: {hit.get('agent', {}).get('name')}")
print(f"  rule : {rule.get('id')}  level {rule.get('level')}  {rule.get('description')}")
print(f"  mitre: {rule.get('mitre', {}).get('id', [])}")
print(f"  log  : {hit.get('full_log', '')[:300]}")

prompt = rs.build_prompt(hit)
key = open("/etc/claude-api-key").read().strip()
out = {}
for name, fn in (("MISTRAL 7B (local, inside VPC)", lambda: rs.call_mistral(prompt, 0.2)),
                 ("CLAUDE (API, leaves VPC)", lambda: rs.call_claude(prompt, 0.2, key, args.claude_model))):
    raw = rs.with_retry(fn)
    out[name] = raw
    v = rs.parse_verdict(raw)
    print("=" * 70)
    print(name)
    if v:
        for k in ("severity", "attack_technique", "summary", "recommended_action"):
            print(f"  {k:18}: {v.get(k)}")
    else:
        print("  (not valid JSON) " + raw[:400])
print("=" * 70)

with open("demo_compare.log", "a") as f:
    f.write(json.dumps({"alert_id": hit.get("id"), "timestamp": hit.get("timestamp"),
                        "rule": rule.get("id"), "verdicts": out}) + "\n")
