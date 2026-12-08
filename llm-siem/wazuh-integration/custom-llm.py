#!/usr/bin/env python3
"""
custom-llm.py - Wazuh integration: send an alert to a self-hosted LLM (vLLM)
for analysis and log the response.
Called by wazuh-integratord as: custom-llm.py <alert_file> <api_key> <hook_url>
"""
import sys
import json
import time
import urllib.request

LLM_URL = "http://10.20.2.245:8000/v1/chat/completions"
MODEL = "RedHatAI/Mistral-7B-Instruct-v0.3-GPTQ-4bit"
LOG_FILE = "/var/ossec/logs/llm-analysis.log"
TIMEOUT = 60


def log(msg):
    with open(LOG_FILE, "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")


def main():
    if len(sys.argv) < 2:
        log("ERROR: no alert file argument")
        sys.exit(1)

    try:
        with open(sys.argv[1]) as f:
            alert = json.load(f)
    except Exception as e:
        log(f"ERROR reading alert file: {e}")
        sys.exit(1)

    rule = alert.get("rule", {})
    if "sca" in rule.get("groups", []):
        sys.exit(0)
    agent = alert.get("agent", {})
    mitre = rule.get("mitre", {})

    summary = {
        "rule_id": rule.get("id"),
        "level": rule.get("level"),
        "description": rule.get("description"),
        "agent": agent.get("name"),
        "mitre": mitre.get("id", []),
        "full_log": alert.get("full_log", ""),
    }

    prompt = (
        "You are a SOC analyst. Analyze this Wazuh security alert. "
        "Respond ONLY with a JSON object containing: "
        "severity (low/medium/high/critical), "
        "summary (one sentence), "
        "attack_technique (MITRE name or 'none'), "
        "recommended_action (one sentence).\n\n"
        f"Alert:\n{json.dumps(summary, indent=2)}"
    )

    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 300,
        "temperature": 0.2,
    }

    req = urllib.request.Request(
        LLM_URL,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            result = json.load(resp)
        answer = result["choices"][0]["message"]["content"].strip()
    except Exception as e:
        log(f"ERROR calling LLM (rule {summary['rule_id']}): {e}")
        sys.exit(1)

    log(f"RULE {summary['rule_id']} ({summary['description']}) -> {answer}")


if __name__ == "__main__":
    main()
