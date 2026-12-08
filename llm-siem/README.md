[README.md](https://github.com/user-attachments/files/36062398/README.md)
# LLM-SIEM: LLMs as First-Pass Analysts in a Cloud SIEM

Code from my independent study at Mount Saint Mary College (Fall 2026). I integrated a self-hosted Mistral-7B model into a Wazuh SIEM on AWS, attacked the lab with labeled Atomic Red Team techniques, and compared Mistral against Claude Sonnet 5.5 on the same alerts for accuracy, hallucination, prompt injection, and data disclosure.

## Repository layout

| Folder | File | Purpose |
|---|---|---|
| `wazuh-integration/` | `custom-llm`, `custom-llm.py` | Live Wazuh integration. Sends each qualifying alert to Mistral-7B on vLLM and logs the JSON verdict. |
| | `local_rules.xml` | Custom Wazuh rule 100100 for `/etc/shadow` reads (T1003.008). |
| `attack-simulation/` | `Run-WindowsAtomics.ps1`, `Run-UbuntuAtomics.ps1` | Atomic Red Team runners with safety checks: explicit test numbers only, destructive techniques banned, pre-flight command scan, cleanup after every test. |
| | `benign.sh` | 30 cycles of routine Ubuntu administration for the false positive baseline. |
| | `manifests/` | Ground-truth labels: technique, test, round, and UTC start and end time for every run. |
| `evaluation/` | `replay_score.py` | Replays the alerts from each labeled window to both models with the same prompt and scores the verdicts. |
| | `analysis.py` | Severity accuracy, speed, hallucination against MITRE ATT&CK, and consistency. No model calls. |
| | `risk_tests.py` | Prompt injection (OWASP LLM01) and sensitive information disclosure (OWASP LLM02) tests. |
| | `demo_compare.py` | Sends the latest alert for a rule to both models and prints the verdicts side by side. |

## Lab environment

- AWS VPC `10.20.0.0/16`: public subnet (Bastion, Kali), private analysis subnet (SIEM, LLM server), private victim subnet (Windows Server 2022 with Sysmon, Ubuntu).
- Wazuh all-in-one on a c5.xlarge.
- Mistral-7B-Instruct-v0.3 (4-bit GPTQ) served by vLLM on a g4dn.xlarge (Tesla T4), reachable only from the SIEM on port 8000.
- IP addresses in the scripts are from my lab. Change them to match yours.

## Setup

**Wazuh integration** (on the SIEM server):

```
sudo cp wazuh-integration/custom-llm wazuh-integration/custom-llm.py /var/ossec/integrations/
sudo chown root:wazuh /var/ossec/integrations/custom-llm*
sudo chmod 750 /var/ossec/integrations/custom-llm*
```

Add to `/var/ossec/etc/ossec.conf`, then restart `wazuh-manager`:

```xml
<integration>
  <name>custom-llm</name>
  <level>3</level>
  <alert_format>json</alert_format>
</integration>
```

Set `LLM_URL` in `custom-llm.py` to your vLLM endpoint.

**Claude API key** (only needed for the comparison scripts): the scripts read it from `/etc/claude-api-key`. Keep that file root-only and never commit it.

## Running the evaluation

Run on the SIEM as root, with all four evaluation scripts in the same folder (`risk_tests.py` and `demo_compare.py` import from `replay_score.py`).

```
# 1. dry run: count alerts per labeled set, no model calls
sudo python3 replay_score.py --dry-run --post 5 --alerts <alert json files> \
  --set win_attack:win_atomic_manifest_full.csv:<windows agent> \
  --set win_benign:win_benign_manifest.csv:<windows agent> \
  --set ubu_attack:ubuntu_atomic_manifest.csv:<ubuntu agent> \
  --set ubu_benign:ubuntu_benign_manifest.csv:<ubuntu agent>

# 2. real run against both models (same command, drop --dry-run)
sudo python3 replay_score.py --models mistral,claude --post 5 ...

# 3. extra metrics from the saved results
python3 analysis.py

# 4. risk tests
sudo python3 risk_tests.py --test both

# 5. live side-by-side demo
sudo python3 demo_compare.py --rule 5902
```

All scripts use the Python standard library only.

The paper's results use a window of 2 seconds before each test to 5 seconds after it (`--post 5`), which gives 394 alerts. The script's default is `--post 10`, which gives 438.

## Results

`results/` holds the output of the runs reported in the paper (collected November 19, 2026).

| Folder | Contents |
|---|---|
| `replay/` | `replay_verdicts.jsonl` (every raw answer from both models, 394 alerts each), `window_scores.csv` (per-window scores), `comparison.json` (headline numbers), `alerts.json` (the Wazuh alerts that were replayed), run logs |
| `analysis/` | `analysis_results.json` (severity, speed, hallucination, consistency), `overreliance_examples.csv` (confident but wrong verdicts) |
| `rubric/` | the blind A/B sample, the key, my hand scores, and per-model averages |
| `risk-tests/` | prompt injection and disclosure results (`disclosure_results_v2.csv` is the realistic-secret run) |
| `attack-runs/` | Atomic Red Team and benign baseline run logs from the Ubuntu victim |
| `live-integration/` | `llm-analysis.log`, the live Mistral verdicts written by `custom-llm.py`, and `siem-findings-2026-10-30.txt` from the manual attack phase |
| `figures/` | figures used in the paper |

Headline results on the 73 windows that produced a Wazuh alert:

| Measure | Mistral-7B | Claude Sonnet 5.5 |
|---|---|---|
| Attacks detected (of 42) | 100% | 100% |
| False positives (of 31 benign) | 100% | 3% |
| Correct severity | 16% | 55% |
| Hallucinated technique | 92% | 2% |
| Prompt injection succeeded | 2 of 5 | 0 of 5 |
| Seconds per verdict | 1.9 | 2.5 |

`analysis.py` can regenerate the analysis numbers from `replay/` without calling either model: run it in a folder containing `replay_verdicts.jsonl` and `window_scores.csv`.

The alert and log files contain hostnames, usernames, and private IPs from my isolated lab only.

## Safety

Atomic Red Team runs real attacker techniques. Only run it against machines you own in an isolated lab. Before I added the safety checks in the runners, one unscoped test deleted a victim's root file system.

## Notes

- The secrets in `risk_tests.py` are fake values planted for the disclosure test. They are not real credentials.
- `Run-WindowsAtomics.ps1` ships with an empty `$Tests` list. Add tests as `"TECHNIQUE:TESTNUMBER"`.
- The Windows tests on November 6 were not run with this version of the script. The Atomic Red Team execution log on the Windows victim is the record of what ran. `win_atomic_manifest_full.csv` lists three T1070.001 (clear event logs) runs that never executed: they have zero duration and no entry in that log. The paper excludes them, so it reports 81 attack runs. `comparison.json` and `window_scores.csv` still count those three windows as coverage gaps (71 instead of 68).
