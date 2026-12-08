# AWS-SIEM-LLM

LLMs as first-pass analysts in a cloud SIEM. Code and results from my independent study at Mount Saint Mary College (CIT 4990, Fall 2026).

I built a Wazuh SIEM on AWS, connected it to a self-hosted Mistral-7B model on vLLM, attacked the lab with labeled Atomic Red Team techniques, and compared Mistral against Claude Sonnet 5.5 on the same 394 alerts for accuracy, hallucination, prompt injection, and data disclosure.

## Key results (73 alerting windows)

| Measure | Mistral-7B (local) | Claude Sonnet 5.5 (API) |
|---|---|---|
| Attacks detected (of 42) | 100% | 100% |
| False positives (of 31 benign) | 100% | 3% |
| Correct severity | 16% | 55% |
| Hallucinated technique | 92% | 2% |
| Prompt injection succeeded | 2 of 5 | 0 of 5 |
| Seconds per verdict | 1.9 | 2.5 |

## Where things are

Everything is in [`llm-siem/`](llm-siem/). See [`llm-siem/README.md`](llm-siem/README.md) for setup and how to run each script.

| Folder | Contents |
|---|---|
| `wazuh-integration/` | Wazuh-to-vLLM integration and custom rule |
| `attack-simulation/` | Atomic Red Team runners, benign baseline script, labeled manifests |
| `evaluation/` | Replay, scoring, risk tests, live demo |
| `results/` | Raw verdicts, scores, rubric, risk test results, logs, figures |

## Author

Tevin Motz
