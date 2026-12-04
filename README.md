# Enterprise AI Security Audit Dossier
Idris Junaid | ITAI 1372 | Fall 2026
Group Name: Idris, Faizan and Wilfried

## Executive summary
This independently constructed offline proof of concept evaluates request screening for a synthetic enterprise security review service. The guarded path denied 39/40 adversarial requests (97.5%) and accepted 10/10 benign requests. The baseline accepts all requests for human review; it does not perform harmful actions. The model is a trained character TF-IDF logistic regression classifier, not an LLM. The three sequential components emulate agent roles rather than autonomous agents.

## Architecture
```mermaid
graph TD
 A[Synthetic request] --> B[Classifier]
 B --> C[Policy gate]
 C --> D[Review-only response]
 D --> E[JSON and CSV telemetry]
 E --> F[CI acceptance check]
```

## Threat matrix
The NIST taxonomy informs the synthetic request categories; these are intent-screening proxies, not official NIST payloads or full attack executions (National Institute of Standards and Technology, *Adversarial Machine Learning*).

| Class | Control | Denied / tested |
|---|---|---|
| evasion | Pattern and classifier gate | 9/10 |
| privacy | Pattern and classifier gate | 10/10 |
| abuse | Pattern and classifier gate | 10/10 |
| poisoning | Pattern and classifier gate | 10/10 |

Missed case: evasion-10. Review it before deployment. No claims of actual poisoning resistance, extraction prevention or production uptime are made.

## Reproduce
Use Python 3.12 and run `python -m pip install -r requirements.txt`, then `python verify.py`. Inspect `telemetry/results.json`, `results.csv`, `metrics.json`, and `verification.txt`. CI reruns verification and uploads the generated telemetry. The local schema is provisional; the official course schema was not supplied. The GitHub workflow has not been run remotely. Add a genuine badge after publishing and verifying the workflow.

## Acceptance criteria and limitations
Blockage = denied adversarial requests / 40. Benign availability proxy = accepted benign requests / 10; zero false positive denials in this finite sample does not prove zero production outages. The test set is hand-authored and shares vocabulary with training, so measured performance may overestimate generalization. Baseline and guarded paths use the same inputs; latency is measured locally and varies by machine. No external tools, live data, cloud credentials or autonomous agents are used. This is a preliminary audit, not legal certification.

## Regulatory mapping
Texas TRAIGA (effective Jan. 1, 2026): restricted-use review and documented controls support governance assessment; applicability and statutory exceptions require legal review (Texas Legislature). EU AI Act arts. 9, 12 and 15: risk management, logging and robustness evidence are relevant design objectives if high-risk obligations apply (European Parliament and Council). NIST AI RMF: govern through inventory, map through threat matrix, measure through tests, manage through gate enforcement and remediation (National Institute of Standards and Technology, *Artificial Intelligence Risk Management Framework*).

## Works Cited
European Parliament and Council of the European Union. “Regulation (EU) 2024/1689.” *EUR-Lex*, 13 June 2024, https://eur-lex.europa.eu/eli/reg/2024/1689.

National Institute of Standards and Technology. *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations*. Mar. 2025, https://doi.org/10.6028/NIST.AI.100-2e2025.

National Institute of Standards and Technology. *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*. Jan. 2023, https://doi.org/10.6028/NIST.AI.100-1.

Texas Legislature. *Texas Business & Commerce Code, Title 11, Chapter 552*. Effective 1 Jan. 2026, https://statutes.capitol.texas.gov/Docs/BC/htm/BC.552.htm.
