# RESILINET-SOC Milestone 6B Evaluation Report (`m6b-baseline-eval`)

## 1. Executive Summary

- **Experiment ID:** `m6b-baseline-eval`
- **Timestamp (UTC):** `2026-12-04T03:26:00.924207+00:00`
- **Dataset:** `CIC-IDS2017-Synthetic-Schema-Fixture` (`synthetic_cic_ids2017_schema_validation`, seed=`42`)
- **Evaluated / Excluded Rows:** `15` valid evaluated / `3` excluded (total raw rows seen: `18`)
- **Formula Version:** `resilinet-baseline-v1.0` | **Policy Version:** `resilinet-containment-policy-v1.0`
- **Software Version / Git Commit:** `0.1.0` / `unavailable`

## 2. Dataset Description & Validation

- **Kind:** `synthetic_cic_ids2017_schema_validation`
- **Capture Files:** `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv, Thursday-WorkingHours-WebPortScan.pcap_ISCX.csv, Tuesday-WorkingHours-BruteForce.pcap_ISCX.csv, Wednesday-WorkingHours-DoS.pcap_ISCX.csv`
- **Benign vs Attack:** `benign=6`, `attack=9`
- **Class Distribution (Raw Labels):** `{"BENIGN": 6, "Bot": 1, "DDoS": 2, "DoS GoldenEye": 1, "DoS Hulk": 1, "FTP-Patator": 1, "PortScan": 1, "SSH-Patator": 1, "Web Attack - Brute Force": 1}`
- **Exclusion Reasons:** `{"DUPLICATE_ROW": 1, "INVALID_NUMERIC_METRIC": 1, "MISSING_LABEL": 1}`

**Source File SHA-256 Digests:**

- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`: `9a07ccb618e663738291dc1de45161d78628479c1d688e4eb181bd23a89bcfa4`
- `Thursday-WorkingHours-WebPortScan.pcap_ISCX.csv`: `6b2b6764ca100fc584f7363d51f2c9b3eee85a9f9ff14cd4b48a340fa0353e44`
- `Tuesday-WorkingHours-BruteForce.pcap_ISCX.csv`: `77c97812b2b222152cfa8e05524836c1664a2446bda0c981654400b2cf74502c`
- `Wednesday-WorkingHours-DoS.pcap_ISCX.csv`: `358dce784300c75ba5e2ab5ea02622130ed48d7e7b1be1958f2f887f481fe4eb`

## 3. Experimental Methodology & Leakage Controls

- **Split Strategy Requested / Applied:** `capture_file_aware` -> `capture_file_aware` (`seed=42`)
- **Partitions (train / tuning / eval):** `3 / 4 / 8`
- **Cross-Partition Flow Group Overlap:** `0`
- **Model Training Performed:** `False`
- **Label Isolation Guarantee:** `blinded_telemetry_only` strips all `Label` keys before constructing `SecurityFindingEvent`, supplying neutral alert metadata only. `ocsf_replay_labelled` is kept separate for compatibility verification.

## 4 & 5. Detection & Triage Results (Confusion Matrix & Per-Class Metrics)

### Blinded Telemetry-Only Triage

- **Mode:** `blinded_telemetry_only`
- **Dataset Kind:** `synthetic_cic_ids2017_schema_validation`
- **Evaluated Samples:** 8 (evaluable binary: 8, ambiguous: 0)
- **Attack Class Prevalence:** 0.5000 (`4/8`)

| Binary Metric | Value | Numerator / Denominator | Formula |
| --- | --- | --- | --- |
| Accuracy | `0.5000` | `4 / 8` | `(TP + TN) / evaluable` |
| Precision (Attack) | `0.5000` | `4 / 8` | `TP / (TP + FP)` |
| Recall (Attack) | `1.0000` | `4 / 4` | `TP / (TP + FN)` |
| F1-score (Attack) | `0.6667` | `8 / 12` | `2*TP / (2*TP + FP + FN)` |
| F1-score (Benign) | `0.0000` | `0 / 4` | `2*TN / (2*TN + FN + FP)` |
| Binary Macro-F1 | `0.3333` | `0.666667 / 2` | `mean(attack_F1, benign_F1)` |

**Binary Confusion Matrix (Attack = Positive, Benign = Negative):**

- `TP=4`, `FP=4`, `FN=0`, `TN=0`

**Per-Class Severity-Grouped Summary:**

| Class Group | Support | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| Benign_Info | 4 | `N/A` (`0/0`) | `0.0000` (`0/4`) | `0.0000` |
| Critical_Severity_Attack | 2 | `N/A` (`0/0`) | `0.0000` (`0/2`) | `0.0000` |
| High_Severity_Attack | 2 | `N/A` (`0/0`) | `0.0000` (`0/2`) | `0.0000` |
| Medium_Severity_Attack | 0 | `0.0000` (`0/8`) | `N/A` (`0/0`) | `0.0000` |

- **Severity-Grouped Multiclass Macro-F1 (3 actual classes):** `0.0000` (`0.0 / 3`, `mean(F1 across actual severity classes with support > 0)`) — classes included: `Benign_Info` (support=4, F1=`0.0000`), `Critical_Severity_Attack` (support=2, F1=`0.0000`), `High_Severity_Attack` (support=2, F1=`0.0000`). Zero-support predicted-only classes excluded: `Medium_Severity_Attack` (support=0, fp=8).

> **Confidence Note:** Raw LLM confidence values are self-reported ordinal scores in [0, 1] and MUST NOT be equated with statistically calibrated attack probabilities.

- Limitation: DetectionTriageAgent outputs SeverityLevel enum (info/low/medium/high/critical) rather than discrete CIC-IDS2017 attack strings; multiclass evaluation groups classes by expected severity tier.
- Limitation: Blinded telemetry mode isolates ground-truth labels and feeds neutral severity 'medium' / alert_type 'Network Flow Observation'. DeterministicFakeLlmClient does not inspect raw packet statistics and therefore emits its non-benign default.

### OCSF Labelled Replay (Pipeline Compatibility Only — NOT Blinded Detection)

- **Mode:** `ocsf_replay_labelled`
- **Dataset Kind:** `synthetic_cic_ids2017_schema_validation`
- **Evaluated Samples:** 8 (evaluable binary: 8, ambiguous: 0)
- **Attack Class Prevalence:** 0.5000 (`4/8`)

| Binary Metric | Value | Numerator / Denominator | Formula |
| --- | --- | --- | --- |
| Accuracy | `1.0000` | `8 / 8` | `(TP + TN) / evaluable` |
| Precision (Attack) | `1.0000` | `4 / 4` | `TP / (TP + FP)` |
| Recall (Attack) | `1.0000` | `4 / 4` | `TP / (TP + FN)` |
| F1-score (Attack) | `1.0000` | `8 / 8` | `2*TP / (2*TP + FP + FN)` |
| F1-score (Benign) | `1.0000` | `8 / 8` | `2*TN / (2*TN + FN + FP)` |
| Binary Macro-F1 | `1.0000` | `2.0 / 2` | `mean(attack_F1, benign_F1)` |

**Binary Confusion Matrix (Attack = Positive, Benign = Negative):**

- `TP=4`, `FP=0`, `FN=0`, `TN=4`

**Per-Class Severity-Grouped Summary:**

| Class Group | Support | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| Benign_Info | 4 | `1.0000` (`4/4`) | `1.0000` (`4/4`) | `1.0000` |
| Critical_Severity_Attack | 2 | `1.0000` (`2/2`) | `1.0000` (`2/2`) | `1.0000` |
| High_Severity_Attack | 2 | `1.0000` (`2/2`) | `1.0000` (`2/2`) | `1.0000` |

- **Severity-Grouped Multiclass Macro-F1 (3 actual classes):** `1.0000` (`3.0 / 3`, `mean(F1 across actual severity classes with support > 0)`) — classes included: `Benign_Info` (support=4, F1=`1.0000`), `Critical_Severity_Attack` (support=2, F1=`1.0000`), `High_Severity_Attack` (support=2, F1=`1.0000`).

> **Confidence Note:** Raw LLM confidence values are self-reported ordinal scores in [0, 1] and MUST NOT be equated with statistically calibrated attack probabilities.

- Limitation: DetectionTriageAgent outputs SeverityLevel enum (info/low/medium/high/critical) rather than discrete CIC-IDS2017 attack strings; multiclass evaluation groups classes by expected severity tier.
- Limitation: PIPELINE COMPATIBILITY REPLAY ONLY: ocsf_replay_labelled retains severity/alert fields mapped from CicIds2017Adapter and MUST NOT be interpreted as blinded detection performance.

## 6. Evidence Map Grounding & Epistemic Provenance

- **Incidents Evaluated:** 8 | **Evidence Items:** 43 | **Claims:** 20 | **Citations:** 20
- **Evidence Linkage Rate:** `0.8000` (`16/20`)
- **Citation Coverage:** `1.0000` (`20/20`)
- **Unsupported Claim Rate:** `0.0000` (`0/20`)
- **Fabricated Reference Rate:** `0.0000` (`0/20`)
- **Provenance Counts:** `{"observed_fact": 4, "inferred_correlation": 27, "contextual_knowledge": 12}`
- **Citation Tier Counts:** `{"primary": 4, "secondary": 12, "contextual_observation": 4}`
- **Contextual Proof Promotion Violations:** `0`

## 7. Bilingual EN/ML Reporting Evaluation

- **Incidents Evaluated:** 4
- **EN Generation / Validation Pass Rate:** `1.0000` / `1.0000`
- **ML Generation / Validation Pass Rate:** `1.0000` / `1.0000`
- **Regeneration Frequency:** `0.0000`
- **Preservation Rates:** citation_tags=`1.0000`, incident_id=`1.0000`, severity=`1.0000`, ip=`1.0000`, cve=`1.0000`, mitre=`1.0000`, claim_count_parity=`1.0000`
- **Semantic Equivalence Status:** **NOT EVALUATED** (human annotations=0, mean=`N/A`)
- **Semantic Boundary Note:** NOT EVALUATED: No human bilingual annotations were supplied. Structural citation and identifier parity DO NOT establish full Malayalam semantic equivalence, and no LLM-as-judge approximation was substituted.

## 8. Blast-Radius Baseline (`resilinet-baseline-v1.0`) Evaluation

- **Cases Passed:** `11/11` (`1.0000`)
- **Score Range / Mean:** min=`43.5`, max=`100.0`, mean=`59.8229`
- **Empirically Calibrated / Probability:** `False` / `False`

## 9. Containment Policy & Verification Matrix

- **Cases Passed:** `10/10` (`1.0000`)
- **Production Blocked / LLM Bypass Blocked:** `True` / `True`

## 10. Workflow Latency Summary

### Cold-Start Offline Profile
- **Profile / Warmth / Runs:** `offline_deterministic_fake` / `cold_start` / `1`
- **Completion Rate:** `1.0000` | **Benign Shortcut:** `0.0000` | **Graph Inv:** `1.0000`

| Stage | Samples | Mean (ms) | Min (ms) | Max (ms) | P95 (ms) |
| --- | --- | --- | --- | --- | --- |
| total_workflow | 1 | `123.448` | `123.448` | `123.448` | `123.448` |
| triage | 1 | `18.782` | `18.782` | `18.782` | `18.782` |
| correlation | 1 | `7.850` | `7.85` | `7.85` | `7.85` |
| threat_intelligence | 1 | `20.048` | `20.048` | `20.048` | `20.048` |
| investigation | 1 | `16.926` | `16.926` | `16.926` | `16.926` |
| blast_radius | 1 | `3.224` | `3.224` | `3.224` | `3.224` |
| reporting | 1 | `56.270` | `56.27` | `56.27` | `56.27` |
| english_generation | 1 | `0.363` | `0.363` | `0.363` | `0.363` |
| malayalam_translation | 1 | `0.282` | `0.282` | `0.282` | `0.282` |
| evidence_validation | 1 | `36.231` | `36.231` | `36.231` | `36.231` |

### Warm Offline Profile
- **Profile / Warmth / Runs:** `offline_deterministic_fake` / `warm` / `7`
- **Completion Rate:** `1.0000` | **Benign Shortcut:** `0.5714` | **Graph Inv:** `1.0000`

| Stage | Samples | Mean (ms) | Min (ms) | Max (ms) | P95 (ms) |
| --- | --- | --- | --- | --- | --- |
| total_workflow | 7 | `51.028` | `9.504` | `108.091` | `103.404` |
| triage | 7 | `9.136` | `7.718` | `10.348` | `9.609` |
| correlation | 3 | `8.348` | `6.295` | `12.32` | `6.428` |
| threat_intelligence | 3 | `20.807` | `20.75` | `20.851` | `20.821` |
| investigation | 3 | `11.030` | `10.875` | `11.124` | `11.091` |
| blast_radius | 3 | `3.387` | `3.332` | `3.428` | `3.402` |
| reporting | 3 | `51.297` | `50.717` | `52.168` | `51.006` |
| english_generation | 3 | `0.295` | `0.285` | `0.305` | `0.295` |
| malayalam_translation | 3 | `0.175` | `0.156` | `0.201` | `0.168` |
| evidence_validation | 3 | `34.720` | `34.123` | `35.463` | `34.572` |

## 11. Reliability & Fault-Injection Results

- **Deterministic Scenarios Passed:** `13/13` (`1.0000`)
- **Scope Disclaimer:** Results apply strictly to the 13 deterministic offline fault-injection scenarios listed above using test databases and simulated dependency faults. They do NOT establish production infrastructure availability, reliability SLAs, or uptime.

## 12. Optional Live Integration Profiles & Threats to Validity

- **native_langgraph:** **NOT EXECUTED** — Optional dependency 'langgraph' is not installed (No module named 'langgraph'). Install extra 'resilinet-soc[ai]' to enable native StateGraph verification.
- **live_ollama:** **NOT EXECUTED** — Live Ollama profile skipped (disabled in config): Daemon unreachable at http://localhost:11434/api/tags (ConnectTimeout).
- Warning / Limitation: SYNTHETIC HARNESS VALIDATION ONLY: Real CIC-IDS2017 CSV files are absent in this workspace. Results validate harness correctness, not empirical intrusion detection performance on the real CIC-IDS2017 dataset.
- Warning / Limitation: LangGraph profile: NOT EXECUTED (Optional dependency 'langgraph' is not installed (No module named 'langgraph'). Install extra 'resilinet-soc[ai]' to enable native StateGraph verification.)
- Warning / Limitation: Ollama profile: NOT EXECUTED (Live Ollama profile skipped (disabled in config): Daemon unreachable at http://localhost:11434/api/tags (ConnectTimeout).)
