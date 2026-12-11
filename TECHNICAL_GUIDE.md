# Technical guide

Adaptive Data Anonymization for Secure LLM Integration is a graduation-project prototype that prepares text for potential use with a language model. It runs on the user's device. Its central design choice is to protect each detected entity according to the task and the risk of exposing it. The current release ends at a local preview.

## What you can do today

Enter a task such as “Summarize the employee's professional responsibilities” and paste text or upload a UTF-8 TXT, a text-bearing PDF, or a DOCX. The app shows a candidate request and the actions taken on each detected entity. It displays the result of a second privacy scan, a semantic similarity score, and processing time. The built-in synthetic example demonstrates all four transformations. See [installation and demo instructions](README.md).

In a responsibilities summary, an employee ID can normally be redacted while the employee's duties remain readable. An early test exposed an ID introduced by the phrase “employee ID is.” The detector now recognizes that form and a regression test checks that the ID disappears and the responsibilities survive. The interface labels an empty scan as **No matches**. Users still need to review the preview for missed data.

## How a request moves through the system

1. **Input and extraction.** Streamlit collects the task, pasted text, and optional upload. The application validates size and type and converts the supported document content to plain text in memory. Document metadata is excluded. The task is scanned because it can contain sensitive values too.
2. **Entity detection.** Presidio supplies structured recognizers and runs a pretrained English spaCy model for named entities. Project regexes handle additional forms such as Egyptian mobile numbers, labeled IDs, and credentials. Overlapping detections are resolved deterministically, retaining coverage of the overlapping spans. Each entity carries a character span, type, confidence, and detection source.
3. **Task and context assessment.** Rules estimate whether each entity is essential, useful at lower precision, or unnecessary. Direct identifiers, sensitive subject matter, uncertain detections, and combinations of quasi-identifiers can raise the risk.
4. **Adaptive policy.** Essential low-risk entities receive consistent aliases. Essential high-risk entities receive stronger generalization when the type supports it and an alias otherwise. Useful low-risk details are generalized. Useful high-risk details receive stronger generalization or a typed mask. Unnecessary details are redacted.
5. **Protection and storage.** Redaction inserts a removal marker. Typed masking uses a label such as `[ADDRESS]`. Tokenization uses a request-scoped alias such as `[PERSON_001]`. Generalization replaces a specific value with a broader category, such as an age band. Only token mappings are stored. The vault derives a key from a user passphrase with scrypt, encrypts request mappings with Fernet, and stores the ciphertext in local SQLite with a 24-hour expiry.
6. **Verification and review.** The privacy check searches for previously detected values and runs detection again on untouched text. The utility check computes cosine similarity between mean contextual token embeddings of the original and protected request. The app presents both checks for review and has no outbound LLM gateway.

## File-by-file guide

| Path | What it does |
| --- | --- |
| `app.py` | Local Streamlit form, synthetic example, vault prompt, protected preview, and decision table. |
| `.streamlit/config.toml` | Loopback binding, disabled telemetry, upload limit, and client error settings. |
| `anonymizer/__init__.py` | Marks the Python package. |
| `anonymizer/ingestion.py` | Validates upload formats and limits, extracts text, and excludes document metadata. |
| `anonymizer/detection.py` | Configures Presidio and spaCy, defines project regexes and canonical labels, and merges intersecting detections. |
| `anonymizer/policy.py` | Classifies tasks, estimates relevance and risk, and applies the proposal's decision matrix. |
| `anonymizer/pipeline.py` | Connects all stages. Applies transformations, tracks edits, checks the candidate, and records stage timings. The shared entry point is `process`. |
| `anonymizer/vault.py` | Derives the encryption key and stores, reads, and expires encrypted mappings within a request scope. |
| `anonymizer/datasets.py` | Streams pinned public datasets or reads local JSONL, validates source offsets, normalizes labels, and builds deterministic English subsets and manifests. |
| `anonymizer/evaluate.py` | Runs the same pipeline over prepared records and emits aggregate detection, leakage, masking, similarity, and timing metrics. |
| `tests/test_milestone.py` | Tests the policy, local processing, formats, network independence, vault, evaluation, UI, and employee-ID regression. |
| `requirements.txt`, `requirements-dev.txt` | Runtime requirements and additional test dependencies. |
| `README.md`, `AGENTS.md`, `TECHNICAL_GUIDE.md` | Setup, repository guidance, and technical onboarding. |
| `reports/DECEMBER_19_MILESTONE.md` | Requirements, threat model, experimental results, limitations, and deferred work. |
| `reports/results.json`, `reports/*.manifest.json` | Measured aggregate results and preparation provenance, including dataset revisions, sample seed, and file hashes. |
| `.gitignore` | Excludes local environments, caches, prepared datasets, vault files, and original local reference materials. |

## Evidence and limits

The benchmark used 120 English records from each pinned release. Strict entity-level F1 was **26.75%** on OpenPII 1M and **32.58%** on AI4Privacy 200K. Exact-value leakage rates were **33.20%** and **34.50%**. A high similarity score can coexist with leaked values. These results support a local demonstration with synthetic inputs. The [milestone report](reports/DECEMBER_19_MILESTONE.md) gives the denominators, measurement definitions, observed failure modes, and reproduction commands.

Future milestones cover broader detector and language coverage, stronger disclosure and task-utility verification, an approved cloud gateway, response restoration, fixed-strategy comparisons, and final evaluation.
