# December 19, 2026 milestone

Implemented and measured on December 11, 2026. The loopback demo runs from task and text or file input through detection, policy, transformation, encrypted token storage, and local verification. The benchmark exposed substantial detection gaps. The prototype is ready to demonstrate with synthetic inputs and requires review for missed sensitive information.

## Requirements verification

| Requirement | Implementation and evidence |
| --- | --- |
| Local task, text, and files | Streamlit accepts typed task and text and reads UTF-8 TXT, text-based PDF, and DOCX body text and tables. The UI test submitted the synthetic example. Ingestion tests processed all three formats and exercised malformed inputs and metadata exclusion. |
| Hybrid detection and annotation handling | Presidio recognizers, spaCy English NER, and project regexes return character spans, canonical labels, scores, and source. Preparation validates publisher annotations, retains unsupported labels for scoring, and produced independently reproducible subsets from both pinned releases. |
| Initial relevance and sensitivity | Rules classify task intent, estimate essential/useful/unnecessary status, and flag direct identifiers, sensitive topics, combinations of quasi-identifiers, and uncertainty. This substitutes a transparent local heuristic for the proposed local LLM. |
| Adaptive policy and transformations | Tests cover all six cells in slide 22, including both branches where the matrix gives two options. The demo exercises redaction, typed masking, consistent tokens, and generalization. Tokens preserve exact repeats inside a request, including repeats across task and text. |
| Mapping vault | SQLite stores one authenticated Fernet mapping per request, with a key derived from a user passphrase and a stored salt. Tests verified ciphertext, wrong-passphrase rejection, scope isolation, and expiry. |
| Verification and evaluation | The local preview checks for known-value leakage and re-detects untouched text. It also measures embedding cosine and elapsed time. The offline evaluation uses ground truth from both releases and verifies replacement output against the selected action and stored mappings. |

Source traceability comes from the proposal deck slides 16–24 and 30–31, the draft pp. 27–33, the evaluation document §§2–6 and 13–15, and the semester timeline. The explicit December request governs scope where the references use different dates or phase boundaries.

## Threat model and verified controls

| Exposure path | Verified control | Residual risk |
| --- | --- | --- |
| Raw text, task instructions, upload bytes, or mappings reach an external provider | Local browser binding, disabled telemetry, no cloud client, and a test that forbids DNS and socket connection while initializing the model and protecting text. Task instructions pass through the detector too. | The browser and operating system are part of the trusted device. A user can copy the preview elsewhere. |
| Uploaded metadata or unsupported file content enters the request | Parsing uses in-memory bytes and selects text only. Tests exercised metadata exclusion, invalid input, and blank PDFs. Input and extracted text have size limits. | Complex layouts, PDF extraction errors, embedded images in otherwise text-bearing pages, and document features outside the supported body extraction need further coverage. |
| An attacker obtains the vault database | A per-vault salt and scrypt-derived key protect authenticated mapping ciphertext. Project defaults put the vault outside the project folder. Mapping lookups require the passphrase and a request scope. | A compromised device, weak passphrase, or unlocked process can expose values. Scope and expiry metadata are visible in the database. Pseudonyms reveal repetition within a request. |
| An observer of the candidate learns an identity from raw values or surrounding context | Rules protect detected identifiers, rate combinations of quasi-identifiers, and flag known-value matches and residual detections. The benchmark independently checks gold values against the candidate. | Detectors miss entities. An observer with side information may infer identities even after exact values disappear. The preview has no formal re-identification guarantee. |

## Actual results

The final run used Windows 11, Python 3.12.16, Presidio Analyzer 2.2.362, spaCy 3.8.14, and `en_core_web_sm` 3.8.0. Both publishers’ samples use synthetic text. The preparation command selected 120 English records from each pinned source, sampling without replacement from the first 512 eligible unique texts with seed 20261219. This is a reproducible prefix sample. It represents neither an across-language benchmark nor a random draw across the entire release.

| Metric | OpenPII 1M validation subset | AI4Privacy 200K English subset |
| --- | ---: | ---: |
| Documents | 120 | 120 |
| Gold entities, including unmapped labels | 1,021, including 70 unmapped | 371, including 103 unmapped |
| True positives / false positives / false negatives | 233 / 488 / 788 | 108 / 184 / 263 |
| Precision | 32.32% | 36.99% |
| Recall | 22.82% | 29.11% |
| F1 | 26.75% | 32.58% |
| Leakage rate | 33.20% (339/1,021) | 34.50% (128/371) |
| Masking accuracy on selected gold entities | 100% (233/233) | 100% (108/108) |
| Verified correct replacements over all gold entities | 22.82% (233/1,021) | 29.11% (108/371) |
| Mean semantic similarity | 0.922 | 0.937 |
| Median processing time | 43.48 ms | 26.28 ms |
| Mean processing time | 45.91 ms | 26.78 ms |
| Candidates passing both local checks | 95/120 | 110/120 |
| Privacy-check passes with a gold-value match | 85/95 | 76/110 |

- Detection scores are micro-averaged over exact start, end, and canonical label. A predicted full name can miss the exact match when publisher annotations split given and family names.
- Leakage counts each annotated occurrence whose normalized whole value appears anywhere in the preview. The count can include common-word collisions and repeated values. It measures direct exposure and does not measure inferences.
- Masking accuracy uses exact-matched gold entities selected for transformation. Evaluation inspects the actual output and, for tokens, the encrypted vault lookup. For generalization, the check requires nonempty output without the full value. The all-gold figure shows why conditional accuracy does not imply strong protection.
- Semantic similarity uses the cosine of mean pretrained spaCy contextual token embeddings over original and protected requests. It is a lightweight proxy for meaning. Tasks were rotated using four fixed instructions. Task completion is unmeasured.
- Timings include request validation, detection, assessment, transforms, both checks, and encrypted mapping writes for ready-to-process text. The benchmark reuses an unlocked vault and a warm model. Model loading, vault unlock, file extraction, network time, and evaluation overhead are outside the reported corpus times.

The latest verification run passed **18 tests** with `python -m pytest -q`. It includes a regression for prose such as “employee ID is …,” which the initial detector missed. The two corpus subsets produced the same detection and leakage counts after this fix. The Streamlit health endpoint responded on loopback, and Streamlit AppTest submitted the example and verified the preview and vault write. [Aggregate output](results.json) · [OpenPII manifest](openpii.manifest.json) · [AI4Privacy manifest](ai4privacy.manifest.json)

## Files added

| Files | Purpose |
| --- | --- |
| `app.py`, `.streamlit/config.toml` | Local UI and private defaults |
| `anonymizer/__init__.py`, `ingestion.py`, `detection.py`, `policy.py`, `pipeline.py`, `vault.py` | Application and local protection components |
| `anonymizer/datasets.py`, `anonymizer/evaluate.py` | Dataset preparation and benchmark |
| `tests/test_milestone.py` | Focused milestone tests |
| `requirements.txt`, `requirements-dev.txt`, `.gitignore`, `README.md`, `AGENTS.md` | Dependencies, local exclusions, and operating guidance |
| `reports/` | Milestone report, aggregate metrics, and both preparation manifests |

## Remaining work

- Expand detector taxonomy and regional coverage. Manually adjudicate corpus annotations and add representative negative examples. Benchmark longer documents and additional languages separately.
- Improve re-identification checks and task utility. The first version flags uncertain results for local review. Automatic policy revision, per-entity overrides, and inference experiments remain pending.
- Defer the cloud gateway, response restoration, fixed-strategy baseline comparisons, task-success experiments, and final evaluation to subsequent milestones.

## Run the demo

On the implementation machine, run `.\.venv312\Scripts\python.exe -m streamlit run app.py` from the project root and open [the loopback demo](http://127.0.0.1:8501). Select **Load example**, supply a vault passphrase of at least 12 characters, then select **Protect and verify**. For a fresh install, follow the [README](../README.md).
