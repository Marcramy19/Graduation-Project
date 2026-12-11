# Adaptive Data Anonymization for Secure LLM Integration

The December milestone is a local preview of the anonymization middleware. Enter a task and text or upload a TXT, text-based PDF, or DOCX. The app shows the transformed request, each policy decision, and the privacy and utility checks. The Streamlit server listens on loopback and the workflow has no cloud gateway.

## Run the demo on Windows

From the project root in PowerShell, use Python 3.12. The local milestone run used `.venv312`. Use it in place of `.venv` below if it is available on this machine.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Open [localhost:8501](http://127.0.0.1:8501). Select **Load example**, enter a passphrase of at least 12 characters, then select **Protect and verify**. The example demonstrates all four transformations and repeats the same pseudonym. Try a different task to see the policy change.

Package and model installation requires network access. The installed spaCy model runs offline. The UI keeps text and uploads in local session memory and displays a plain-text candidate. TXT uses UTF-8, PDF requires selectable text on each page, and DOCX extracts body paragraphs and table text. The limit is 5 MB per file and 50,000 characters of combined source text. Document metadata is excluded from the candidate.

Mappings live in a local SQLite database under `%LOCALAPPDATA%/AdaptiveAnonymizer` on Windows or `~/.local/share/AdaptiveAnonymizer` on systems without `LOCALAPPDATA`. A passphrase unlocks the vault when a request creates tokens. Use the same passphrase on subsequent requests. Fernet encrypts each request's mapping, using a key derived with scrypt. Mappings expire after 24 hours and expired rows are removed on a subsequent write.

## Architecture

See the [technical guide](TECHNICAL_GUIDE.md) for the implementation walkthrough, file inventory, and current limits.

```text
Local UI → ingest and validate → detect → assess task and risk → select policy
         → transform → verify privacy and utility → local review
                      ↳ encrypted, request-scoped token mappings
```

The application entry point is `anonymizer.pipeline.process`. It combines Presidio recognizers, spaCy English NER and project regexes. The policy follows slide 22.

| Task need | Low contextual risk | High contextual risk |
| --- | --- | --- |
| Essential | Consistent pseudonym | Stronger generalization for supported types, otherwise consistent pseudonym |
| Useful but approximate | Generalize | Stronger generalization for supported types, otherwise typed mask |
| Unnecessary | Redact | Redact |

The UI's privacy check looks for remaining known values and re-runs detection over untouched text. Semantic similarity is cosine similarity over mean pretrained spaCy contextual token embeddings. The prototype marks a cosine below 0.65 for review. These checks have limited coverage. The measured gaps are documented in the [milestone report](reports/DECEMBER_19_MILESTONE.md).

## Prepare data and reproduce the evaluation

```powershell
.\.venv\Scripts\python.exe -m anonymizer.datasets openpii
.\.venv\Scripts\python.exe -m anonymizer.datasets ai4privacy
.\.venv\Scripts\python.exe -m anonymizer.evaluate data/prepared/openpii.jsonl data/prepared/ai4privacy.jsonl
.\.venv\Scripts\python.exe -m pytest -q
```

Preparation streams from the pinned publisher JSONL or reads an original local copy via `--input PATH`. It filters for English, validates half-open character spans against their source values, removes duplicate text, and samples 120 records from the first 512 eligible rows using seed 20261219. The OpenPII subset uses the validation split. The AI4Privacy subset uses its English release file. Unknown classes keep an explicit `UNMAPPED:` prefix and count in the benchmark. Prepared text and annotations stay in the ignored `data/` directory. Evaluation writes aggregate counts, per-type scores, and processing times to `reports/results.json`.

The source datasets and their usage terms are provided by the publishers. [OpenPII 1M dataset card](https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1m) · [AI4Privacy 200K dataset card](https://huggingface.co/datasets/ai4privacy/pii-masking-200k)
