# Repository guidance

- Preserve the original references under `Docs/`. Use proposal slides 19–24 for the local data flow and decision matrix, and the evaluation document for metric definitions.
- Keep raw text, uploads, task instructions, keys, and vault mappings local. Keep the UI bound to loopback with telemetry disabled. Keep evaluation output aggregate and keep raw datasets, local credentials, and vaults out of version control.
- Route UI and experiments through `anonymizer.pipeline.process`. Keep ingestion, detection, assessment, policy, transformation, verification, and storage independently testable.
- Use half-open Python character offsets. Score detection by exact start, end, and canonical type per document. Retain unmapped gold labels and disclose changes to annotation scope or sampling.
- Use Python 3.12 and `requirements-dev.txt`. Run `python -m pytest -q` after changes. Rerun both prepared subsets when changing detection, privacy, utility, or performance behavior.
- Keep results traceable to a real run. Report denominators, dataset revisions, seed, model versions, and limitations. Follow the milestone report for currently deferred features.
