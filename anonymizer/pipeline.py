"""Local request handling, transformations and dual verification."""
from collections import Counter
from dataclasses import dataclass, replace
import re
from time import perf_counter
import unicodedata
from uuid import uuid4

import numpy as np

from .detection import resolve_overlaps
from .ingestion import MAX_CHARS, MAX_TASK, read_upload
from .policy import Decision, assess


UTILITY_THRESHOLD = 0.65
GENERAL_LABELS = {
    "DATE": "a date or time", "LOCATION": "a geographic area",
    "ORG": "an organization", "DEMOGRAPHIC": "a demographic detail",
}


def normalize(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def contains_value(normalized_text, value):
    value = normalize(value)
    return bool(value and re.search(r"(?<!\w)" + re.escape(value) + r"(?!\w)", normalized_text))


@dataclass(frozen=True)
class Edit:
    decision: Decision
    start: int
    end: int


@dataclass
class Result:
    scope: str
    source: str
    candidate: str
    edits: list[Edit]
    task_type: str
    text_offset: int
    known_leaks: int
    residual_hits: int
    semantic_similarity: float
    timing_ms: dict[str, float]

    @property
    def privacy_pass(self):
        return self.known_leaks == 0 and self.residual_hits == 0

    @property
    def utility_pass(self):
        return self.semantic_similarity >= UTILITY_THRESHOLD


def generalize(value, kind, strong):
    if kind == "AGE" and (number := re.match(r"\d{1,3}\b", value)):
        age = int(number[0])
        if strong:
            return "a minor" if age < 18 else "an older adult" if age >= 65 else "an adult"
        low = (age // 10) * 10
        return f"age {low}–{low + 9}"
    if kind == "DATE" and not strong:
        if year := re.search(r"(?<!\d)(?:19|20)\d{2}(?!\d)", value):
            if normalize(value) != year[0]:
                return f"in {year[0]}"
    return GENERAL_LABELS.get(kind, f"a {kind.lower().replace('_', ' ')} detail")


def transform(source, decisions):
    counters = Counter()
    alias_by_value = {}
    mappings = {}
    pieces, edits = [], []
    cursor = length = 0
    occupied = set(re.findall(r"\[[A-Z][A-Z0-9_]*_\d+\]", source.upper()))
    for decision in decisions:
        entity = decision.entity
        value = source[entity.start:entity.end]
        if decision.action == "tokenize":
            key = entity.kind, unicodedata.normalize("NFC", value)
            token = alias_by_value.get(key)
            if token is None:
                while True:
                    counters[entity.kind] += 1
                    token = f"[{entity.kind}_{counters[entity.kind]:03d}]"
                    if token not in occupied:
                        break
                alias_by_value[key] = token
                mappings[token] = value
            replacement = token
        elif decision.action == "mask":
            replacement = f"[{entity.kind}]"
        elif decision.action == "redact":
            replacement = "[removed]"
        else:
            replacement = generalize(value, entity.kind, decision.action == "generalize_strong")
        prefix = source[cursor:entity.start]
        pieces.extend((prefix, replacement))
        start = length + len(prefix)
        length = start + len(replacement)
        edits.append(Edit(decision, start, length))
        cursor = entity.end
    pieces.append(source[cursor:])
    return "".join(pieces), edits, mappings


def semantic_similarity(detector, original, candidate):
    """Cosine of mean contextual token embeddings from spaCy's pretrained tok2vec."""
    with detector.lock:
        docs = list(detector.nlp.pipe((original, candidate), disable=[
            pipe for pipe in detector.nlp.pipe_names if pipe != "tok2vec"
        ]))
    embeddings = []
    for doc in docs:
        indices = [token.i for token in doc if not token.is_space and not token.is_punct]
        if not indices:
            return 0.0
        embeddings.append(doc.tensor[indices].mean(axis=0))
    first, second = embeddings
    denominator = np.linalg.norm(first) * np.linalg.norm(second)
    return float(np.clip(np.dot(first, second) / denominator, -1, 1)) if denominator else 0.0


def process(detector, text, task, *, upload=None, vault=None, open_vault=None):
    start = perf_counter()
    if not task.strip() or len(task) > MAX_TASK:
        raise ValueError("Enter a task of 1–2,000 characters.")
    if upload is not None:
        extracted = read_upload(*upload)
        text = f"{text}\n\n{extracted}" if text.strip() else extracted
    if not text.strip() or len(text) > MAX_CHARS:
        raise ValueError("Provide 1–50,000 characters of text or upload a file.")
    task_prefix = "Task: "
    body_prefix = "\n\nText:\n"
    text_offset = len(task_prefix) + len(task) + len(body_prefix)
    source = task_prefix + task + body_prefix + text
    parsed = perf_counter()

    entities = []
    for value, offset in ((task, len(task_prefix)), (text, text_offset)):
        entities.extend(replace(item, start=item.start + offset, end=item.end + offset)
                        for item in detector.detect(value))
    # Search for exact known repeats in either field, even when the NER context changed.
    repeats = {}
    for entity in entities:
        value = source[entity.start:entity.end]
        if len(value) >= 3:
            key = value, entity.kind
            if key not in repeats or entity.score > repeats[key].score:
                repeats[key] = entity
    entities = resolve_overlaps([
        *entities,
        *(replace(entity, start=match.start() + offset, end=match.end() + offset)
          for (value, _), entity in repeats.items()
          for field, offset in ((task, len(task_prefix)), (text, text_offset))
          for match in re.finditer(r"(?<!\w)" + re.escape(value) + r"(?!\w)", field)),
    ])
    detected = perf_counter()
    task_type, decisions = assess(source, task, entities)
    assessed = perf_counter()
    candidate, edits, mappings = transform(source, decisions)
    transformed = perf_counter()

    normalized = normalize(candidate)
    known_leaks = sum(contains_value(normalized, source[entity.start:entity.end]) for entity in entities)
    fragments = []
    cursor = 0
    for edit in edits:
        fragments.append(candidate[cursor:edit.start])
        fragments.append(" " * (edit.end - edit.start))
        cursor = edit.end
    fragments.append(candidate[cursor:])
    residual_hits = len(detector.detect("".join(fragments)))
    privacy_checked = perf_counter()
    similarity = semantic_similarity(detector, source, candidate)
    utility_checked = perf_counter()

    scope = uuid4().hex
    if mappings:
        vault = vault or (open_vault() if open_vault is not None else None)
        if vault is None:
            raise ValueError("Enter a passphrase to store this request's encrypted token mappings.")
        vault.save(scope, mappings)
    finished = perf_counter()
    timing = {
        "ingestion": (parsed - start) * 1000,
        "detection": (detected - parsed) * 1000,
        "assessment": (assessed - detected) * 1000,
        "transforms": (transformed - assessed) * 1000,
        "privacy_check": (privacy_checked - transformed) * 1000,
        "utility_check": (utility_checked - privacy_checked) * 1000,
        "vault": (finished - utility_checked) * 1000,
        "total": (finished - start) * 1000,
    }
    return Result(scope, source, candidate, edits, task_type, text_offset,
                  known_leaks, residual_hits, similarity, timing)
