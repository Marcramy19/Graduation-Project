"""Hybrid English detection with explicit overlap handling."""
from dataclasses import dataclass
import re
from threading import RLock

import spacy
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider


@dataclass(frozen=True)
class Entity:
    start: int
    end: int
    kind: str
    score: float = 1.0
    source: str = "annotation"

    @property
    def key(self):
        return self.start, self.end, self.kind


RULES = {
    "EMAIL": r"(?<![\w.+-])[a-z0-9.!#$%&'*+/=?^_{|}~\x60-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?![\w-])",
    "PHONE": r"(?<!\w)(?:\+20[ -]?1|01)[0125](?:[ -]?\d){8}(?!\w)",
    "AGE": r"\b(?:age[ :]+(?P<value>\d{1,3})|\d{1,3}[ -]+years?[ -]+old)\b",
    "ID": (
        r"\b(?:(?:client|customer|employee|national|patient)\s+id\b"
        r"|passport\b(?:\s+(?:number\b|no\b\.?))?)"
        r"\s*(?:is\b\s*)?[:#=]?\s*(?P<value>[a-z0-9-]*\d[a-z0-9-]*)\b"
    ),
    "ADDRESS": r"\b\d{1,6}\s+(?:[a-z][a-z.'-]*[ \t]+){1,5}(?:street|st\.?|road|rd\.?|avenue|ave\.?|lane|ln\.?|drive|boulevard|blvd|way|court|ct)\b",
    "SECRET": r"\b(?:password|passcode|api[ _-]?key|access[ _-]?token)\s*[:=]\s*(?P<value>[^\s,;<>]+)",
}
COMPILED_RULES = {kind: re.compile(rule, re.I) for kind, rule in RULES.items()}
ALIASES = {
    "EMAIL_ADDRESS": "EMAIL", "PHONE_NUMBER": "PHONE", "DATE_TIME": "DATE",
    "IP_ADDRESS": "IP", "CREDIT_CARD": "CARD", "CRYPTO": "ACCOUNT",
    "IBAN_CODE": "ACCOUNT", "US_BANK_NUMBER": "ACCOUNT",
    "ORGANIZATION": "ORG", "NRP": "DEMOGRAPHIC", "MEDICAL_LICENSE": "ID",
    "US_SSN": "ID", "US_ITIN": "ID", "US_PASSPORT": "ID", "US_DRIVER_LICENSE": "ID",
    "UK_NHS": "ID",
}


def resolve_overlaps(candidates):
    """Keep deterministic labels while covering the full union of conflicting spans."""
    grouped = []
    for entity in sorted(candidates, key=lambda item: (item.start, item.end)):
        if grouped and entity.start < grouped[-1][1]:
            grouped[-1][0].append(entity)
            grouped[-1] = (grouped[-1][0], max(grouped[-1][1], entity.end))
        else:
            grouped.append(([entity], entity.end))

    resolved = []
    for group, end in grouped:
        winner = max(group, key=lambda item: (
            item.source == "regex", item.score, item.end - item.start, item.kind,
        ))
        resolved.append(Entity(group[0].start, end, winner.kind, winner.score, winner.source))
    return resolved


class Detector:
    def __init__(self):
        if not spacy.util.is_package("en_core_web_sm"):
            raise RuntimeError("Install en_core_web_sm before running the local detector.")
        provider = NlpEngineProvider(nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            "ner_model_configuration": {
                "model_to_presidio_entity_mapping": {
                    "PERSON": "PERSON", "ORG": "ORGANIZATION", "GPE": "LOCATION",
                    "LOC": "LOCATION", "FAC": "LOCATION", "DATE": "DATE_TIME",
                    "TIME": "DATE_TIME", "NORP": "NRP",
                },
            },
        })
        self.engine = provider.create_engine()
        self.analyzer = AnalyzerEngine(nlp_engine=self.engine, supported_languages=["en"])
        # Presidio's email recognizer can fetch suffix lists through tldextract.
        # The local regex supplies email detection without that network dependency.
        self.analyzer.registry.remove_recognizer("EmailRecognizer")
        self.nlp = self.engine.nlp["en"]
        self.lock = RLock()

    def detect(self, text):
        if not text.strip():
            return []
        with self.lock:
            matches = self.analyzer.analyze(text=text, language="en", score_threshold=0.45)
        candidates = [
            Entity(hit.start, hit.end, ALIASES.get(hit.entity_type, hit.entity_type), hit.score,
                   "spacy" if "spacy" in hit.recognition_metadata.get("recognizer_name", "").lower()
                   else "presidio")
            for hit in matches
        ]
        for kind, regex in COMPILED_RULES.items():
            for match in regex.finditer(text):
                group = "value" if "value" in regex.groupindex and match["value"] is not None else 0
                start, end = match.span(group)
                if kind == "AGE" and int(re.match(r"\d+", text[start:end])[0]) > 120:
                    continue
                candidates.append(Entity(start, end, kind, 0.96, "regex"))
        return resolve_overlaps(candidates)
