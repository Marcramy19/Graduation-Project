"""Task need, context risk, and the policy from proposal slide 22."""
from dataclasses import dataclass
import re

from .detection import Entity


TASKS = {
    "draft": r"\b(?:draft|write|compose|address a|reply)\b",
    "schedule": r"\b(?:schedule|appointment|calendar|timeline)\b",
    "contact": r"\b(?:contact list|contact details|outreach|directory)\b",
    "demographic": r"\b(?:demographic|age group|eligibility|age range)\b",
    "summarize": r"\b(?:summari[sz]\w*|recap|overview)\b",
    "translate": r"\btranslat\w*\b",
    "extract": r"\b(?:extract|list|identify|compare|track)\b",
}
TASK_NEEDS = {
    "draft": {"PERSON": "essential"},
    "schedule": {"DATE": "essential", "PERSON": "essential", "LOCATION": "useful"},
    "contact": {"PERSON": "essential", "ORG": "useful", "EMAIL": "essential", "PHONE": "essential"},
    "demographic": {"AGE": "essential", "LOCATION": "useful", "DEMOGRAPHIC": "useful"},
    "summarize": {"PERSON": "useful", "DATE": "useful", "LOCATION": "useful", "ORG": "useful"},
    "translate": {"PERSON": "essential", "ORG": "essential", "DATE": "useful", "LOCATION": "useful"},
}
HINTS = {
    "PERSON": r"name(?:s)?|people|person(?:s)?|participant(?:s)?|recipient(?:s)?",
    "AGE": r"age(?:s)?", "DATE": r"date(?:s)?|time(?:s)?", "ORG": r"organi[sz]ation(?:s)?|compan(?:y|ies)",
    "LOCATION": r"locations?|cities|city|regions?", "ADDRESS": r"(?:street )?address(?:es)?",
    "EMAIL": r"e-?mail(?:s| addresses)?", "PHONE": r"phones?(?: numbers?)?",
    "ID": r"identifiers?|(?:client|employee|patient) ids?", "CARD": r"credit cards?",
    "ACCOUNT": r"bank accounts?", "IP": r"ip addresses?", "URL": r"urls?|links?",
}
GENERALIZABLE = {"AGE", "DATE", "LOCATION", "ORG", "DEMOGRAPHIC"}
DIRECT = {"EMAIL", "PHONE", "ID", "IP", "CARD", "ACCOUNT", "ADDRESS", "SECRET", "URL"}
QUASI = {"AGE", "DATE", "LOCATION", "ORG", "DEMOGRAPHIC"}
SENSITIVE_CONTEXT = re.compile(
    r"\b(?:patient|diagnos\w+|medical|clinic|therapy|salary|payroll|lawsuit|witness|"
    r"confidential|bankruptcy|minor|disciplinary)\b", re.I,
)


@dataclass(frozen=True)
class Decision:
    entity: Entity
    need: str
    risk: str
    action: str
    reason: str


def classify_task(task):
    return next((name for name, pattern in TASKS.items() if re.search(pattern, task, re.I)), "other")


def choose_action(kind, need, risk):
    if need == "unnecessary":
        return "redact"
    if need == "essential":
        return "generalize_strong" if risk == "high" and kind in GENERALIZABLE else "tokenize"
    if risk == "low":
        return "generalize"
    return "generalize_strong" if kind in GENERALIZABLE else "mask"


def assess(text, task, entities):
    task_type = classify_task(task)
    context_high = bool(SENSITIVE_CONTEXT.search(text))
    combination = len({entity.kind for entity in entities} & QUASI) >= 2
    decisions = []
    for entity in entities:
        kind = entity.kind
        need = TASK_NEEDS.get(task_type, {}).get(kind, "unnecessary")
        hint = HINTS.get(kind)
        if hint:
            approx = rf"\b(?:approximate|include|mention|use|keep)\s+(?:the\s+)?(?:{hint})\b"
            exact = rf"\b(?:extract|list|identify|track|compare|required|exact)\s+(?:the\s+)?(?:{hint})\b"
            negated = rf"\b(?:ignore|omit|exclude|without|remove|redact|do not include|don't include)\s+(?:the\s+)?(?:{hint})\b"
            if re.search(negated, task, re.I):
                need = "unnecessary"
            elif re.search(exact, task, re.I):
                need = "essential"
            elif re.search(approx, task, re.I) and need != "essential":
                need = "useful"
        if kind == "SECRET":
            need = "unnecessary"
        reason = (
            "direct identifier" if kind in DIRECT else
            "sensitive subject matter" if context_high else
            "combination of quasi-identifiers" if combination and kind in QUASI | {"PERSON"} else
            "uncertain detection" if entity.score < 0.65 else
            "low contextual risk"
        )
        risk = "low" if reason == "low contextual risk" else "high"
        decisions.append(Decision(entity, need, risk, choose_action(kind, need, risk), reason))
    return task_type, decisions
