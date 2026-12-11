"""Prepare deterministic English subsets from pinned public JSONL or local copies."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import random
from urllib.request import Request, urlopen


SOURCES = {
    "openpii": ("ai4privacy/pii-masking-openpii-1m",
                "ecfdc547f4a0955600cfe6ab98ba2a162207fcc0", "data/validation.jsonl"),
    "ai4privacy": ("ai4privacy/pii-masking-200k",
                   "7c22e6816b8fc24b7781e9f4e22016c698842dd0", "english_pii_43k.jsonl"),
}

LABEL_GROUPS = {
    "PERSON": "PERSON GIVENNAME SURNAME MIDDLENAME FIRSTNAME LASTNAME FULLNAME",
    "EMAIL": "EMAIL EMAILADDRESS",
    "PHONE": "PHONE PHONEIMEI PHONENUMBER TELEPHONENUM",
    "ADDRESS": "ADDRESS STREET STREETADDRESS BUILDINGNUM BUILDINGNUMBER SECONDARYADDRESS",
    "LOCATION": "LOCATION CITY COUNTY STATE COUNTRY ZIPCODE POSTALCODE",
    "ORG": "ORG ORGANIZATION COMPANY COMPANYNAME",
    "DATE": "DATE DATEOFBIRTH DOB TIME",
    "AGE": "AGE",
    "CARD": "CREDITCARD CREDITCARDNUMBER CARDNUMBER CCNUMBER",
    "ACCOUNT": "ACCOUNT ACCOUNTNUMBER BANKACCOUNTNUMBER IBAN BIC SWIFT BITCOINADDRESS ETHEREUMADDRESS LITECOINADDRESS",
    "IP": "IP IPADDRESS IPV4 IPV6",
    "SECRET": "PASSWORD PIN CVV CREDITCARDCVV",
    "ID": "ID PASSPORT PASSPORTNUMBER PASSPORTNUM IDNUMBER IDCARDNUM SSN SOCIALSECURITYNUMBER SOCIALNUM DRIVERLICENSENUM TAXNUM",
    "URL": "URL",
    "DEMOGRAPHIC": "GENDER SEX",
}
LABELS = {label: kind for kind, group in LABEL_GROUPS.items() for label in group.split()}


def normalize(row, source, pos):
    text = row["source_text"]
    annotations = row.get("privacy_mask")
    if annotations is None:
        annotations = row["span_labels"]
    if isinstance(annotations, str):
        annotations = json.loads(annotations)
    if not isinstance(text, str) or not text.strip() or not isinstance(annotations, list):
        raise ValueError("Invalid text or annotation list")
    spans = {}
    for annotation in annotations:
        if isinstance(annotation, dict):
            start, end, label = annotation["start"], annotation["end"], annotation["label"]
            expected = annotation.get("value")
        else:
            start, end, label = annotation
            expected = None
        if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(text):
            raise ValueError("Invalid character offsets")
        if expected is not None and expected != text[start:end]:
            raise ValueError("Annotated value differs from source slice")
        label = str(label).strip("[]<> ").upper()
        if not label:
            raise ValueError("Empty annotation label")
        kind = LABELS.get(label, f"UNMAPPED:{label}")
        spans[start, end, kind] = {"start": start, "end": end, "kind": kind, "label": label}
    return {
        "id": f"{source}:{pos}", "source_id": row.get("id"), "text": text,
        "spans": [spans[key] for key in sorted(spans)],
    }


def sample(lines, source, count, pool, seed):
    rows, seen = [], set()
    stats = Counter()
    for pos, raw in enumerate(lines, 1):
        stats["scanned"] += 1
        try:
            row = json.loads(raw)
            language = str(row.get("language", "")).lower().replace("_", "-")
            if language not in {"en", "english"} and not language.startswith("en-"):
                stats["non_english"] += 1
                continue
            record = normalize(row, source, pos)
        except (KeyError, ValueError, TypeError, AttributeError):
            stats["invalid"] += 1
            continue
        fingerprint = sha256(record["text"].encode()).digest()
        if fingerprint in seen:
            stats["duplicate_text"] += 1
            continue
        seen.add(fingerprint)
        rows.append(record)
        if len(rows) == pool:
            break
    if len(rows) < count:
        raise ValueError(f"{source} only yielded {len(rows)} eligible English rows. {dict(stats)}")
    indices = sorted(random.Random(seed).sample(range(len(rows)), count))
    return [rows[i] for i in indices], dict(stats, eligible_pool=len(rows))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=SOURCES)
    parser.add_argument("--input", type=Path, help="Use a local copy of the original JSONL")
    parser.add_argument("--out", type=Path, default=Path("data/prepared"))
    parser.add_argument("--count", type=int, default=120)
    parser.add_argument("--pool", type=int, default=512)
    parser.add_argument("--seed", type=int, default=20261219)
    args = parser.parse_args()
    if not 0 < args.count <= args.pool:
        parser.error("Require 0 < count <= pool")
    repo, revision, filename = SOURCES[args.source]
    url = f"https://huggingface.co/datasets/{repo}/resolve/{revision}/{filename}"
    stream = args.input.open("rb") if args.input else urlopen(
        Request(url, headers={"User-Agent": "adaptive-anonymization/1.0"}), timeout=60,
    )
    with stream:
        records, stats = sample(stream, args.source, args.count, args.pool, args.seed)
    args.out.mkdir(parents=True, exist_ok=True)
    prepared = "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records).encode()
    (args.out / f"{args.source}.jsonl").write_bytes(prepared)
    manifest = {
        "source": args.source, "dataset": repo, "origin": url if not args.input else "local JSONL",
        "count": args.count, "pool_limit": args.pool, "seed": args.seed, **stats,
        "prepared_sha256": sha256(prepared).hexdigest(),
        "labels": dict(sorted(Counter(span["label"] for row in records for span in row["spans"]).items())),
    }
    serialized = json.dumps(manifest, indent=2) + "\n"
    (args.out / f"{args.source}.manifest.json").write_text(serialized, encoding="utf-8")
    print(serialized, end="")


if __name__ == "__main__":
    main()
