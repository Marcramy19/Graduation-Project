from io import BytesIO
import json
from pathlib import Path
import socket
import sqlite3
import tomllib

from docx import Document
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject
import pytest
from streamlit.testing.v1 import AppTest

from anonymizer.datasets import normalize, sample
from anonymizer.detection import Detector, Entity, resolve_overlaps
from anonymizer.evaluate import detection_scores, evaluate
from anonymizer.ingestion import read_upload
from anonymizer.pipeline import process
from anonymizer.policy import choose_action
from anonymizer.vault import Vault


PASSPHRASE = "test-only passphrase"
TEXT = ("John Smith is 37 years old and lives at 12 Oak Street. Client ID: C-5183. "
        "John Smith will deliver the project update on Monday.")
TASK = "Draft an update for John Smith. Include the age. Include the address."


@pytest.fixture(scope="module")
def detector():
    return Detector()


@pytest.fixture(scope="module")
def vault(tmp_path_factory):
    return Vault(tmp_path_factory.mktemp("vault") / "mappings.sqlite3", PASSPHRASE)


@pytest.mark.parametrize(("kind", "need", "risk", "expected"), [
    ("PERSON", "essential", "low", "tokenize"),
    ("AGE", "essential", "high", "generalize_strong"),
    ("EMAIL", "essential", "high", "tokenize"),
    ("AGE", "useful", "low", "generalize"),
    ("AGE", "useful", "high", "generalize_strong"),
    ("ADDRESS", "useful", "high", "mask"),
    ("PERSON", "unnecessary", "low", "redact"),
    ("SECRET", "unnecessary", "high", "redact"),
])
def test_slide_22_policy(kind, need, risk, expected):
    assert choose_action(kind, need, risk) == expected


def test_demo_policy_and_request_scope(detector, vault):
    result = process(detector, TEXT, TASK, vault=vault)
    assert result.candidate.count("[PERSON_001]") == 3
    assert "[ADDRESS]" in result.candidate and "[removed]" in result.candidate
    assert "[PERSON_001] is an adult" in result.candidate
    assert all(value not in result.candidate for value in ("John Smith", "12 Oak Street", "C-5183"))
    assert result.privacy_pass and result.utility_pass
    assert result.timing_ms["total"] > 0
    assert vault.read(result.scope) == {"[PERSON_001]": "John Smith"}
    other = process(detector, TEXT, TASK, vault=vault)
    assert other.scope != result.scope and other.candidate == result.candidate


def test_structured_detection_and_no_network(monkeypatch):
    def reject_network(*args, **kwargs):
        pytest.fail("Runtime attempted a network connection")

    monkeypatch.setattr(socket.socket, "connect", reject_network)
    monkeypatch.setattr(socket, "getaddrinfo", reject_network)
    detector = Detector()
    text = "Email john.smith@example.test, call 01012345678. Password: Secret123!"
    detections = {(item.kind, text[item.start:item.end]) for item in detector.detect(text)}
    assert {("EMAIL", "john.smith@example.test"), ("PHONE", "01012345678"),
            ("SECRET", "Secret123!")} <= detections
    result = process(detector, text, "Summarize the status.")
    assert result.privacy_pass
    assert "Secret123!" not in result.candidate


def test_presidio_and_spacy(detector):
    text = "John Smith submitted card 4111 1111 1111 1111."
    assert {(entity.kind, entity.source) for entity in detector.detect(text)} >= {
        ("CARD", "presidio"), ("PERSON", "spacy"),
    }


def test_responsibilities_summary_redacts_employee_id_after_is(detector):
    text = (
        "Jane Smith is a software engineer at Example Technologies. Her email is jane@example.test, "
        "her phone number is 01012345679, and her employee ID is EMP-2042-123. "
        "She develops machine learning models and maintains the company's database."
    )
    result = process(detector, text, "Summarize the employee's professional responsibilities.")
    assert "EMP-2042-123" not in result.candidate
    assert "employee ID is [removed]" in result.candidate
    assert "develops machine learning models and maintains the company's database" in result.candidate


def test_overlap_retains_union_without_merging_adjacent():
    entities = resolve_overlaps([
        Entity(2, 6, "PERSON", 0.8, "spacy"),
        Entity(4, 9, "ADDRESS", 0.96, "regex"),
        Entity(9, 12, "AGE", 0.96, "regex"),
    ])
    assert [item.key for item in entities] == [(2, 9, "ADDRESS"), (9, 12, "AGE")]


def test_vault_ciphertext_passphrase_and_expiry(vault, monkeypatch):
    original = "Sensitive value 8873"
    vault.save("test-scope", {"[ID_001]": original})
    assert original.encode() not in vault.path.read_bytes()
    assert b"[ID_001]" not in vault.path.read_bytes()
    with pytest.raises(ValueError, match="unlock"):
        Vault(vault.path, "wrong but long password")
    assert vault.read("test-scope") == {"[ID_001]": original}
    assert vault.read("different-scope") == {}
    connection = sqlite3.connect(vault.path)
    try:
        expires = connection.execute("SELECT expires FROM mappings WHERE scope = 'test-scope'").fetchone()[0]
    finally:
        connection.close()
    monkeypatch.setattr("anonymizer.vault.time.time", lambda: expires)
    assert vault.read("test-scope") == {}


def make_pdf(text):
    writer = PdfWriter()
    page = writer.add_blank_page(612, 792)
    font = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): font}),
    })
    content = DecodedStreamObject()
    content.set_data(f"BT /F1 12 Tf 10 750 Td ({text}) Tj ET".encode())
    page.replace_contents(content)
    stream = BytesIO()
    writer.write(stream)
    return stream.getvalue()


def test_ingestion_and_metadata_exclusion(detector):
    email = "email@example.test"
    doc = Document()
    doc.core_properties.author = "metadata@example.test"
    doc.add_paragraph("Status update.")
    doc.add_table(rows=1, cols=1).cell(0, 0).text = email
    stream = BytesIO()
    doc.save(stream)
    assert read_upload("demo.DOCX", stream.getvalue()) == f"Status update.\n{email}"
    for filename, data in [
        ("demo.TXT", f"Status update. {email}".encode("utf-8-sig")),
        ("demo.PDF", make_pdf(f"Status update. {email}")),
        ("demo.DOCX", stream.getvalue()),
    ]:
        result = process(detector, "", "Summarize the status update.", upload=(filename, data))
        assert email not in result.candidate
        assert "metadata@example.test" not in result.source
        assert "[removed]" in result.candidate
    with pytest.raises(ValueError, match="selectable text"):
        read_upload("blank.pdf", make_pdf(""))
    with pytest.raises(ValueError, match="valid PDF"):
        read_upload("fake.pdf", b"fake")
    with pytest.raises(ValueError, match="UTF-8"):
        read_upload("bad.txt", b"\xff")


def test_annotation_validation_and_deterministic_sample():
    row = {
        "source_text": "Éva called.", "language": "en-US",
        "privacy_mask": [{"start": 0, "end": 3, "label": "GIVENNAME", "value": "Éva"}],
    }
    assert normalize(row, "openpii", 1)["spans"][0]["kind"] == "PERSON"
    bad = dict(row, privacy_mask=[{"start": 0, "end": 2, "label": "FIRSTNAME", "value": "Éva"}])
    lines = [json.dumps(item) for item in (bad, row, row, dict(row, language="de"))]
    outputs, stats = sample(lines, "openpii", 1, 2, 42)
    assert (stats["invalid"], stats["duplicate_text"], stats["non_english"]) == (1, 1, 1)
    assert outputs == sample(lines, "openpii", 1, 2, 42)[0]
    fallback = normalize({"source_text": "Éva", "span_labels": '[[0,3,"CUSTOM"]]'}, "test", 1)
    assert fallback["spans"][0]["kind"] == "UNMAPPED:CUSTOM"


def test_metrics_against_independent_gold(detector, vault):
    text = "please use john@example.test."
    rows = [
        {"text": text, "spans": [{"start": 11, "end": 28, "kind": "EMAIL"}]},
        {"text": "The priority is urgent.", "spans": [{"start": 16, "end": 22, "kind": "SECRET"}]},
    ]
    metrics = evaluate(detector, vault, rows)
    assert metrics["detection"] == detection_scores(1, 0, 1)
    assert metrics["leakage_rate"] == 0.5
    assert metrics["masking_accuracy"] == 1
    assert metrics["correctly_masked_over_all_gold"] == 0.5
    assert detection_scores(0, 0, 0)["f1"] is None


def test_ui_demo(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    config = tomllib.loads(Path(".streamlit/config.toml").read_text())
    assert config["server"]["address"] == "127.0.0.1"
    assert config["browser"]["gatherUsageStats"] is False
    app = AppTest.from_file("app.py", default_timeout=30).run()
    app.button[0].click().run()
    app.text_input[1].set_value(PASSPHRASE)
    app.button[1].click().run()
    assert not app.exception and not app.error
    assert "[PERSON_001]" in app.code[0].value and "[ADDRESS]" in app.code[0].value
    assert (tmp_path / "AdaptiveAnonymizer" / "vault.sqlite3").exists()
