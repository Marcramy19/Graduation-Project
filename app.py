"""Loopback-only local review interface."""
import logging

import streamlit as st

from anonymizer.detection import Detector
from anonymizer.pipeline import process
from anonymizer.vault import Vault, default_path


DEMO_TASK = "Draft a status update identifying the participant. Include the age. Include the address."
DEMO_TEXT = (
    "John Smith is 37 years old and lives at 12 Oak Street. "
    "Client ID: C-5183. John Smith will deliver the project update on Monday."
)

logging.getLogger("presidio-analyzer").setLevel(logging.CRITICAL)
st.set_page_config(page_title="Adaptive Data Anonymization")
st.title("Adaptive Data Anonymization")
st.caption("Local preview for secure LLM integration")
st.write("Enter your task and text, upload a document, or load the synthetic example.")


@st.cache_resource
def load_detector():
    return Detector()


def fill_example():
    st.session_state.task = DEMO_TASK
    st.session_state.text = DEMO_TEXT


if st.button("Load example"):
    fill_example()
with st.form("request", clear_on_submit=False):
    task = st.text_input("Task", key="task", max_chars=2000)
    text = st.text_area("Text", key="text", height=180, max_chars=50_000)
    upload = st.file_uploader("Document (optional)", type=["txt", "pdf", "docx"])
    passphrase = st.text_input(
        "Vault passphrase", type="password", max_chars=256,
        help="Use at least 12 characters. Required when the policy creates reversible tokens.",
    )
    submitted = st.form_submit_button("Protect and verify", type="primary")

if submitted:
    try:
        with st.spinner("Processing locally…"):
            result = process(
                load_detector(), text, task,
                upload=(upload.name, upload.getvalue()) if upload else None,
                open_vault=lambda: Vault(default_path(), passphrase),
            )
    except ValueError as error:
        st.error(str(error))
    except Exception:
        st.error("Local processing failed. Check the model installation and vault access.")
    else:
        st.subheader("Protected candidate")
        if result.privacy_pass and result.utility_pass:
            st.info("The local scan found no remaining matches. Check the preview for missed sensitive values.")
        else:
            st.warning("Review required. One or more local checks flagged this candidate.")
        cols = st.columns(3)
        cols[0].metric("Local privacy scan", "No matches" if result.privacy_pass else "Matches found")
        cols[1].metric("Semantic similarity", f"{result.semantic_similarity:.3f}")
        cols[2].metric("Processing time", f"{result.timing_ms['total']:.0f} ms")
        st.caption(f"Previously detected values still present {result.known_leaks} · New detections {result.residual_hits}")
        st.code(result.candidate, language=None, wrap_lines=True)
        with st.expander("Review policy decisions"):
            st.write(f"Task category · {result.task_type}")
            if not result.edits:
                st.info("The detector found no supported entities.")
            else:
                st.dataframe([
                    {
                        "Field": "Task" if edit.decision.entity.start < result.text_offset else "Text",
                        "Type": edit.decision.entity.kind,
                        "Detector": edit.decision.entity.source,
                        "Confidence": round(edit.decision.entity.score, 2),
                        "Task need": edit.decision.need,
                        "Context risk": edit.decision.risk,
                        "Reason": edit.decision.reason,
                        "Action": edit.decision.action,
                    }
                    for edit in result.edits
                ], hide_index=True)
