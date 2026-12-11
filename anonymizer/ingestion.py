"""Extract visible text into memory. Original files and metadata stay local."""
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from docx import Document
from docx.table import Table
from pypdf import PdfReader

MAX_BYTES = 5 * 1024 * 1024
MAX_CHARS = 50_000
MAX_TASK = 2_000


def read_upload(filename: str, data: bytes) -> str:
    if not data or len(data) > MAX_BYTES:
        raise ValueError("Choose a nonempty file of 5 MB or less.")
    suffix = Path(filename).suffix.lower()
    try:
        if suffix == ".txt":
            text = data.decode("utf-8-sig")
            if "\x00" in text:
                raise ValueError("Choose a UTF-8 text file.")
        elif suffix == ".pdf":
            if not data.startswith(b"%PDF-"):
                raise ValueError("Choose a valid PDF file.")
            pdf = PdfReader(BytesIO(data))
            if pdf.is_encrypted or len(pdf.pages) > 100:
                raise ValueError("Choose an unencrypted PDF of at most 100 pages.")
            pages = []
            size = 0
            for page in pdf.pages:
                content = page.get_contents()
                if content is not None and len(content.get_data()) > 10 * MAX_BYTES:
                    raise ValueError("A PDF page exceeds the content limit.")
                page_text = page.extract_text()
                size += len(page_text)
                if size > MAX_CHARS:
                    raise ValueError("Extracted text exceeds 50,000 characters.")
                pages.append(page_text)
            if any(not page.strip() for page in pages):
                raise ValueError("Every PDF page must contain selectable text.")
            text = "\n\n".join(pages)
        elif suffix == ".docx":
            with ZipFile(BytesIO(data)) as archive:
                entries = archive.infolist()
                if len(entries) > 1000 or sum(item.file_size for item in entries) > 10 * MAX_BYTES:
                    raise ValueError("The DOCX exceeds the expanded size limit.")
                if "word/document.xml" not in archive.namelist():
                    raise ValueError("Choose a valid DOCX file.")
            doc = Document(BytesIO(data))
            blocks = []
            for item in doc.iter_inner_content():
                if isinstance(item, Table):
                    blocks.extend("\t".join(cell.text for cell in row.cells) for row in item.rows)
                else:
                    blocks.append(item.text)
            text = "\n".join(blocks)
        else:
            raise ValueError("Choose a TXT, PDF, or DOCX file.")
    except UnicodeError:
        raise ValueError("Choose a UTF-8 text file.") from None
    except ValueError:
        raise
    except Exception:
        raise ValueError("Could not extract text from this file.") from None
    if not text.strip() or len(text) > MAX_CHARS:
        raise ValueError("Choose a file with 1–50,000 characters of readable text.")
    return text
