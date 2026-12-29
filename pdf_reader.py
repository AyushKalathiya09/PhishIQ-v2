"""Get the text and link targets out of an email saved as PDF.

The file is only parsed. Scripts and attachments inside it are never run.
"""
import io

from pypdf import PdfReader

MAX_PAGES = 20
MAX_CHARS = 100_000


def read_pdf(data):
    """Return (text, links). Raises ValueError with a message for the user."""
    try:
        reader = PdfReader(io.BytesIO(data))
        text, links = [], []
        for page in list(reader.pages)[:MAX_PAGES]:
            text.append(page.extract_text() or '')
            for ref in page.get('/Annots') or []:
                action = ref.get_object().get('/A')
                uri = action.get_object().get('/URI') if action else None
                if uri:
                    links.append(str(uri))
    except Exception:   # damaged or password-protected files raise many types
        raise ValueError("That PDF could not be read. It may be damaged or password protected.")

    text = '\n'.join(text).strip()[:MAX_CHARS]
    if not text and not links:
        raise ValueError("No text found. A scanned picture of an email cannot be read.")
    return text, links[:50]
