"""Read the text inside a QR code picture."""
import io
from urllib.parse import parse_qs, urlparse

import cv2
import numpy as np
from PIL import Image

MAX_PIXELS = 25_000_000


def read_qr(data):
    """Return the decoded text, or None. Raises ValueError for a bad image."""
    try:
        with Image.open(io.BytesIO(data)) as image:   # header only, checks the size
            if image.width * image.height > MAX_PIXELS:
                raise ValueError("The picture is too large.")
            pixels = np.array(image.convert('L'))
    except (OSError, Image.DecompressionBombError):
        raise ValueError("That file is not a readable picture.")

    detector = cv2.QRCodeDetector()
    # A white border helps with tightly cropped codes.
    for candidate in (pixels, cv2.copyMakeBorder(pixels, 40, 40, 40, 40,
                                                 cv2.BORDER_CONSTANT, value=255)):
        text = detector.detectAndDecode(candidate)[0]
        if text:
            return text.strip()
    return None


def upi_details(text):
    """Payee details of a UPI payment code, or None."""
    if not text.lower().startswith('upi://'):
        return None
    try:
        query = parse_qs(urlparse(text).query)
    except ValueError:
        return None
    first = lambda key: query.get(key, [''])[0][:100]
    return {'payee_id': first('pa'), 'name': first('pn'), 'amount': first('am')}
