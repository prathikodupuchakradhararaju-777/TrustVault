"""Strict server-side file upload validation and content verification."""
from dataclasses import dataclass
import hashlib
import io
import math
import re

from PIL import Image, UnidentifiedImageError
from django.conf import settings
from pypdf import PdfReader
from pypdf.errors import PdfReadError

try:
    import fitz as _fitz  # Optional PyMuPDF high-fidelity renderer (unavailable if blocked by OS policy)
except Exception:
    _fitz = None

ALLOWED_EXTENSIONS = {"pdf", "txt", "png", "jpg", "jpeg"}
DANGEROUS_EXTENSIONS = {
    "html", "htm", "xhtml", "svg", "js", "mjs", "css", "xml",
    "php", "py", "rb", "pl", "sh", "bat", "cmd", "ps1", "exe", "dll", "msi",
}

EXPECTED_MIME_BY_EXT = {
    "pdf": "application/pdf",
    "txt": "text/plain",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
}

ACCEPTED_CLIENT_MIMES_BY_EXT = {
    "pdf": {"application/pdf", "application/x-pdf", "application/octet-stream", ""},
    "txt": {"text/plain", "application/octet-stream", ""},
    "png": {"image/png", "application/octet-stream", ""},
    "jpg": {"image/jpeg", "image/jpg", "image/pjpeg", "application/octet-stream", ""},
    "jpeg": {"image/jpeg", "image/jpg", "image/pjpeg", "application/octet-stream", ""},
}

MAX_IMAGE_DIMENSION = 10000
MAX_IMAGE_PIXELS = 25_000_000
TXT_LINES_PER_PAGE = 120


class FileValidationError(Exception):
    """Raised when an uploaded file violates format, size, or safety checks."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class ValidatedUpload:
    sanitized_filename: str
    extension: str
    mime_type: str
    file_size: int
    file_bytes: bytes
    sha256: str
    page_count: int


def sanitize_and_validate_filename(raw_name: str) -> tuple[str, str]:
    """Reject path traversal / dangerous names and return (safe_filename, lower_extension)."""
    if not raw_name or not isinstance(raw_name, str):
        raise FileValidationError("A valid filename is required.")

    # Reject explicit path traversal, directory separators, null bytes, or control chars
    if (
        "\x00" in raw_name
        or "\r" in raw_name
        or "\n" in raw_name
        or ".." in raw_name
        or "/" in raw_name
        or "\\" in raw_name
        or raw_name.startswith(".")
    ):
        raise FileValidationError("Invalid filename: path traversal or control characters are prohibited.")

    if "." not in raw_name:
        raise FileValidationError("Uploaded file must have a supported extension (PDF, TXT, PNG, JPG, JPEG).")

    base, ext = raw_name.rsplit(".", 1)
    ext = ext.strip().lower()

    if ext in DANGEROUS_EXTENSIONS:
        raise FileValidationError(f"File type '.{ext}' is prohibited for security reasons.")
    if ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError("Unsupported file format. Allowed formats: PDF, TXT, PNG, JPG, JPEG.")

    safe_base = re.sub(r"[^A-Za-z0-9._\- ()]", "_", base).strip(" ._")
    if not safe_base:
        safe_base = "document"
    safe_base = safe_base[:140]
    return f"{safe_base}.{ext}", ext


def validate_uploaded_file(uploaded_file) -> ValidatedUpload:
    """Validate file size, filename, client MIME consistency, magic bytes, and full parser integrity."""
    if uploaded_file is None:
        raise FileValidationError("No file was provided.")

    safe_filename, ext = sanitize_and_validate_filename(getattr(uploaded_file, "name", ""))

    size = getattr(uploaded_file, "size", None)
    if size is None:
        raise FileValidationError("Unable to determine uploaded file size.")
    if size == 0:
        raise FileValidationError("Empty files (0 bytes) are not allowed.")
    if size > settings.MAX_UPLOAD_BYTES:
        max_mb = settings.MAX_UPLOAD_BYTES // (1024 * 1024)
        raise FileValidationError(f"File exceeds the maximum allowed size of {max_mb} MB.", status_code=413)

    client_mime = (getattr(uploaded_file, "content_type", "") or "").split(";")[0].strip().lower()
    if client_mime and client_mime not in ACCEPTED_CLIENT_MIMES_BY_EXT[ext]:
        raise FileValidationError(
            f"Declared MIME type '{client_mime}' does not match '.{ext}' file format."
        )

    raw_bytes = uploaded_file.read()
    actual_size = len(raw_bytes)
    if actual_size == 0:
        raise FileValidationError("Empty files (0 bytes) are not allowed.")
    if actual_size > settings.MAX_UPLOAD_BYTES:
        max_mb = settings.MAX_UPLOAD_BYTES // (1024 * 1024)
        raise FileValidationError(f"File exceeds the maximum allowed size of {max_mb} MB.", status_code=413)

    page_count = 1
    if ext == "pdf":
        page_count = _validate_pdf_bytes(raw_bytes)
    elif ext in ("png", "jpg", "jpeg"):
        _validate_image_bytes(raw_bytes, expected_format="PNG" if ext == "png" else "JPEG")
    elif ext == "txt":
        page_count = _validate_text_bytes(raw_bytes)

    digest = hashlib.sha256(raw_bytes).hexdigest()
    return ValidatedUpload(
        sanitized_filename=safe_filename,
        extension=ext,
        mime_type=EXPECTED_MIME_BY_EXT[ext],
        file_size=actual_size,
        file_bytes=raw_bytes,
        sha256=digest,
        page_count=page_count,
    )


def _validate_pdf_bytes(raw_bytes: bytes) -> int:
    if not raw_bytes[:1024].lstrip().startswith(b"%PDF-"):
        raise FileValidationError("File content is not a valid PDF document.")

    if _fitz is not None:
        try:
            pdf = _fitz.open(stream=raw_bytes, filetype="pdf")
        except Exception as exc:
            raise FileValidationError("Malformed or unreadable PDF document.") from exc

        try:
            if pdf.is_encrypted:
                raise FileValidationError("Password-encrypted PDF files are not supported.")
            pages = pdf.page_count
            if pages < 1:
                raise FileValidationError("PDF document contains no pages.")
            if pages > settings.MAX_PDF_PAGES:
                raise FileValidationError(
                    f"PDF exceeds maximum allowed page limit of {settings.MAX_PDF_PAGES} pages."
                )
            page0 = pdf.load_page(0)
            page0.get_pixmap(dpi=72)
            return pages
        except FileValidationError:
            raise
        except Exception as exc:
            raise FileValidationError("PDF failed structural verification and rendering check.") from exc
        finally:
            pdf.close()

    # Pure-Python strict PDF validation via pypdf
    try:
        reader = PdfReader(io.BytesIO(raw_bytes), strict=True)
        if reader.is_encrypted:
            raise FileValidationError("Password-encrypted PDF files are not supported.")
        pages = len(reader.pages)
        if pages < 1:
            raise FileValidationError("PDF document contains no pages.")
        if pages > settings.MAX_PDF_PAGES:
            raise FileValidationError(
                f"PDF exceeds maximum allowed page limit of {settings.MAX_PDF_PAGES} pages."
            )
        # Touch page 0 object tree and text extraction to catch malformed streams
        _ = reader.pages[0].extract_text()
        return pages
    except FileValidationError:
        raise
    except (PdfReadError, ValueError, TypeError, KeyError, IndexError, OSError) as exc:
        raise FileValidationError("Malformed or unreadable PDF document.") from exc


def _validate_image_bytes(raw_bytes: bytes, *, expected_format: str) -> None:
    if expected_format == "PNG" and not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise FileValidationError("File content is not a valid PNG image.")
    if expected_format == "JPEG" and not raw_bytes.startswith(b"\xff\xd8\xff"):
        raise FileValidationError("File content is not a valid JPEG image.")

    previous_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            if img.format != expected_format:
                raise FileValidationError(f"Image format mismatch: expected {expected_format}.")
            width, height = img.size
            if width <= 0 or height <= 0 or width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
                raise FileValidationError("Image dimensions exceed safety limits.")
            if width * height > MAX_IMAGE_PIXELS:
                raise FileValidationError("Image pixel count exceeds decompression safety limit.")
            img.verify()
        # Re-open and decode pixel data fully to detect truncated/corrupted payloads
        with Image.open(io.BytesIO(raw_bytes)) as img_decode:
            img_decode.load()
    except FileValidationError:
        raise
    except Image.DecompressionBombError as exc:
        raise FileValidationError("Image rejected due to decompression bomb protection.") from exc
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise FileValidationError("Malformed or corrupted image file.") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = previous_limit


def _validate_text_bytes(raw_bytes: bytes) -> int:
    if b"\x00" in raw_bytes:
        raise FileValidationError("Binary content is not allowed in TXT files.")
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FileValidationError("TXT files must be valid UTF-8 encoded plain text.") from exc

    for ch in decoded:
        code = ord(ch)
        if code < 32 and ch not in ("\n", "\r", "\t"):
            raise FileValidationError("TXT file contains invalid control characters.")

    lines = decoded.splitlines()
    return max(1, math.ceil(len(lines) / TXT_LINES_PER_PAGE))
