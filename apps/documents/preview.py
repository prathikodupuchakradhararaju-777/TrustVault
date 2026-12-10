"""Server-side safe preview rendering (never serves original raw PDF or image bytes)."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import hashlib
import io
import json
import math
import textwrap

from PIL import Image, ImageDraw, ImageFont
from django.conf import settings
from pypdf import PdfReader

from apps.documents.validation import MAX_IMAGE_PIXELS, TXT_LINES_PER_PAGE

try:
    import fitz as _fitz  # Optional PyMuPDF high-fidelity renderer
except Exception:
    _fitz = None


class PreviewRenderError(Exception):
    """Raised when document integrity or preview rendering fails."""


def _verify_document_integrity(file_bytes: bytes, expected_sha256: str) -> None:
    actual = hashlib.sha256(file_bytes).hexdigest()
    if actual != expected_sha256:
        raise PreviewRenderError("Document SHA-256 integrity verification failed.")


def _render_pdf_page_pure_python(file_bytes: bytes, page: int) -> bytes:
    """Render a PDF page to a sanitized PNG image using pypdf + Pillow."""
    reader = PdfReader(io.BytesIO(file_bytes), strict=False)
    total_pages = len(reader.pages)
    if page < 1 or page > total_pages:
        raise PreviewRenderError("Requested preview page is out of range.")

    pdf_page = reader.pages[page - 1]
    extracted_text = (pdf_page.extract_text() or "").strip()

    width, height = 1020, 1320
    canvas = Image.new("RGB", (width, height), color=(255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    font = ImageFont.load_default()

    # Subtle page border and header bar
    draw.rectangle([20, 20, width - 20, height - 20], outline=(203, 213, 225), width=2)
    draw.rectangle([20, 20, width - 20, 66], fill=(15, 31, 56))
    draw.text((40, 36), f"TrustVault Protected PDF Preview  |  Page {page} of {total_pages}", fill=(255, 255, 255), font=font)

    y = 92
    line_height = 20
    if extracted_text:
        for para in extracted_text.splitlines():
            wrapped = textwrap.wrap(para, width=110) or [""]
            for line in wrapped:
                if y > height - 80:
                    draw.text((44, height - 52), "... [Content truncated to page preview bounds]", fill=(100, 116, 139), font=font)
                    break
                draw.text((44, y), line, fill=(15, 23, 42), font=font)
                y += line_height
            if y > height - 80:
                break
    else:
        draw.text((44, y), "[This PDF page contains vector/scanned graphics with no extractable text.]", fill=(71, 85, 105), font=font)
        # Render first embedded image on the page if present
        try:
            images = list(pdf_page.images)
            if images:
                with Image.open(io.BytesIO(images[0].data)) as emb:
                    emb_rgb = emb.convert("RGB")
                    emb_rgb.thumbnail((width - 100, height - 200), Image.Resampling.LANCZOS)
                    canvas.paste(emb_rgb, (50, y + 36))
        except Exception:
            pass

    out = io.BytesIO()
    canvas.save(out, format="PNG", optimize=True)
    return out.getvalue()


def _render_sync(file_bytes: bytes, extension: str, expected_sha256: str, page: int) -> tuple[bytes, str]:
    _verify_document_integrity(file_bytes, expected_sha256)

    if extension == "pdf":
        if _fitz is not None:
            pdf = _fitz.open(stream=file_bytes, filetype="pdf")
            try:
                if page < 1 or page > pdf.page_count:
                    raise PreviewRenderError("Requested preview page is out of range.")
                pdf_page = pdf.load_page(page - 1)
                rect = pdf_page.rect
                dpi = settings.PREVIEW_DPI
                max_side_pts = max(rect.width, rect.height, 1.0)
                if (max_side_pts / 72.0) * dpi > 2400:
                    dpi = max(72, int(2400 * 72.0 / max_side_pts))
                pix = pdf_page.get_pixmap(dpi=dpi, alpha=False)
                return pix.tobytes("png"), "image/png"
            finally:
                pdf.close()
        return _render_pdf_page_pure_python(file_bytes, page), "image/png"

    if extension in ("png", "jpg", "jpeg"):
        if page != 1:
            raise PreviewRenderError("Requested preview page is out of range.")
        previous_limit = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        try:
            with Image.open(io.BytesIO(file_bytes)) as img:
                mode = "RGBA" if img.mode in ("RGBA", "LA", "PA") else "RGB"
                converted = img.convert(mode)
                converted.thumbnail((1600, 1600), Image.Resampling.LANCZOS)
                out = io.BytesIO()
                # Fresh PNG encoding strips EXIF/comments/original container bytes
                converted.save(out, format="PNG", optimize=True)
                return out.getvalue(), "image/png"
        finally:
            Image.MAX_IMAGE_PIXELS = previous_limit

    if extension == "txt":
        text = file_bytes.decode("utf-8")
        lines = text.splitlines()
        total_pages = max(1, math.ceil(len(lines) / TXT_LINES_PER_PAGE))
        if page < 1 or page > total_pages:
            raise PreviewRenderError("Requested preview page is out of range.")
        start = (page - 1) * TXT_LINES_PER_PAGE
        end = start + TXT_LINES_PER_PAGE
        chunk = "\n".join(lines[start:end])
        payload = json.dumps(
            {"page": page, "total_pages": total_pages, "text": chunk},
            ensure_ascii=False,
        ).encode("utf-8")
        return payload, "application/json; charset=utf-8"

    raise PreviewRenderError("Unsupported preview format.")


def render_safe_preview_page(
    *,
    file_bytes: bytes,
    extension: str,
    expected_sha256: str,
    page: int,
) -> tuple[bytes, str]:
    """Render a single preview page within a bounded timeout."""
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(_render_sync, file_bytes, extension, expected_sha256, page)
        try:
            return future.result(timeout=settings.PREVIEW_RENDER_TIMEOUT_SECONDS)
        except FuturesTimeoutError as exc:
            raise PreviewRenderError("Document preview rendering timed out.") from exc
