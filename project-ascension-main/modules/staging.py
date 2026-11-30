"""
Secure File Staging Module for Project ASCENSION.

Provides safe, transactional file staging for uploaded scanner logs and KB documents:
- Sanitizes filenames against path traversal on Windows and POSIX.
- Generates unique server-side filenames to prevent overwrite collisions.
- Enforces strict extension and file size limits before and during writing.
- Stages files under dedicated data directories (e.g., data/staging/).
- Computes SHA-256 content hashes for transactional duplicate detection.
- Provides context-managed auto-cleanup for temporary files.
- Performs MIME/content type validation where practical.
"""

import hashlib
import os
import re
import uuid
from dataclasses import dataclass
from typing import Any, Optional, Set

from modules.config import Config
from modules.error_handling import UserFacingError
from modules.logger import get_logger

logger = get_logger("ascension.staging")

try:
    import puremagic

    HAS_PUREMAGIC = True
except ImportError:
    HAS_PUREMAGIC = False


def sanitize_filename(filename: str, default: str = "staged_file") -> str:
    """Sanitizes an untrusted filename to a safe basename.

    Prevents path traversal, strips directory paths (both Windows and POSIX),
    null bytes, control characters, and unsafe characters.

    Args:
        filename: Raw filename from upload metadata.
        default: Fallback name if sanitization leaves an empty string.

    Returns:
        Safe basename string.
    """
    if not filename or not isinstance(filename, str):
        return default

    # Remove null bytes and control characters
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", filename)

    # Normalize Windows and POSIX directory separators
    cleaned = cleaned.replace("\\", "/")

    # Extract strictly the final path component
    basename = cleaned.rsplit("/", 1)[-1].strip()

    # Strip repeated leading/trailing dots and traversal indicators
    basename = re.sub(r"^\.+", "", basename)
    basename = basename.replace("..", "")

    # Replace unsafe characters (keep alphanumeric, dots, dashes, underscores)
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", basename)

    # Collapse consecutive underscores or dots
    safe_name = re.sub(r"_+", "_", safe_name)
    safe_name = re.sub(r"\.+", ".", safe_name)
    safe_name = safe_name.strip("._- ")

    if not safe_name:
        return default

    return safe_name[:128]


def get_staging_dir(subdir: str = "staging") -> str:
    """Resolves and ensures a dedicated staging directory under Config.DATA_DIR.

    Args:
        subdir: Subdirectory name within Config.DATA_DIR.

    Returns:
        Absolute path to the staging directory.
    """
    base_data = Config.DATA_DIR
    staging_path = os.path.abspath(os.path.join(base_data, subdir))
    os.makedirs(staging_path, exist_ok=True)
    return staging_path


@dataclass
class StagedFile:
    """Represents a safely staged file on disk."""

    original_name: str
    sanitized_name: str
    server_path: str
    file_size: int
    extension: str
    content_hash: str
    mime_type: str = "application/octet-stream"
    retained: bool = False

    def cleanup(self) -> bool:
        """Removes the staged file from disk if not explicitly retained.

        Returns:
            True if file was deleted, False otherwise.
        """
        if self.retained:
            logger.debug("Staged file retained: %s", self.server_path)
            return False

        try:
            if os.path.exists(self.server_path):
                os.remove(self.server_path)
                logger.debug("Cleaned up temporary staged file: %s", self.server_path)
                return True
        except OSError as exc:
            logger.warning("Failed to clean up staged file %s: %s", self.server_path, exc)
        return False

    def __enter__(self) -> "StagedFile":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.cleanup()


def detect_content_type(file_path: str) -> str:
    """Detects actual content/MIME type of a file using puremagic with fallback."""
    if HAS_PUREMAGIC:
        try:
            detected = puremagic.from_file(file_path, mime=True)
            if detected:
                return str(detected)
        except Exception:
            pass

    import mimetypes

    guessed, _ = mimetypes.guess_type(file_path)
    return guessed or "application/octet-stream"


def stage_uploaded_file(
    uploaded_file: Any,
    allowed_extensions: Optional[Set[str]] = None,
    max_size: Optional[int] = None,
    retain: bool = False,
    subdir: str = "staging",
) -> StagedFile:
    """Safely stages an uploaded file to a dedicated, collision-free directory.

    Enforces extension whitelist and size constraints before and during write.
    Never concatenates uploaded_file.name directly to a path.

    Args:
        uploaded_file: Streamlit UploadedFile or file-like object with name and getbuffer/read.
        allowed_extensions: Whitelist of allowed extensions without dot (e.g. {'xml', 'json', 'csv'}).
        max_size: Maximum allowed size in bytes (defaults to Config.MAX_SCAN_FILE_SIZE).
        retain: If True, file will not be deleted when StagedFile context exits.
        subdir: Dedicated subdirectory under Config.DATA_DIR.

    Returns:
        StagedFile instance.

    Raises:
        UserFacingError: If file exceeds size limit, has forbidden extension, or fails validation.
    """
    raw_name = getattr(uploaded_file, "name", "upload.dat")
    sanitized_name = sanitize_filename(raw_name)

    # Check extension
    ext = (
        sanitized_name.rsplit(".", 1)[-1].lower()
        if "." in sanitized_name
        else ""
    )

    if allowed_extensions is not None:
        norm_allowed = {e.lower().lstrip(".") for e in allowed_extensions}
        if ext not in norm_allowed:
            raise UserFacingError(
                f"Unsupported file format '.{ext}' for '{sanitized_name}'. "
                f"Supported formats: {', '.join(sorted(norm_allowed))}."
            )

    limit = max_size if max_size is not None else Config.MAX_SCAN_FILE_SIZE

    # Pre-check size if available on object
    reported_size = getattr(uploaded_file, "size", None)
    if reported_size is not None and reported_size > limit:
        raise UserFacingError(
            f"File '{sanitized_name}' exceeds maximum allowed size "
            f"({reported_size / (1024 * 1024):.1f}MB > {limit / (1024 * 1024):.0f}MB)."
        )

    staging_dir = get_staging_dir(subdir=subdir)

    # Generate collision-free unique server filename
    unique_server_name = f"{uuid.uuid4().hex}_{sanitized_name}"
    server_path = os.path.abspath(os.path.join(staging_dir, unique_server_name))

    # Guard against directory traversal
    if not server_path.startswith(staging_dir):
        raise UserFacingError("Security error: Path traversal detected during staging.")

    hasher = hashlib.sha256()
    total_written = 0

    try:
        # Stream or buffer write
        with open(server_path, "wb") as f_out:
            if hasattr(uploaded_file, "getbuffer"):
                buf = uploaded_file.getbuffer()
                if len(buf) > limit:
                    raise UserFacingError(
                        f"File '{sanitized_name}' exceeds maximum allowed size "
                        f"({len(buf) / (1024 * 1024):.1f}MB > {limit / (1024 * 1024):.0f}MB)."
                    )
                f_out.write(buf)
                hasher.update(buf)
                total_written = len(buf)
            elif hasattr(uploaded_file, "read"):
                # Seek to beginning if supported
                if hasattr(uploaded_file, "seek"):
                    uploaded_file.seek(0)
                chunk_size = 64 * 1024
                while True:
                    chunk = uploaded_file.read(chunk_size)
                    if not chunk:
                        break
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8")
                    total_written += len(chunk)
                    if total_written > limit:
                        raise UserFacingError(
                            f"File '{sanitized_name}' exceeds maximum allowed size "
                            f"({total_written / (1024 * 1024):.1f}MB > {limit / (1024 * 1024):.0f}MB)."
                        )
                    hasher.update(chunk)
                    f_out.write(chunk)
            else:
                raise ValueError("Uploaded file object does not support getbuffer() or read().")

    except Exception:
        # Clean up partial write on failure
        if os.path.exists(server_path):
            try:
                os.remove(server_path)
            except OSError:
                pass
        raise

    mime = detect_content_type(server_path)

    return StagedFile(
        original_name=raw_name,
        sanitized_name=sanitized_name,
        server_path=server_path,
        file_size=total_written,
        extension=ext,
        content_hash=hasher.hexdigest(),
        mime_type=mime,
        retained=retain,
    )
