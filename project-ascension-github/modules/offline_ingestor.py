"""
Offline Data Ingestor Module.

This module implements the `OfflineIngestor` class, which manages the reliable parsing,
validation, and ingestion of local, air-gapped threat intelligence datasets into the AI engine.
It natively supports diverse data formats, including ExploitDB CSV manifests and custom
JSON vulnerability packages.

Architectural highlights include:
- Strict path traversal protections ensuring filesystem security.
- Robust, fallback-based encoding handling for mixed-character exploit payloads.
- Stateful ingestion tracking to prevent duplicate processing of updates.
"""

import csv
import datetime
import json
import os
import shutil

from modules.ai_engine import get_shared_ai_engine
from modules.config import Config
from modules.logger import get_logger

logger = get_logger("ascension.offline_ingestor")


class OfflineIngestor:
    """
    Handles ingestion of offline/airgapped data sources like ExploitDB and custom JSON updates.
    """

    def __init__(self, ai_engine=None):
        """
        Initializes the OfflineIngestor instance.

        Sets up paths for ExploitDB data and update directories based on the Config.
        If no AI engine is provided, it uses the shared global AI engine.

        Args:
            ai_engine: Optional AI engine instance. If None, the shared AI engine is used.
        """
        self.exploitdb_path = Config.EXPLOITDB_PATH
        self.csv_path = Config.EXPLOITDB_CSV
        # Use shared instance if not provided to enforce global rate limiting
        self.ai_engine = ai_engine if ai_engine else get_shared_ai_engine()
        self.updates_dir = Config.UPDATES_DIR

    def ingest_exploitdb(self, limit=50):
        """
        Ingest and vectorize exploits from the locally synchronized ExploitDB repository.

        Reads the ExploitDB CSV manifest, strictly validates its required schema, and
        securely resolves the underlying exploit code files. Parses and combines this
        structured metadata and raw code into a rich context block, which is then fed
        into the global AI engine's vector store.

        Args:
            limit (int): The maximum number of recent exploits to ingest during this run,
                preventing memory exhaustion and indexing overload. Defaults to 50.

        Raises:
            OSError: Handled internally; may occur during payload file reading operations.
            csv.Error: Handled internally; triggered if the manifest CSV is severely malformed.

        Returns:
            tuple[bool, str]: A tuple comprising a success flag and a descriptive status message.
        """
        if not os.path.exists(self.csv_path):
            logger.error(f"ExploitDB CSV not found at: {self.csv_path}")
            return False, f"ExploitDB CSV not found at: {self.csv_path}"

        ingested_count = 0
        errors = []

        try:
            with open(self.csv_path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)

                # Validate CSV Schema (Issue #85) to ensure structure is intact
                required_columns = {
                    "file",
                    "description",
                    "date",
                    "author",
                    "platform",
                    "id",
                }
                if not reader.fieldnames or not required_columns.issubset(
                    set(reader.fieldnames)
                ):
                    missing = required_columns - set(reader.fieldnames or [])
                    logger.error(f"ExploitDB CSV missing required columns: {missing}")
                    return (
                        False,
                        f"ExploitDB CSV missing required columns: {missing}",
                    )

                # Sort by date (assuming 'date' column exists and is YYYY-MM-DD)
                # If not sortable, we just take the last N rows (often appended
                # chronologically)
                rows = list(reader)

                # Take the last 'limit' entries as they are likely the newest
                recent_exploits = rows[-limit:]

                for row in recent_exploits:
                    file_rel_path = row.get("file")
                    description = row.get("description", "No description")
                    platform = row.get("platform", "Unknown")
                    author = row.get("author", "Unknown")

                    if not file_rel_path:
                        continue

                    # Security: Validate path to prevent traversal attacks
                    # Normalize and ensure it doesn't escape the exploitdb directory
                    normalized_path = os.path.normpath(file_rel_path)
                    if normalized_path.startswith("..") or os.path.isabs(
                        normalized_path
                    ):
                        logger.warning(
                            f"Skipping suspicious path (traversal attempt?): {file_rel_path}"
                        )
                        errors.append(f"Suspicious path skipped: {file_rel_path}")
                        continue

                    full_path = os.path.join(self.exploitdb_path, normalized_path)

                    # Double-check the resolved path is still strictly within exploitdb
                    # bounds
                    if not os.path.abspath(full_path).startswith(
                        os.path.abspath(self.exploitdb_path)
                    ):
                        logger.warning(
                            f"Path escapes exploitdb directory: {file_rel_path}"
                        )
                        errors.append(f"Path escapes base: {file_rel_path}")
                        continue

                    if os.path.exists(full_path):
                        # Check file size before reading to avoid OOM or huge ingestions
                        max_exploit_size = getattr(
                            Config, "MAX_EXPLOIT_FILE_SIZE", 1 * 1024 * 1024
                        )  # 1MB
                        if os.path.getsize(full_path) > max_exploit_size:
                            logger.warning(
                                f"Skipping oversized exploit file: {full_path}"
                            )
                            errors.append(f"File too large: {file_rel_path}")
                            continue

                        try:
                            # Read file content with safe fallback for mixed encodings
                            content = self._read_file_content(full_path)

                            # Construct rich, structured context block for the LLM
                            context = f"""
                            [EXPLOITDB ENTRY]
                            Title: {description}
                            Author: {author}
                            Platform: {platform}
                            Date: {row.get("date")}

                            [CODE/POC]
                            {content}
                            """

                            source_name = f"ExploitDB_{row.get('id', 'unknown')}"
                            self.ai_engine.ingest_text_content(
                                context, source_name=source_name
                            )
                            ingested_count += 1

                        except (OSError, UnicodeDecodeError) as e:
                            errors.append(f"Failed to read {file_rel_path}: {str(e)}")
                    else:
                        errors.append(f"File not found: {full_path}")

            return (
                True,
                f"Successfully ingested {ingested_count} exploits. Errors: {len(errors)}",
            )

        except (OSError, UnicodeDecodeError, csv.Error) as e:
            logger.critical(f"Critical Error ingesting ExploitDB: {str(e)}")
            return False, f"Critical Error ingesting ExploitDB: {str(e)}"

    def ingest_updates(self):
        """
        Ingests generic JSON update packages from the updates directory.

        Expected JSON format: List of dicts with 'cve_id', 'description', 'poc_code', etc.
        Successfully processed files are moved to a "processed" subdirectory to prevent
        duplicate ingestions on future runs.

        Raises:
            OSError: Handled internally; may occur during file reading or moving.
            json.JSONDecodeError: Handled internally; if JSON is malformed.

        Returns:
            tuple[bool, str]: A tuple containing a success boolean and a status message.
        """
        if not os.path.exists(self.updates_dir):
            logger.error(f"Updates directory not found: {self.updates_dir}")
            return False, f"Updates directory not found: {self.updates_dir}"

        processed_dir = os.path.join(self.updates_dir, "processed")
        if not os.path.exists(processed_dir):
            os.makedirs(processed_dir, exist_ok=True)

        ingested_count = 0
        processed_files = []
        errors = []

        # Scan for .json files in the updates directory
        files = [f for f in os.listdir(self.updates_dir) if f.endswith(".json")]

        if not files:
            return False, "No update packages found."

        for filename in files:
            file_path = os.path.join(self.updates_dir, filename)
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)

                if not isinstance(data, list):
                    errors.append(f"{filename}: Root element must be a list.")
                    continue

                for entry in data:
                    cve_id = entry.get("cve_id", "Unknown CVE")
                    description = entry.get("description", "No description")
                    poc_code = entry.get("poc_code", "")

                    if not poc_code:
                        continue

                    # Create descriptive structured content for the AI engine
                    context = f"""
                    [SECURITY UPDATE: {cve_id}]
                    Description: {description}
                    Date: {datetime.datetime.now().strftime("%Y-%m-%d")}

                    [POC/EXPLOIT CODE]
                    {poc_code}
                    """

                    source_name = f"Update_{filename}_{cve_id}"
                    self.ai_engine.ingest_text_content(context, source_name=source_name)
                    ingested_count += 1

                # Move successfully parsed files to the processed folder
                shutil.move(file_path, os.path.join(processed_dir, filename))
                processed_files.append(filename)

            except (json.JSONDecodeError, OSError) as e:
                logger.error(f"Failed to process {filename}: {str(e)}")
                errors.append(f"Failed to process {filename}: {str(e)}")

        return (
            True,
            f"Ingested {ingested_count} items from {len(processed_files)} files. Errors: {len(errors)}",
        )

    def _read_file_content(self, file_path):
        """
        Reads file content with an encoding fallback mechanism.

        Tries to read the file with UTF-8 encoding first. If a UnicodeDecodeError
        is encountered (common with raw exploit payloads), it falls back to latin-1
        which generally guarantees byte-for-byte reading.

        Args:
            file_path (str): The absolute path to the file to be read.

        Returns:
            str: The raw content of the file.

        Raises:
            Exception: If reading fails with both utf-8 and latin-1 encodings.
        """
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                return f.read()
        except UnicodeDecodeError:
            try:
                with open(file_path, "r", encoding="latin-1") as f:
                    return f.read()
            except Exception as e:
                logger.error(
                    f"Failed to read file {file_path} with known encodings: {e}"
                )
                raise
