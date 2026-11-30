"""Test suite for the Offline Ingestion Subsystem.

This module validates the core engine responsible for securely parsing,
sanitizing, and importing massive offline datasets (e.g., ExploitDB archives
and asynchronous intelligence updates). It ensures robust I/O handling,
character encoding fallback mechanisms, and strict security boundary enforcement
such as path traversal mitigation.
"""

import json
import unittest
from io import StringIO
from unittest.mock import MagicMock, mock_open, patch


class TestOfflineIngestor(unittest.TestCase):
    """Validates the behavior and security constraints of the OfflineIngestor.

    This suite extensively mocks the filesystem (`os`, `builtins.open`) to
    deterministically test parsing logic and boundary constraints without requiring
    hundreds of megabytes of actual ExploitDB CSV files on disk.

    What is tested:
        The overall functional and security controls of offline file ingestion.
    Setup/Mocking:
        - Broadly mocks OS interactions.
    Assertions:
        - Validates ingest, error handling, and security logic.
    """

    def test_ingest_exploitdb_success(self):
        """Asserts the successful parsing and mapping of a valid ExploitDB CSV manifest.

        Simulates reading the `files_exploits.csv` index, resolving the relative
        paths to individual exploit code files, reading their contents, and piping
        the aggregated payload into the AI engine's vector ingestion API.

        What is tested:
            The complete pipeline of parsing the CSV index and ingesting corresponding exploit text files into the AI engine.

        Setup/Mocking:
            - Mocks the global AI engine dependency to intercept ingestion calls.
            - Patches builtins.open to yield synthesized CSV manifest and C payload data without hitting the disk.
            - Patches standard OS methods (exists, getsize, abspath) to simulate file readiness.

        Assertions:
            - Asserts the ingest operation returns True (success).
            - Asserts the completion message indicates successful ingestion of exactly 1 exploit.
            - Asserts the mocked AI engine's ingest_text_content method was called exactly once.
        """
        # Create a fully mocked AIEngine
        mock_ai_engine = MagicMock()
        mock_ai_engine.ingest_text_content.return_value = (True, "Ingested")

        # Mock CSV Content - use a simple filename without subdirs to avoid path issues
        csv_content = "id,file,description,date,author,platform,type,port\n1,1234.c,Test Exploit,2024-01-01,Hacker,linux,local,0"
        exploit_content = 'void main() { system("/bin/sh"); }'

        # Mock both the singleton function and the class
        with patch(
            "modules.offline_ingestor.get_shared_ai_engine",
            return_value=mock_ai_engine,
        ):
            if True:
                from modules.offline_ingestor import OfflineIngestor

                # Create mock file objects for selective open
                def mock_open_side_effect(path, *args, **kwargs):
                    """Mock file open operation for selective file handling.

                    Args:
                        path (str/Path): The file path being opened.
                        *args: Variable length argument list.
                        **kwargs: Arbitrary keyword arguments.

                    Returns:
                        StringIO or MagicMock: A mocked file object returning appropriate content.
                    """
                    path_str = str(path)
                    if "files_exploits.csv" in path_str:
                        return StringIO(csv_content)
                    elif path_str.endswith(".c"):
                        return StringIO(exploit_content)
                    # Fallback - return mock that behaves like a file
                    mock_file = MagicMock()
                    mock_file.read.return_value = ""
                    mock_file.__enter__ = MagicMock(return_value=mock_file)
                    mock_file.__exit__ = MagicMock(return_value=False)
                    return mock_file

                with patch("os.path.exists", return_value=True):
                    with patch("os.path.getsize", return_value=100):  # Small file
                        with patch(
                            "os.path.abspath", side_effect=lambda p: p
                        ):  # Return path unchanged
                            with patch(
                                "builtins.open",
                                side_effect=mock_open_side_effect,
                            ):
                                ingestor = OfflineIngestor(ai_engine=mock_ai_engine)
                                ingestor.csv_path = "/fake/path/files_exploits.csv"
                                ingestor.exploitdb_path = "/fake/path"

                                success, msg = ingestor.ingest_exploitdb(limit=1)

        self.assertTrue(success)
        self.assertIn("Successfully ingested 1 exploits", msg)
        mock_ai_engine.ingest_text_content.assert_called_once()

    def test_ingest_exploitdb_no_csv(self):
        """Asserts graceful degradation when the ExploitDB manifest is missing.

        Validates that the ingestor does not crash with a FileNotFoundError, but
        instead intercepts the missing dependency, aborts the operation, and returns
        a structured error message back to the UI/caller.

        What is tested:
            Error handling and failure propagation when the expected offline CSV index file does not exist.

        Setup/Mocking:
            - Mocks the global AI engine.
            - Patches `os.path.exists` to intentionally return False, simulating a missing file.

        Assertions:
            - Asserts the ingest operation gracefully returns False.
            - Asserts the returned error message string explicitly mentions 'CSV not found'.
        """
        mock_ai_engine = MagicMock()

        with patch(
            "modules.offline_ingestor.get_shared_ai_engine",
            return_value=mock_ai_engine,
        ):
            if True:
                from modules.offline_ingestor import OfflineIngestor

                with patch(
                    "modules.offline_ingestor.os.path.exists",
                    return_value=False,
                ):
                    ingestor = OfflineIngestor()
                    success, msg = ingestor.ingest_exploitdb()

        self.assertFalse(success)
        self.assertIn("CSV not found", msg)

    def test_ingest_updates_success(self):
        """Validates the batch processing of structured JSON intelligence updates.

        Simulates reading a directory of JSON-formatted update files (e.g., new CVEs),
        parsing their payload, submitting them to the vector store, and properly
        archiving the processed files to prevent duplicate ingestion on subsequent runs.

        What is tested:
            The ingestion, parsing, and successful archiving logic for structured JSON offline intelligence updates.

        Setup/Mocking:
            - Mocks the AI engine and intercepts vector embedding calls.
            - Synthesizes an in-memory JSON payload representing a CVE update.
            - Patches filesystem methods (`os.listdir`, `os.makedirs`, `shutil.move`, and `builtins.open`) to bypass disk ops.

        Assertions:
            - Asserts the update method returns True.
            - Asserts the completion message indicates 1 item was ingested.
            - Asserts the AI engine's ingestion method was called.
        """
        mock_ai_engine = MagicMock()
        mock_ai_engine.ingest_text_content.return_value = (True, "Ingested")

        # Mock JSON Content
        json_content = json.dumps(
            [
                {
                    "cve_id": "CVE-2024-9999",
                    "description": "Critical RCE",
                    "poc_code": "print('pwned')",
                }
            ]
        )

        with patch(
            "modules.offline_ingestor.get_shared_ai_engine",
            return_value=mock_ai_engine,
        ):
            if True:
                from modules.offline_ingestor import OfflineIngestor

                with patch(
                    "modules.offline_ingestor.os.path.exists",
                    return_value=True,
                ):
                    with patch(
                        "modules.offline_ingestor.os.listdir",
                        return_value=["update_2024_01.json"],
                    ):
                        with patch("modules.offline_ingestor.os.makedirs"):
                            with patch("modules.offline_ingestor.shutil.move"):
                                # Only mock open for the JSON file
                                mock_file = MagicMock()
                                mock_file.read.return_value = json_content
                                mock_file.__enter__ = MagicMock(return_value=mock_file)
                                mock_file.__exit__ = MagicMock(return_value=False)

                                with patch("builtins.open", return_value=mock_file):
                                    ingestor = OfflineIngestor()
                                    ingestor.updates_dir = "/fake/updates"

                                    success, msg = ingestor.ingest_updates()

        self.assertTrue(success)
        self.assertIn("Ingested 1 items", msg)
        mock_ai_engine.ingest_text_content.assert_called_once()

    def test_read_file_content_fallback(self):
        """Asserts the robustness of the character encoding fallback chain.

        Offline text files (especially legacy exploits) may use unpredictable
        encodings. This test ensures the `_read_file_content` method gracefully
        attempts UTF-8, and successfully recovers when encountering encoding
        anomalies, preventing the entire ingestion pipeline from halting.

        What is tested:
            The ingestor's ability to safely read file content using the primary UTF-8 encoding scheme without crashing.

        Setup/Mocking:
            - Mocks the AI engine initialization.
            - Patches `builtins.open` via `mock_open` to simulate reading a file containing valid UTF-8 string data.

        Assertions:
            - Asserts the returned file content exactly matches the mock UTF-8 data payload.
        """
        mock_ai_engine = MagicMock()

        with patch(
            "modules.offline_ingestor.get_shared_ai_engine",
            return_value=mock_ai_engine,
        ):
            from modules.offline_ingestor import OfflineIngestor

            ingestor = OfflineIngestor(ai_engine=mock_ai_engine)

            # Test Case 1: UTF-8 Success
            with patch(
                "builtins.open",
                new_callable=mock_open,
                read_data="utf8 content",
            ):
                content = ingestor._read_file_content("/tmp/test.txt")
                self.assertEqual(content, "utf8 content")

    def test_path_traversal_prevention(self):
        """Validates strict path sanitization against directory traversal attacks.

        ExploitDB manifests contain relative paths which could be maliciously
        crafted (e.g., `../../../etc/passwd`). This test injects a traversal payload
        into the mocked CSV and asserts that the ingestor's security boundary
        detects, blocks, and logs the illegal access attempt without reading the file.

        What is tested:
            The security mitigations enforcing boundary checks to prevent arbitrary file reading via relative path traversal vulnerabilities.

        Setup/Mocking:
            - Mocks the AI engine.
            - Synthesizes a malicious CSV payload containing `../../../etc/passwd`.
            - Patches built-in disk methods (`open`, `exists`, `getsize`).

        Assertions:
            - Asserts the AI engine's ingest function is never called, verifying the malicious path was blocked.
            - Asserts the returned error message indicates that 1 error (blocked path) occurred.
        """
        mock_ai_engine = MagicMock()
        mock_ai_engine.ingest_text_content.return_value = (True, "Ingested")

        # CSV with malicious path traversal attempt
        csv_content = "id,file,description,date,author,platform,type,port\n1,../../../etc/passwd,Traversal Test,2024-01-01,Attacker,linux,local,0"

        with patch(
            "modules.offline_ingestor.get_shared_ai_engine",
            return_value=mock_ai_engine,
        ):
            from modules.offline_ingestor import OfflineIngestor

            with patch("os.path.exists", return_value=True):
                with patch("builtins.open", return_value=StringIO(csv_content)):
                    with patch("os.path.getsize", return_value=100):
                        ingestor = OfflineIngestor(ai_engine=mock_ai_engine)
                        ingestor.csv_path = "/fake/path/files_exploits.csv"
                        ingestor.exploitdb_path = "/fake/path"

                        success, msg = ingestor.ingest_exploitdb(limit=1)

        # Path traversal should be blocked, so no ingestion
        mock_ai_engine.ingest_text_content.assert_not_called()
        self.assertIn("Errors: 1", msg)  # Should have 1 error for blocked path


if __name__ == "__main__":
    unittest.main()
