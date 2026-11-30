"""Unit tests for the `ComplianceEngine` module.

This module validates loading of compliance control definitions (NIST, MITRE, CAPEC),
matching controls by descriptions, and formatting compliance context.
Compliance mapping is critical for aligning identified security findings with
standard frameworks, and this test suite ensures the engine parses and matches
framework data correctly.
"""

import json
import os
import unittest

from modules.compliance import ComplianceEngine


class TestComplianceEngine(unittest.TestCase):
    """Test suite for ComplianceEngine.

    Provides setup and teardown of a temporary, isolated testing directory
    populated with mock JSON files for NIST, MITRE, and CAPEC standards,
    preventing test flakiness from external dependencies.
    """

    def setUp(self):
        """Initialize the test environment.

        Creates a secure temporary directory acting as a mock filesystem.
        Writes minimal, compliant JSON datasets representing the supported
        standards, which are then eagerly loaded by the `ComplianceEngine`.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Tested:
            Setup of the mock filesystem and datasets for NIST, MITRE, and CAPEC.

        Setup/Mocking:
            Creates a temporary directory using `tempfile.mkdtemp`. Writes mock
            JSON data for standards into this directory.

        Assertions:
            None
        """
        import tempfile

        # Isolate tests from the real filesystem
        self.test_dir = tempfile.mkdtemp(prefix="compliance_")

        # Mock standard definitions
        self.nist_data = [
            {
                "id": "AC-1",
                "title": "Access Control",
                "description": "Test Control",
            }
        ]
        self.mitre_data = [
            {
                "id": "T1000",
                "name": "Test Technique",
                "description": "Test Description",
            }
        ]
        self.capec_data = [{"id": "CAPEC-1", "name": "Test Pattern"}]

        # Write mock definitions to temporary standard files
        with open(os.path.join(self.test_dir, "nist_800_53.json"), "w") as f:
            json.dump(self.nist_data, f)
        with open(os.path.join(self.test_dir, "mitre_attack.json"), "w") as f:
            json.dump(self.mitre_data, f)
        with open(os.path.join(self.test_dir, "capec.json"), "w") as f:
            json.dump(self.capec_data, f)

        self.engine = ComplianceEngine(data_dir=self.test_dir)

    def tearDown(self):
        """Tear down the test environment.

        Removes the temporary directory and all its contents.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Tested:
            Cleanup of the test environment.

        Setup/Mocking:
            Uses `shutil.rmtree` to remove the temporary test directory.

        Assertions:
            None
        """
        # Clean up
        import shutil

        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_load_data(self):
        """Verify the behavior of load_data.

        Ensures that the engine successfully reads and parses the JSON arrays
        from the temporary directory into its internal attributes.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Tested:
            Data loading from mocked JSON files into the `ComplianceEngine` instance.

        Setup/Mocking:
            Relies on the `setUp` method to populate mock standard files.

        Assertions:
            - Length of `engine.nist_controls` is exactly 1.
            - The `id` of the first NIST control is 'AC-1'.
        """
        self.assertEqual(len(self.engine.nist_controls), 1)
        self.assertEqual(self.engine.nist_controls[0]["id"], "AC-1")

    def test_get_relevant_controls_direct_match(self):
        """Verify the behavior of get_relevant_controls for direct match.

        Ensures that when a search term directly matches a known control title
        or description, the relevant control is returned.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Tested:
            `ComplianceEngine.get_relevant_controls` method retrieving controls by exact text match.

        Setup/Mocking:
            Relies on `setUp` to define an 'Access Control' (AC-1) control.

        Assertions:
            - Length of 'nist' relevant results is exactly 1.
            - The `id` of the returned NIST result is 'AC-1'.
        """
        results = self.engine.get_relevant_controls("Access Control")
        self.assertEqual(len(results["nist"]), 1)
        self.assertEqual(results["nist"][0]["id"], "AC-1")

    def test_get_relevant_controls_partial_match(self):
        """Verify the behavior of get_relevant_controls for partial match.

        Ensures that a partial keyword match (e.g., 'Technique') successfully
        retrieves the associated control or technique.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Tested:
            `ComplianceEngine.get_relevant_controls` method retrieving controls by partial text match.

        Setup/Mocking:
            Relies on `setUp` to define a 'Test Technique' (T1000) control.

        Assertions:
            - Length of 'mitre' relevant results is exactly 1.
            - The `id` of the returned MITRE result is 'T1000'.
        """
        results = self.engine.get_relevant_controls("Technique")
        self.assertEqual(len(results["mitre"]), 1)
        self.assertEqual(results["mitre"][0]["id"], "T1000")

    def test_validate_code(self):
        """Verify the behavior of validate_code.

        Ensures that the engine correctly verifies the existence of a given
        control ID within the loaded standards data.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Tested:
            `ComplianceEngine.validate_code` checking whether specific standard IDs exist.

        Setup/Mocking:
            Relies on the mock datasets loaded in `setUp`.

        Assertions:
            - True that 'AC-1' is validated in 'nist'.
            - False that 'AC-999' is validated in 'nist'.
            - True that 'T1000' is validated in 'mitre'.
            - True that 'CAPEC-1' is validated in 'capec'.
        """
        self.assertTrue(self.engine.validate_code("nist", "AC-1"))
        self.assertFalse(self.engine.validate_code("nist", "AC-999"))
        self.assertTrue(self.engine.validate_code("mitre", "T1000"))
        self.assertTrue(self.engine.validate_code("capec", "CAPEC-1"))

    def test_format_compliance_context(self):
        """Verify the behavior of format_compliance_context.

        Ensures that the compliance matches are correctly formatted into a
        readable string suitable for LLM or human context.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Tested:
            `ComplianceEngine.format_compliance_context` rendering compliance match dictionaries to strings.

        Setup/Mocking:
            Uses `get_relevant_controls` to simulate the input dictionary formatting.

        Assertions:
            - Ensure "SUGGESTED NIST 800-53 CONTROLS:" is in formatted context.
            - Ensure "- AC-1: Access Control" is in formatted context.
        """
        results = self.engine.get_relevant_controls("Access Control")
        context = self.engine.format_compliance_context(results)
        self.assertIn("SUGGESTED NIST 800-53 CONTROLS:", context)
        self.assertIn("- AC-1: Access Control", context)
        self.assertIn("Justification:", context)

    def test_extracted_controls_have_justification(self):
        """Verify that extracted compliance controls include clear justification text."""
        results = self.engine.get_relevant_controls("Access Control")
        self.assertIn("nist", results)
        self.assertGreater(len(results["nist"]), 0)
        item = results["nist"][0]
        self.assertIn("justification", item)
        self.assertTrue(len(item["justification"]) > 10)
        self.assertIn("Access Control", item["justification"])

    def test_real_compliance_data_mapping(self):
        """Verify mapping against the full compliance database from Config."""
        real_engine = ComplianceEngine(precompute_embeddings=False)
        if len(real_engine.nist_controls) > 1:
            res = real_engine.get_relevant_controls("SQL Injection in login form")
            # Verify top 3-5 relevant controls extracted where data exists
            self.assertGreaterEqual(len(res["cwe"]), 1)
            self.assertEqual(res["cwe"][0]["id"], "CWE-89")
            self.assertIn("justification", res["cwe"][0])
            self.assertGreaterEqual(len(res["capec"]), 1)
            self.assertIn("justification", res["capec"][0])
            # Check NIST
            self.assertGreaterEqual(len(res["nist"]), 1)
            self.assertIn("justification", res["nist"][0])


if __name__ == "__main__":
    unittest.main()
