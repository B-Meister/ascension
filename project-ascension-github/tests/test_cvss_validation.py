"""Unit tests for CVSS validation module.

This module verifies that the CVSSv3.1 calculator accurately handles
both completely valid inputs and incorrectly specified metrics (e.g.,
by falling back to defaults and logging warnings). It ensures the
resilience and correctness of the vulnerability scoring mechanism,
which is a critical component for accurate severity reporting.
"""

import unittest
from unittest.mock import patch

from modules.cvss_calculator import CVSSv31Calculator


class TestCVSSValidation(unittest.TestCase):
    """Test suite for validating CVSS calculation logic with edge cases.

    What is tested:
        The `CVSSv31Calculator` class for valid and invalid metric handling.

    Setup/Mocking:
        Mocking is utilized for logging behavior to capture warnings when
        invalid inputs are provided.

    Args:
        None.

    Returns:
        None.

    Raises:
        None.

    Assertions:
        Checks for expected score calculations, severity ratings, and
        emitted warning logs.
    """

    def test_calculate_with_valid_inputs(self):
        """Test the calculator with a completely valid dictionary of inputs.

        Ensures that a base case scenario returns the correctly calculated
        score (0.0) and severity ('None') without encountering any errors.

        What is tested:
            The `CVSSv31Calculator.calculate` method with valid metric inputs.

        Setup/Mocking:
            No mocks are used. A metrics dictionary is initialized with valid,
            lowest-severity values.

        Args:
            None.

        Returns:
            None.

        Raises:
            None.

        Assertions:
            Asserts that the calculated score is equal to 0.0.
            Asserts that the calculated severity is equal to 'None'.
        """
        # Arrange: Set up a dictionary with valid, lowest-severity metric values
        metrics = {
            "AV": "N",
            "AC": "L",
            "PR": "N",
            "UI": "N",
            "S": "U",
            "C": "N",
            "I": "N",
            "A": "N",
        }

        # Act: Perform the CVSS score calculation
        score, severity, vector = CVSSv31Calculator.calculate(metrics)

        # Assert: Verify that the score and severity match the expected baseline
        self.assertEqual(score, 0.0)
        self.assertEqual(severity, "None")

    @patch("modules.cvss_calculator.logger")
    def test_calculate_with_invalid_inputs(self, mock_logger):
        """Test the calculator's resilience against incorrectly specified metric values.

        Verifies that an invalid metric value (e.g., AV='INVALID_VECTOR')
        triggers a warning log, gracefully falls back to a default value,
        and successfully completes the calculation without raising exceptions.

        What is tested:
            The fallback logic and logging behavior of `CVSSv31Calculator.calculate`
            when encountering invalid metric values.

        Setup/Mocking:
            Patches the `logger` in `modules.cvss_calculator` to verify log messages.
            Sets up a metrics dictionary with an invalid 'AV' metric value.

        Args:
            mock_logger (unittest.mock.MagicMock): The patched logger used to
                intercept warning messages.

        Returns:
            None.

        Raises:
            None.

        Assertions:
            Asserts that `mock_logger.warning` was called.
            Asserts that the warning message indicates an invalid AV metric value.
            Asserts that the returned score is a valid float.
        """
        # Arrange: Provide a metric dictionary with an intentionally invalid 'AV' value
        metrics = {
            "AV": "INVALID_VECTOR",
            "AC": "L",
            "S": "U",
        }  # Should default to N (0.85) or similar

        # Act: Execute the calculation with the flawed metrics
        score, severity, vector = CVSSv31Calculator.calculate(metrics)

        # Assert: Verify that a warning was appropriately logged regarding the
        # invalid metric
        mock_logger.warning.assert_called()
        args, _ = mock_logger.warning.call_args
        self.assertIn("Invalid CVSS v3.1 metric value for AV", args[0])

        # Assert: Confirm that the calculation proceeded safely and returned a
        # numeric score
        self.assertIsInstance(score, float)


if __name__ == "__main__":
    unittest.main()
