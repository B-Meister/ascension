"""
Module: test_schema_warning

This module provides unit tests focusing on the logging and warning behaviors
of the schema validation functionality in `modules.schema`. Specifically, it
verifies that `validate_scan_data` correctly identifies structural anomalies
(such as extraneous columns) and appropriately notifies administrators or developers
via the logging framework, while quietly allowing perfectly conforming data to pass.

Test Functions:
    test_schema_warning_extra_columns: Verifies that an appropriate warning is logged for extra columns.
    test_schema_no_warning_correct_columns: Verifies that no warning is logged for compliant schemas.
"""

from unittest.mock import patch

import pandas as pd

from modules.schema import REQUIRED_COLUMNS, validate_scan_data


def test_schema_warning_extra_columns() -> None:
    """
    Verify that `validate_scan_data` logs a warning when extra columns are present.

    This test constructs a DataFrame containing all strictly required columns alongside
    one extraneous column. It utilizes `unittest.mock.patch` to intercept calls to
    the module's logger, ensuring that a warning is explicitly emitted regarding the
    unexpected column. It additionally verifies that the returned DataFrame has
    safely eradicated the extra column.

    Setup/Mocking Strategy:
        Creates a DataFrame with required columns plus an extra column. Mocks
        `modules.schema.logger` using `unittest.mock.patch`.

    Expected Assertions:
        - The logger's `warning` method is called exactly once.
        - The warning message indicates unexpected columns and mentions the exact column name.
        - The extra column is dropped from the returned DataFrame.

    Returns:
        None

    Raises:
        AssertionError: If the warning is not logged exactly once, if the warning
            message does not mention the extra column, or if the returned DataFrame
            still contains the extra column.
    """
    # Dynamically construct a valid baseline dataset from the imported
    # REQUIRED_COLUMNS list.
    data = {col: ["test"] for col in REQUIRED_COLUMNS}
    # Inject an unexpected column to trigger the warning logic.
    data["ExtraColumn"] = ["should_be_dropped"]
    df = pd.DataFrame(data)

    # Context manager to mock the logger. This isolates the test from actual I/O
    # and allows us to inspect the interactions with the logging subsystem.
    with patch("modules.schema.logger") as mock_logger:
        validated_df = validate_scan_data(df)

        # Assertions block 1: Logging Behavior
        # Check if the warning method was invoked exactly one time.
        mock_logger.warning.assert_called_once()

        # Extract the actual warning message passed to the mock logger.
        warning_message = mock_logger.warning.call_args[0][0]

        # Verify the warning message contains the expected diagnostic phrasing.
        assert (
            "Unexpected columns in scan data" in warning_message
            or "Dropping extra columns" in warning_message
        )
        # Verify that the exact name of the offending column is included in the log.
        assert "ExtraColumn" in warning_message

    # Assertions block 2: Data Integrity and Schema Enforcement
    # Check if the extra column was successfully dropped from the validated DataFrame.
    assert "ExtraColumn" not in validated_df.columns
    # Ensure the remaining columns perfectly map to the required schema.
    assert list(validated_df.columns) == REQUIRED_COLUMNS


def test_schema_no_warning_correct_columns() -> None:
    """
    Verify that no warning is logged when columns are strictly correct.

    This test constructs a DataFrame containing exclusively the required columns.
    It verifies that the logger remains silent (emits no warnings) and that the
    returned DataFrame maintains the exact same columns, ensuring no false positives
    in the logging system.

    Setup/Mocking Strategy:
        Creates a DataFrame with exactly the required columns. Mocks
        `modules.schema.logger` using `unittest.mock.patch`.

    Expected Assertions:
        - The logger's `warning` method is not called.
        - The returned DataFrame contains the exact required columns.

    Returns:
        None

    Raises:
        AssertionError: If any warning is unexpectedly logged, or if the schema
            is altered during validation.
    """
    # Dynamically construct a valid, perfectly conforming dataset.
    data = {col: ["test"] for col in REQUIRED_COLUMNS}
    df = pd.DataFrame(data)

    # Context manager to mock the logger to monitor for false positive warnings.
    with patch("modules.schema.logger") as mock_logger:
        validated_df = validate_scan_data(df)

        # Assertions block 1: Logging Behavior
        # Because the schema is perfect, no warning should be logged.
        mock_logger.warning.assert_not_called()

    # Assertions block 2: Data Integrity
    # Verify the columns remain untouched and correctly ordered.
    assert list(validated_df.columns) == REQUIRED_COLUMNS
