"""
Module: test_schema

This module provides unit tests to verify the correctness and robustness of the
data schema validation logic found in `modules.schema`. It ensures that data
structures, specifically Pandas DataFrames representing scan data, adhere to the
expected formats and strictly required columns before downstream processing.

The tests cover various scenarios, including empty datasets, perfectly valid datasets,
datasets with missing columns (ensuring defaults are applied), and datasets with
extraneous columns (ensuring they are pruned).

Test Functions:
    test_validate_empty_dataframe: Verifies handling of an empty input DataFrame.
    test_validate_valid_dataframe: Verifies processing of a structurally perfect DataFrame.
    test_validate_missing_columns: Verifies that missing columns are added with defaults.
    test_validate_extra_columns: Verifies that extraneous columns are removed safely.
"""

import pandas as pd

from modules.schema import REQUIRED_COLUMNS, validate_scan_data


def test_validate_empty_dataframe() -> None:
    """
    Verify the behavior of `validate_scan_data` when processing an empty DataFrame.

    Ensures that when an empty DataFrame (containing no columns or rows) is passed,
    the validation function returns a new DataFrame that has been initialized with
    all the strictly required columns, but remains empty of rows.

    Setup/Mocking Strategy:
        Initializes an entirely empty Pandas DataFrame.

    Expected Assertions:
        - The resulting DataFrame is empty (has no rows).
        - The resulting DataFrame has exactly the required columns.
        - The length of the DataFrame is 0.

    Returns:
        None

    Raises:
        AssertionError: If the resulting DataFrame is not empty, or if it lacks
            any of the required columns.
    """
    # Initialize an entirely empty DataFrame to simulate a case where no data
    # was provided by the user or upstream component.
    df = pd.DataFrame()

    # Process the empty DataFrame through the schema validation routine.
    validated_df = validate_scan_data(df)

    # Assert that the resulting DataFrame has not gained any ghost rows.
    assert validated_df.empty
    # Assert that the schema has been structurally enforced.
    assert list(validated_df.columns) == REQUIRED_COLUMNS
    assert len(validated_df) == 0


def test_validate_valid_dataframe() -> None:
    """
    Verify the behavior of `validate_scan_data` with a fully valid DataFrame.

    Ensures that a properly structured DataFrame containing all required columns
    and valid data retains its content and conforms to the expected schema
    without unintended modification or data loss during the validation phase.

    Setup/Mocking Strategy:
        Initializes a fully populated Pandas DataFrame with all required columns.

    Expected Assertions:
        - The columns match `REQUIRED_COLUMNS`.
        - The number of rows is unchanged (length of 1).
        - Existing data in cells (e.g., 'Severity') is not altered.

    Returns:
        None

    Raises:
        AssertionError: If the columns mismatch or if data is lost/altered.
    """
    # Define a complete set of valid scan data spanning all required fields
    # to emulate an ideal input scenario.
    data = {
        "Host": ["127.0.0.1"],
        "Port": ["80/tcp"],
        "Service": ["http"],
        "Finding": ["Test Finding"],
        "Severity": ["High"],
        "CVSS": ["7.5"],
        "CVSS_v4": ["6.0"],
        "Details": ["Some details"],
    }
    df = pd.DataFrame(data)

    # Execute the validation logic against the perfect dataset.
    validated_df = validate_scan_data(df)

    # Assert that no columns were removed or reordered unexpectedly.
    assert list(validated_df.columns) == REQUIRED_COLUMNS
    # Assert that the data integrity is maintained (no rows lost).
    assert len(validated_df) == 1
    # Check a specific cell to guarantee data wasn't unintentionally mutated.
    assert validated_df.iloc[0]["Severity"] == "High"


def test_validate_missing_columns() -> None:
    """
    Verify the behavior of `validate_scan_data` when required columns are missing.

    Ensures that missing columns are automatically injected into the DataFrame
    with appropriate default placeholder values (e.g., 'Info' for the 'Severity'
    column, '0.0' for 'CVSS', and 'Unknown' for 'Port'). This guarantees downstream
    functions won't fail due to missing keys.

    Setup/Mocking Strategy:
        Initializes a Pandas DataFrame missing several required columns.

    Expected Assertions:
        - The columns match `REQUIRED_COLUMNS`.
        - Missing columns are assigned specific default values.

    Returns:
        None

    Raises:
        AssertionError: If missing columns are not added, or if incorrect
            default values are assigned.
    """
    # Define an incomplete dataset missing several critical fields
    # like 'Severity', 'CVSS', and 'Port'.
    data = {"Host": ["127.0.0.1"], "Finding": ["Test Finding"]}
    df = pd.DataFrame(data)

    # Validate the malformed dataset, which should trigger the imputation
    # of default values for missing columns.
    validated_df = validate_scan_data(df)

    # Verify the structure has been fully reconstructed to match the schema.
    assert list(validated_df.columns) == REQUIRED_COLUMNS
    # Verify that default values were correctly assigned to missing fields.
    assert validated_df.iloc[0]["Severity"] == "Info"  # Default for Severity
    assert validated_df.iloc[0]["CVSS"] == "0.0"  # Default for CVSS scores
    assert validated_df.iloc[0]["Port"] == "Unknown"  # Default for Port information


def test_validate_extra_columns() -> None:
    """
    Verify the behavior of `validate_scan_data` when extra columns are present.

    Ensures that any extraneous columns not strictly defined in `REQUIRED_COLUMNS`
    are safely stripped from the resulting DataFrame. This is crucial for preventing
    unexpected data from leaking into the report or causing issues in downstream processing.

    Setup/Mocking Strategy:
        Initializes a Pandas DataFrame with an extra column not present in `REQUIRED_COLUMNS`.

    Expected Assertions:
        - The extra column is dropped from the returned DataFrame.
        - The columns match `REQUIRED_COLUMNS`.

    Returns:
        None

    Raises:
        AssertionError: If extra columns are not removed, or if the resulting
            schema does not exactly match REQUIRED_COLUMNS.
    """
    # Define a dataset containing an extraneous 'Extra' column that is not
    # part of the official schema definition.
    data = {
        "Host": ["127.0.0.1"],
        "Extra": ["Should be removed"],
        "Finding": ["Test Finding"],
    }
    df = pd.DataFrame(data)

    # Validate the data, expecting the schema enforcer to drop the 'Extra' column.
    validated_df = validate_scan_data(df)

    # Assert the extraneous column has been successfully eradicated.
    assert "Extra" not in validated_df.columns
    # Assert that the remaining structure perfectly aligns with requirements.
    assert list(validated_df.columns) == REQUIRED_COLUMNS
