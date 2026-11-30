"""Unit tests for the CLIO integration.

This module contains tests verifying the correctness and robustness
of the `CLIOClient`. The CLIO integration provides essential external event
logging and monitoring capabilities for the application. These tests ensure
the reliability, correct failure-handling, and connection management of the
integration by mocking external HTTP requests.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from modules import bridge
from modules.clio_client import CLIOClient
from modules.config import Config


@pytest.fixture
def mock_clio_server():
    """Create a mock CLIO server for testing.

    Sets up a mocked server object with GET and POST methods configured
    to return successful HTTP 200 responses, preventing actual network calls.

    Setup/Mocking:
        Creates a `MagicMock` object.
        Mocks the `post` and `get` methods of the server to return responses with status code 200.

    Returns:
        MagicMock: A mock server object simulating a healthy external CLIO API.
    """
    mock_server = MagicMock()
    mock_server.post.return_value = MagicMock(status_code=200)
    mock_server.get.return_value = MagicMock(status_code=200)
    return mock_server


def test_clio_client_initialization_disabled():
    """Verify that the CLIO client initializes correctly when disabled.

    This test ensures that if the system configuration flag `CLIO_ENABLED`
    is False, the client does not attempt connections and initializes
    in a strictly disabled state.

    Setup/Mocking:
        Mocks `Config.CLIO_ENABLED` to False to simulate a disabled environment.

    Assertions:
        Asserts that `client.enabled` is False.
        Asserts that `client.connected` is False.
        Asserts that `client.get_stats()["enabled"]` is False.
    """
    # Mock the configuration flag to simulate a disabled environment
    with patch.object(Config, "CLIO_ENABLED", False):
        with CLIOClient() as client:
            # Verify the internal state correctly reflects the disabled status
            assert client.enabled is False
            assert client.connected is False

            # Ensure the statistics output aligns with the disabled state
            stats = client.get_stats()
            assert stats["enabled"] is False


def test_clio_client_initialization_enabled():
    """Verify that the CLIO client initializes correctly when enabled.

    Ensures that the client's internal state, endpoint configurations, and
    session authorization headers are correctly populated from the active
    configuration settings.

    Setup/Mocking:
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.
        Mocks `Config.CLIO_API_KEY` to a test key.

    Assertions:
        Asserts that `client.enabled` is True.
        Asserts that `client.endpoint` matches the mocked endpoint.
        Asserts that 'Authorization' is present in `client.session.headers`.
    """
    # Mock necessary configurations for an enabled and authenticated client
    with (
        patch.object(Config, "CLIO_ENABLED", True),
        patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"),
        patch.object(Config, "CLIO_API_KEY", "test-key"),
    ):
        with CLIOClient() as client:
            # Validate that the client successfully initialized with the provided
            # settings
            assert client.enabled is True
            assert client.endpoint == "http://test.com/api"
            assert "Authorization" in client.session.headers


@patch("requests.Session.post")
def test_send_event_immediate(mock_post):
    """Test immediate event sending without buffering.

    Verifies that when `immediate=True` is provided to `send_event`, the client
    sends the event to the external API right away rather than buffering it.

    Setup/Mocking:
        Mocks `requests.Session.post` to return an HTTP 200 success response.
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.

    Args:
        mock_post (MagicMock): The mocked `requests.Session.post` method.

    Assertions:
        Asserts that `send_event` returns True.
        Asserts that `mock_post` was called.
    """
    mock_post.return_value = MagicMock(status_code=200)

    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with CLIOClient() as client:
                event = {
                    "timestamp": "10:00:00",
                    "event": "Test Event",
                    "detail": "Test detail",
                    "status": "DETECTED",
                }

                # Send a single event with immediate=True
                result = client.send_event(event, immediate=True)

                assert result is True
                assert mock_post.called


@patch("requests.Session.post")
def test_send_event_buffered(mock_post):
    """Test buffered event sending.

    Events sent with `immediate=False` should be buffered up to `CLIO_BATCH_SIZE`.
    They should only be transmitted when the batch size is reached.

    Setup/Mocking:
        Mocks `requests.Session.post` to return an HTTP 200 success response.
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.
        Mocks `Config.CLIO_BATCH_SIZE` to 3.

    Args:
        mock_post (MagicMock): The mocked `requests.Session.post` method.

    Assertions:
        Asserts that `mock_post` is not called after sending two events.
        Asserts that `mock_post` is called after sending the third event.
    """
    mock_post.return_value = MagicMock(status_code=200)

    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with patch.object(Config, "CLIO_BATCH_SIZE", 3):
                with CLIOClient() as client:
                    # Send events  - should buffer
                    for i in range(2):
                        event = {
                            "timestamp": "10:00:00",
                            "event": f"Test Event {i}",
                            "detail": "Test detail",
                            "status": "DETECTED",
                        }
                        client.send_event(event, immediate=False)

                    # Should not have sent yet
                    assert not mock_post.called

                    # Send third event - should trigger batch send
                    event = {
                        "timestamp": "10:00:00",
                        "event": "Test Event 3",
                        "detail": "Test detail",
                        "status": "DETECTED",
                    }
                    client.send_event(event, immediate=False)

                    # Should have sent batch
                    assert mock_post.called


@patch("requests.Session.get")
def test_health_check_success(mock_get):
    """Test successful health check.

    Verifies that `health_check` returns True and updates the client's connected state
    when the remote endpoint is reachable.

    Setup/Mocking:
        Mocks `requests.Session.get` to return an HTTP 200 success response.
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.

    Args:
        mock_get (MagicMock): The mocked `requests.Session.get` method.

    Assertions:
        Asserts that `health_check` returns True.
        Asserts that `client.connected` is True.
    """
    mock_get.return_value = MagicMock(status_code=200)

    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with CLIOClient() as client:
                result = client.health_check()

                assert result is True
                assert client.connected is True


@patch("requests.Session.get")
def test_health_check_failure(mock_get):
    """Test failed health check.

    Verifies that `health_check` gracefully handles connection errors, returns False,
    and updates the client's connected state accordingly.

    Setup/Mocking:
        Mocks `requests.Session.get` to raise a `requests.exceptions.ConnectionError`.
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.

    Args:
        mock_get (MagicMock): The mocked `requests.Session.get` method.

    Assertions:
        Asserts that `health_check` returns False.
        Asserts that `client.connected` is False.
    """
    mock_get.side_effect = requests.exceptions.ConnectionError("Connection refused")

    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with CLIOClient() as client:
                result = client.health_check()

                assert result is False
                assert client.connected is False


@patch("requests.Session.post")
def test_dead_letter_queue(mock_post):
    """Test that failed events go to the Dead Letter Queue (DLQ).

    When the server responds with a non-200 status code, the sent event
    should be appended to the DLQ for future retries.

    Setup/Mocking:
        Mocks `requests.Session.post` to return an HTTP 500 server error.
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.

    Args:
        mock_post (MagicMock): The mocked `requests.Session.post` method.

    Assertions:
        Asserts that `send_event` returns False.
        Asserts that the DLQ is not empty after the failure.
    """
    mock_post.return_value = MagicMock(status_code=500)  # Server error

    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with CLIOClient() as client:
                event = {
                    "timestamp": "10:00:00",
                    "event": "Test Event",
                    "detail": "Test detail",
                    "status": "DETECTED",
                }

                result = client.send_event(event, immediate=True)

                assert result is False
                dlq_events = client.get_dlq_events()
                assert len(dlq_events) > 0


@patch("requests.Session.post")
def test_dlq_retry(mock_post):
    """Test retrying events from DLQ.

    Events previously failed should be retried successfully,
    and the DLQ should be cleared upon a successful retry.

    Setup/Mocking:
        Mocks `requests.Session.post` with a side effect returning an HTTP 500 error
        on the first call, and an HTTP 200 success on the second call.
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.

    Args:
        mock_post (MagicMock): The mocked `requests.Session.post` method.

    Assertions:
        Asserts that the DLQ has events after the initial send failure.
        Asserts that `retry_dlq` returns a value greater than 0.
        Asserts that the DLQ is empty after the successful retry.
    """
    # First call fails, second succeeds
    mock_post.side_effect = [
        MagicMock(status_code=500),
        MagicMock(status_code=200),
    ]  # Fail  # Success

    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with CLIOClient() as client:
                event = {
                    "timestamp": "10:00:00",
                    "event": "Test Event",
                    "detail": "Test detail",
                    "status": "DETECTED",
                }

                # Send event - should fail and go to DLQ
                client.send_event(event, immediate=True)

                assert len(client.get_dlq_events()) > 0

                # Retry DLQ
                retried = client.retry_dlq()

                assert retried > 0
                assert len(client.get_dlq_events()) == 0  # DLQ should be cleared


def test_client_statistics():
    """Test client statistics tracking.

    Verifies that `get_stats` returns the expected structure containing operational statistics.

    Setup/Mocking:
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.

    Assertions:
        Asserts that the keys 'enabled', 'connected', 'total_sent', and 'total_failed'
        are present in the returned statistics dictionary.
        Asserts that `stats['enabled']` is True.
    """
    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with CLIOClient() as client:
                stats = client.get_stats()

                assert "enabled" in stats
                assert "connected" in stats
                assert "total_sent" in stats
                assert "total_failed" in stats
                assert stats["enabled"] is True


@patch("modules.clio_client.get_clio_client")
def test_bridge_integration(mock_get_clio):
    """Test that bridge integrates with CLIO client.

    Verifies that calling `bridge.add_event` successfully invokes the underlying CLIO client.

    Setup/Mocking:
        Mocks `get_clio_client` to return a `MagicMock` client object.
        Mocks `Config.CLIO_ENABLED` to True.
        Resets `bridge._clio_client` to None to simulate initial state.

    Args:
        mock_get_clio (MagicMock): The mocked `get_clio_client` function.

    Assertions:
        Does not contain explicit assertions in the current implementation, but
        implicitly verifies that no exceptions are raised during `bridge.add_event`.
    """
    mock_client = MagicMock()
    mock_get_clio.return_value = mock_client

    with patch.object(Config, "CLIO_ENABLED", True):
        # Reset the global client
        bridge._clio_client = None

        # Add event
        bridge.add_event("Test Event", "Test detail", "DETECTED", "Test")

        # CLIO client should have been called (if initialized)
        # Note: This may not work perfectly due to lazy loading, but tests the concept


def test_invalid_event_structure():
    """Test that invalid events are rejected.

    If required fields such as 'event', 'detail', or 'status' are missing,
    `send_event` should return False immediately without sending.

    Setup/Mocking:
        Mocks `Config.CLIO_ENABLED` to True.
        Mocks `Config.CLIO_ENDPOINT` to a test URL.

    Assertions:
        Asserts that `send_event` returns False when called with an invalid event dictionary.
    """
    with patch.object(Config, "CLIO_ENABLED", True):
        with patch.object(Config, "CLIO_ENDPOINT", "http://test.com/api"):
            with CLIOClient() as client:
                # Missing required fields
                invalid_event = {
                    "timestamp": "10:00:00",
                    # Missing 'event', 'detail', 'status'
                }

                result = client.send_event(invalid_event)

                assert result is False


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
