"""
Provide the Clio Client for central logging and intelligence.

Provides core functionality and utilities for the CLIO (Central Logging and Intelligence
Operations) client system. It implements a highly robust, thread-safe buffering system
with asynchronous batch flushes, connection pooling, and a dead letter queue (DLQ)
for maintainability and reliable error handling.
"""

import threading
import typing
import time
from collections import deque
from typing import Any, Dict, List, Optional

import requests

from modules.config import Config
from modules.logger import get_logger

# Initialize module logger
logger = get_logger("ascension.clio_client")


class CLIOClient:
    """
    Manage real-time CLIO (Central Logging and Intelligence Operations) integration.
    Supports both HTTP and async event streaming with connection pooling and retry logic.
    Implements context manager protocol.
    """

    def __init__(
        self,
        endpoint: Optional[str] = None,
        api_key: Optional[str] = None,
        enabled: Optional[bool] = None,
        batch_size: Optional[int] = None,
        flush_interval: Optional[int] = None,
    ):
        """Initializes the CLIO client.

        Args:
            endpoint (Optional[str], optional): CLIO API endpoint URL. Defaults to Config.
            api_key (Optional[str], optional): API key for authentication. Defaults to Config.
            enabled (Optional[bool], optional): Whether CLIO integration is enabled. Defaults to Config.
            batch_size (Optional[int], optional): Number of events to batch before sending. Defaults to Config.
            flush_interval (Optional[int], optional): Seconds between automatic batch flushes. Defaults to Config.
        """
        # Load configuration parameters
        self.endpoint = endpoint or Config.CLIO_ENDPOINT
        self.api_key = api_key or Config.CLIO_API_KEY
        self.enabled = enabled if enabled is not None else Config.CLIO_ENABLED
        self.batch_size = batch_size or Config.CLIO_BATCH_SIZE
        self.flush_interval = flush_interval or Config.CLIO_FLUSH_INTERVAL

        # Event buffer for batching: Uses a deque with maxlen to act as a ring buffer,
        # which automatically drops the oldest events if the buffer is flooded,
        # preventing OOM.
        self.event_buffer: typing.Deque[typing.Dict[str, typing.Any]] = deque(
            maxlen=Config.CLIO_BUFFER_SIZE
        )  # Enforce max buffer size
        self.buffer_lock = threading.RLock()

        # Connection health and statistical tracking
        self.connected = False
        self.last_success: Optional[float] = None
        self.last_error: Optional[str] = None
        self.total_sent = 0
        self.total_failed = 0

        # Background flush thread
        self.flush_thread: Optional[threading.Thread] = None
        self.stop_flush = threading.Event()

        # Dead letter queue for failed events
        self.dlq: typing.Deque[typing.Dict[str, typing.Any]] = deque(
            maxlen=Config.CLIO_DLQ_SIZE
        )
        self.dlq_lock = threading.RLock()

        # Session for connection pooling
        # Leveraging requests.Session keeps the underlying TCP connections open,
        # drastically reducing SSL handshake overhead on high-frequency logging streams.
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Content-Type": "application/json",
                "User-Agent": Config.CLIO_USER_AGENT,
            }
        )

        # Set authorization header if an API key is provided
        if self.api_key:
            self.session.headers.update({"Authorization": f"Bearer {self.api_key}"})

        # Start the background flushing thread if the client is active
        if self.enabled and self.endpoint:
            self._start_flush_thread()
            logger.info(f"CLIO client initialized: {self.endpoint}")
        else:
            logger.info("CLIO client disabled (no endpoint or not enabled)")

    def _start_flush_thread(self) -> None:
        """Start background thread for periodic batch flushing.

        Returns:
            None
        """
        if self.flush_thread and self.flush_thread.is_alive():
            return

        self.stop_flush.clear()
        self.flush_thread = threading.Thread(target=self._flush_worker, daemon=True)  # type: ignore[assignment]
        self.flush_thread.start()  # type: ignore[attr-defined]
        logger.debug("CLIO flush thread started")

    def _flush_worker(self) -> None:
        """Flush the event buffer periodically in a background worker.

        Returns:
            None
        """
        while not self.stop_flush.is_set():
            # Use Event.wait() instead of time.sleep() for responsive shutdown
            # This allows immediate response to stop signals instead of waiting
            # up to flush_interval seconds
            self.stop_flush.wait(timeout=self.flush_interval)

            # Check if we should stop (don't flush if shutting down)
            if self.stop_flush.is_set():
                break

            # If there are events in the buffer, attempt to flush them
            if self.event_buffer:
                try:
                    self._flush_buffer()
                except Exception as e:
                    logger.error(f"Flush worker error: {e}")

    def health_check(self) -> bool:
        """Checks the CLIO endpoint health by issuing a GET request to /health.

        Returns:
            bool: True if the endpoint is reachable and healthy (HTTP 200), False otherwise.
        """
        if not self.enabled or not self.endpoint:
            return False

        try:
            # Construct the health check URL
            health_url = f"{self.endpoint.rstrip('/')}/health"
            # Send a fast-failing GET request
            response = self.session.get(health_url, timeout=Config.CLIO_TIMEOUT_CONNECT)

            # Evaluate response status
            if response.status_code == 200:
                self.connected = True
                self.last_success = time.time()  # type: ignore[assignment]
                return True
            else:
                self.connected = False
                logger.warning(f"CLIO health check failed: HTTP {response.status_code}")
                return False

        except requests.exceptions.RequestException as e:
            # Handle connection errors gracefully
            self.connected = False
            self.last_error = str(e)  # type: ignore[assignment]
            logger.debug(f"CLIO health check failed: {e}")
            return False

    def send_event(self, event: Dict[str, Any], immediate: bool = False) -> bool:
        """Sends a single event to CLIO, or buffers it for batching.

        Args:
            event (Dict[str, Any]): Event dictionary containing at least the keys
                'timestamp', 'event', 'detail', and 'status'.
            immediate (bool, optional): If True, transmits the event immediately
                bypassing the batch buffer. Defaults to False.

        Returns:
            bool: True if the event was successfully buffered or sent immediately, False otherwise.
        """
        if not self.enabled:
            return False

        # Validate mandatory event structure fields
        required_fields = ["timestamp", "event", "detail", "status"]
        if not all(field in event for field in required_fields):
            logger.error(
                f"Invalid event structure, missing required fields: {required_fields}"
            )
            return False

        # Enrich the event with metadata
        enriched_event = event.copy()
        enriched_event["_clio_timestamp"] = time.time()
        enriched_event["_source"] = Config.CLIO_SOURCE_NAME

        if immediate:
            # Send the event immediately without queuing
            return self._send_to_clio([enriched_event])
        else:
            # Append the event to the batch buffer safely
            with self.buffer_lock:
                self.event_buffer.append(enriched_event)

                # Auto-flush if the batch size limit is reached
                if len(self.event_buffer) >= self.batch_size:
                    self._flush_buffer()

            return True

    def _send_to_clio(self, events: List[Dict[str, Any]]) -> bool:
        """Transmits a batch of events to the CLIO endpoint via POST request.

        Args:
            events (List[Dict[str, Any]]): A list of formatted event dictionaries.

        Returns:
            bool: True if the batch was transmitted successfully, False if it failed
                or was rejected by the server.
        """
        if not events or not self.endpoint:
            return False

        try:
            payload: Dict[str, Any] = {
                "events": events,
                "batch_size": len(events),
                "submitted_at": time.time(),
            }

            # Send the batch request
            response = self.session.post(
                self.endpoint,
                json=payload,
                timeout=Config.CLIO_TIMEOUT_READ,  # type: ignore[arg-type]
            )

            # Treat common success codes as valid
            if response.status_code in [200, 201, 202]:
                self.connected = True
                self.last_success = time.time()  # type: ignore[assignment]
                self.total_sent += len(events)
                logger.debug(f"Sent {len(events)} events to CLIO")
                return True
            else:
                # Handle server rejections
                self.connected = False
                self.total_failed += len(events)
                logger.warning(f"CLIO rejected events: HTTP {response.status_code}")

                # Move rejected events to the dead letter queue (DLQ)
                self._add_to_dlq(events, f"HTTP {response.status_code}")
                return False

        except requests.exceptions.RequestException as e:
            # Handle transport-level errors
            self.connected = False
            self.last_error = str(e)  # type: ignore[assignment]
            self.total_failed += len(events)
            logger.error(f"Failed to send events to CLIO: {e}")

            # Move failed events to the dead letter queue (DLQ)
            self._add_to_dlq(events, str(e))
            return False

    def _flush_buffer(self) -> None:
        """Flush current event buffer to CLIO.

        Returns:
            None
        """
        with self.buffer_lock:
            # Do nothing if the buffer is empty
            if not self.event_buffer:
                return

            # Take all events from buffer and clear it
            events_to_send = list(self.event_buffer)
            self.event_buffer.clear()

        # Send the extracted batch
        self._send_to_clio(events_to_send)

    def _add_to_dlq(self, events: List[Dict[str, Any]], reason: str) -> None:
        """Add failed events to the dead letter queue (DLQ).

        The DLQ provides a safety net for events that could not be delivered due to
        network outages or API rejections. It allows operators to safely retry
        dispatching the events at a later time.

        Args:
            events (List[Dict[str, Any]]): List of failed event dictionaries.
            reason (str): Reason for the failure.

        Returns:
            None
        """
        with self.dlq_lock:
            for event in events:
                self.dlq.append(
                    {
                        "event": event,
                        "failed_at": time.time(),
                        "reason": reason,
                    }
                )

    def get_dlq_events(self) -> List[Dict[str, Any]]:
        """Retrieves a snapshot of all events currently residing in the dead letter queue.

        Returns:
            List[Dict[str, Any]]: A list containing the dead letter queue items.
        """
        with self.dlq_lock:
            # Return a copy of the DLQ list to avoid mutation issues
            return list(self.dlq)

    def retry_dlq(self) -> int:
        """Attempts to resend all events currently residing in the dead letter queue.

        Returns:
            int: The number of events that were successfully retried. Returns 0 if none
                succeeded or if the DLQ was empty.
        """
        with self.dlq_lock:
            if not self.dlq:
                return 0

            # Extract just the raw events from the DLQ wrappers
            events_to_retry = [item["event"] for item in self.dlq]
            self.dlq.clear()

        # Attempt transmission
        success = self._send_to_clio(events_to_retry)

        # Return count based on success status
        if success:
            return len(events_to_retry)
        else:
            return 0

    def get_stats(self) -> Dict[str, Any]:
        """Collects statistical information regarding the client's current operational state.

        Returns:
            Dict[str, Any]: A dictionary containing metrics such as connection status,
                queue sizes, total successful sends, and failure counts.
        """
        return {
            "enabled": self.enabled,
            "connected": self.connected,
            "endpoint": self.endpoint if self.endpoint else "Not configured",
            "buffered_events": len(self.event_buffer),
            "dlq_events": len(self.dlq),
            "total_sent": self.total_sent,
            "total_failed": self.total_failed,
            "last_success": self.last_success,
            "last_error": self.last_error,
        }

    def close(self) -> None:
        """Shutdown client and flush remaining events.

        Returns:
            None
        """
        logger.info("Shutting down CLIO client")

        # Safely terminate the background flush thread
        if self.flush_thread:
            self.stop_flush.set()
            # Wait up to 5 seconds for the thread to finish
            self.flush_thread.join(timeout=Config.CLIO_TIMEOUT_CONNECT)

            # Check if thread terminated properly
            if self.flush_thread.is_alive():
                logger.warning(
                    "CLIO flush thread did not terminate within timeout"
                )

        # Perform a final, synchronous flush of the event buffer
        try:
            self._flush_buffer()
        except Exception as e:
            logger.error(f"Error during final flush: {e}")

        # Close the underlying HTTP session
        self.session.close()

        logger.info(
            f"CLIO client closed. Sent: {self.total_sent}, Failed: {self.total_failed}"
        )

    def __enter__(self) -> "CLIOClient":
        """Enter the context manager.

        Returns:
            CLIOClient: The current client instance.
        """
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Exit the context manager with cleanup.

        Args:
            exc_type (Any): The exception type.
            exc_val (Any): The exception value.
            exc_tb (Any): The exception traceback.

        Returns:
            None
        """
        self.close()


# Module-level variables for the Singleton instance
_clio_client_instance = None
_clio_client_lock = threading.Lock()


def get_clio_client() -> CLIOClient:
    """Get or create the global CLIO client instance (thread-safe).

    Implements the Double-Checked Locking pattern. This ensures that the singleton
    is only instantiated once, but avoids the overhead of acquiring the lock on
    every access after the first initialization.

    Returns:
        CLIOClient: The globally accessible CLIOClient instance.
    """
    global _clio_client_instance
    # First check (no lock for performance)
    if _clio_client_instance is None:
        with _clio_client_lock:
            # Second check (with lock for thread safety)
            if _clio_client_instance is None:
                _clio_client_instance = CLIOClient()
    return _clio_client_instance
