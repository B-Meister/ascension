"""
Project ASCENSION | ETA-aware progress indicator.

Local LLM inference on CPU-only / low-VRAM hardware (the default deployment target
for Ternary Bonsai 27B, see README.md) can take anywhere from several seconds to
several minutes per call. A bare `st.spinner()` gives the user no sense of whether
a button click is still working or has hung, which is confusing on slow hardware.

`eta_progress` is a drop-in context-manager replacement for `st.spinner(label)` that
additionally renders a progress bar and an estimated-time-remaining readout, learned
per call site across the browser session (first call uses a conservative default
estimate; subsequent calls use an exponential moving average of actual elapsed time).

Usage:
    with eta_progress("Creating Structured Action Plan..."):
        res = st.session_state.ai_engine.generate_action_plan(notes)
"""

import time
import threading
from typing import Optional

import streamlit as st

try:
    from streamlit.runtime.scriptrunner import add_script_run_ctx, get_script_run_ctx
except ImportError:  # pragma: no cover - older Streamlit versions
    add_script_run_ctx = None
    get_script_run_ctx = None

# Conservative first-call estimate (seconds). CPU-only inference on a 27B-class
# reasoning model typically runs at only a few tokens/sec, so structured-output
# calls (which can run several hundred tokens of reasoning + JSON) often take
# minutes rather than seconds.
_DEFAULT_ESTIMATE_SECONDS = 120.0
_SESSION_KEY = "_eta_estimates"


def _slugify(label: str) -> str:
    return "".join(c.lower() if c.isalnum() else "_" for c in label)[:80]


class eta_progress:
    """Context manager showing elapsed time / estimated time remaining while a
    slow, blocking call (typically local LLM inference) runs.

    `key` identifies the call site for ETA calibration; if omitted, it is derived
    from `label`. Calibration is stored in `st.session_state` and persists for the
    browser session, improving the estimate the more a given button is used.
    """

    def __init__(self, label: str, key: Optional[str] = None):
        self.label = label
        self.key = key or _slugify(label)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._bar = None
        self._text = None
        self._start = 0.0

    def __enter__(self):
        estimates = st.session_state.setdefault(_SESSION_KEY, {})
        self._estimated = estimates.get(self.key, _DEFAULT_ESTIMATE_SECONDS)
        self._bar = st.progress(0.0)
        self._text = st.empty()
        self._start = time.time()

        ctx = get_script_run_ctx() if get_script_run_ctx else None

        def _tick():
            while not self._stop_event.is_set():
                elapsed = time.time() - self._start
                fraction = (
                    min(elapsed / self._estimated, 0.97) if self._estimated > 0 else 0.0
                )
                remaining = max(self._estimated - elapsed, 0)
                try:
                    self._bar.progress(fraction)
                    self._text.caption(
                        f"{self.label}  —  elapsed {elapsed:.0f}s, "
                        f"est. remaining ~{remaining:.0f}s "
                        "(local CPU inference is slow; this estimate improves with use)"
                    )
                except Exception:
                    # The session/script may have been torn down (rerun, disconnect);
                    # nothing useful to do, just stop trying to paint widgets.
                    return
                self._stop_event.wait(0.5)

        self._thread = threading.Thread(target=_tick, daemon=True)
        if ctx is not None and add_script_run_ctx is not None:
            add_script_run_ctx(self._thread, ctx)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

        elapsed_total = time.time() - self._start
        estimates = st.session_state.setdefault(_SESSION_KEY, {})
        if exc_type is None:
            prior = estimates.get(self.key)
            estimates[self.key] = (
                elapsed_total if prior is None else (prior * 0.5 + elapsed_total * 0.5)
            )
            try:
                self._bar.progress(1.0)
                self._text.caption(f"{self.label}  —  done in {elapsed_total:.0f}s")
            except Exception:
                pass
        else:
            try:
                self._text.caption(f"{self.label}  —  stopped after {elapsed_total:.0f}s")
            except Exception:
                pass
        return False  # never suppress exceptions
