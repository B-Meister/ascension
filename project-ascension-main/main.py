"""Project ASCENSION | Main Entry Point.

This script serves as the primary entry point for launching the Project ASCENSION
web application. It handles the initial setup of the asynchronous event loop
(preferring the high-performance `uvloop` if available) and delegates the core
application logic and UI rendering to the `ui.app.main` function.

Usage:
    Run this file via the Streamlit CLI:
    $ streamlit run main.py
"""

from ui.app import main

if __name__ == "__main__":
    # Attempt to use uvloop as the asyncio event loop policy if available.
    # uvloop is a fast, drop-in replacement of the built-in asyncio event loop,
    # built on top of libuv. It can significantly improve the performance of
    # async operations, which is beneficial for concurrent I/O tasks like AI API calls.
    try:
        import asyncio

        import uvloop

        asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
    except ImportError:
        # Fall back to standard asyncio event loop if uvloop is not installed
        pass

    # JUNIOR DEV NOTE:
    # Notice how there is almost no code here?
    # Because we are using Streamlit, this file is just the "front door".
    # When you type `streamlit run main.py` in the terminal, Streamlit takes over
    # and constantly re-runs this file from top to bottom every time a user
    # interacts with the browser (e.g. clicks a button, changes a text field).
    # The actual web app logic, state management, and page routing live inside `ui/app.py`.

    # Execute the primary UI application routine
    main()
