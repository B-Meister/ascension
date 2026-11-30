"""
Error Handling Module.

Provides a centralized, robust error handling system for the application.
This module defines standardized error contexts and safe execution decorators
that seamlessly integrate with the Streamlit UI, ensuring that users receive
friendly error messages while developers get actionable stack traces and logs.
"""

import sqlite3
import requests
import json
import pandas as pd
import xml.etree.ElementTree as ET  # nosec B405

try:
    from lxml import etree as lxml_etree
except ImportError:
    lxml_etree = None  # type: ignore
from typing import Generator
import functools
import traceback
from contextlib import contextmanager
from modules.logger import get_logger

# Configure logger using centralized logger module
logger = get_logger("ascension.error_handling")


class UserFacingError(Exception):
    """Exception with user-friendly message.

    This exception is used to bubble up errors that should be displayed directly
    to the user via the UI, optionally alongside technical details for debugging.

    Attributes:
        user_message (str): The friendly message to display to the user.
        technical_detail (str): Optional technical details or stack trace information.
    """

    def __init__(self, user_message: str, technical_detail: str = ""):
        """
        Initializes the UserFacingError instance.

        Args:
            user_message (str): The friendly message intended for display to the user.
            technical_detail (str, optional): The underlying technical error details or stack trace. Defaults to "".
        """
        self.user_message = user_message
        self.technical_detail = technical_detail
        super().__init__(user_message)


@contextmanager
def handle_errors(
    operation_name: str, show_technical: bool = False, reraise: bool = False
) -> Generator[None, None, None]:
    """Context manager for consistent, UI-aware error handling.

    Wraps a block of code and intercepts well-known exceptions. It maps technical
    exceptions (like `pd.errors.EmptyDataError` or `ET.ParseError`) into user-friendly
    messages displayed via Streamlit, while simultaneously logging the exact technical
    details to the application log.

    Args:
        operation_name (str): A descriptive name for the operation being performed (e.g., 'parsing Nmap file').
        show_technical (bool, optional): If True, surfaces the technical stack trace in an expandable UI component. Defaults to False.

    Yields:
        None: Yields control back to the wrapped block.
    """
    # Lazy import to avoid hard dependency
    try:
        import streamlit as st
    except ImportError:
        st = None  # type: ignore

    try:
        yield
    except UserFacingError as e:
        msg = f"Error {operation_name}: {e.user_message}"
        if st:
            st.error(msg)
            if show_technical and e.technical_detail:
                with st.expander("Technical Details"):
                    st.code(e.technical_detail)
        else:
            logger.error(f"{msg} | Technical: {e.technical_detail}")
        if reraise:
            raise

    except FileNotFoundError as e:
        msg = f"File not found while {operation_name}: {e.filename}"
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except PermissionError:
        msg = f"Permission denied while {operation_name}. Check file permissions."
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except pd.errors.EmptyDataError:
        msg = f"Empty or invalid data while {operation_name}. Please check your file."
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except UnicodeDecodeError as e:
        msg = f"Encoding error while {operation_name}: {e}. Try saving as UTF-8."
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except ET.ParseError as e:
        msg = f"Invalid XML format while {operation_name}: {e}"
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except json.JSONDecodeError as e:
        msg = f"Invalid JSON format while {operation_name}: Line {e.lineno}, {e.msg}"
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except sqlite3.OperationalError as e:
        msg = f"Database error while {operation_name}: {e}"
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except requests.exceptions.RequestException as e:
        msg = f"Network error while {operation_name}: {e}"
        if st:
            st.error(msg)
        else:
            logger.error(msg)

    except Exception as e:
        # Check for lxml XMLSyntaxError (parsers use lxml, not stdlib xml.etree)
        if lxml_etree is not None and isinstance(e, lxml_etree.XMLSyntaxError):
            msg = f"Invalid XML format while {operation_name}: {e}"
            if st:
                st.error(msg)
            else:
                logger.error(msg)
            return

        msg = f"Unexpected error while {operation_name}: {type(e).__name__}"
        guidance = "Actionable Guidance: Please check your input data for consistency, ensure all configurations are correct, and review the application logs for more details. If the issue persists, contact support."

        logger.exception(f"Unhandled error in {operation_name}")

        if st:
            st.error(msg)
            st.info(guidance)
            if show_technical:
                with st.expander("Technical Details"):
                    st.code(traceback.format_exc())
        else:
            logger.error(f"{msg} | {guidance}")


def safe_operation(operation_name: str, show_technical: bool = False):
    """Decorator for safe execution of functions using the `handle_errors` context manager.

    Automatically wraps the execution of the decorated function within the standard
    error handling context. This reduces boilerplate try-except blocks across the codebase.

    Args:
        operation_name (str): A descriptive name for the operation to be logged if an error occurs.
        show_technical (bool, optional): Whether to display technical stack traces in the UI. Defaults to False.

    Returns:
        Callable: The decorated function.
    """

    def decorator(func):
        """Wraps the target function with the provided parameters.

        Args:
            func (Callable): The function to decorate.

        Returns:
            Callable: The wrapped function.
        """

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            """Executes the wrapped function within the handle_errors context manager.

            Args:
                *args: Positional arguments for the wrapped function.
                **kwargs: Keyword arguments for the wrapped function.

            Returns:
                Any: The return value of the wrapped function, or None if an exception is caught.
            """
            with handle_errors(operation_name, show_technical):
                return func(*args, **kwargs)

        return wrapper

    return decorator
