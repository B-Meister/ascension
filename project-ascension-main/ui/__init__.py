"""
Project ASCENSION | UI Package.

This package contains the user interface components for the ASCENSION project,
built using Streamlit. It encompasses the main application entry point, primary
sidebar navigation, global theming and styling logic, and modular tabs for distinct
workflows such as the Analyst Workbench, Red Team Campaign Planner, Director Dashboard,
Live Ops management, and Knowledge Base configuration.

The UI package is designed with a component-based architecture to maintain separation
of concerns. This modular design allows individual tabs to encapsulate their own specific
state and rendering logic while seamlessly sharing global configuration, themes, and
the core AI inference engines.
"""

# Explicitly declare no public exports for this package as all routing
# and rendering logic is contained within the Streamlit lifecycle.
__all__ = []
