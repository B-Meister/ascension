"""Reporting Package Initialization.

This package serves as the primary entry point for all reporting, dashboarding,
data persistence, and export functionalities within the Ascension system. It aggregates
and exposes the critical components required to generate professional, multi-format
deliverables and provides high-level interactive views of security data.

The module is structured into distinct areas of concern:
- **Dashboards**: Specialized Streamlit views tailored for different personas
  (e.g., Director overview, Pentest details, Warroom operational view).
- **Document Exports**: Robust generation engines for PDF, HTML, and Microsoft Word formats,
  ensuring consistent and professional presentation of security findings.
- **Database Operations**: Core utilities for schema management, resilient data persistence,
  and aggregation queries for dashboards.

By explicitly defining `__all__`, this module ensures that consumers interact only with
the intended public API, shielding them from internal implementation details and promoting
a clean, maintainable architecture.
"""

from .analytics import calculate_efficiency, calculate_expected_manual_hours
from .dashboard import (
    generate_director_dashboard,
    generate_pentest_dashboard,
    generate_warroom_dashboard,
)
from .database import (
    clear_metrics_cache,
    get_db_connection,
    get_metrics,
    get_timeline_data,
    init_db,
    retry_db_op,
    save_report,
    update_report_review,
)
from .html_export import generate_html_doc
from .pdf_export import generate_pdf_doc
from .word_export import generate_word_doc

__all__ = [
    "calculate_efficiency",
    "calculate_expected_manual_hours",
    "init_db",
    "retry_db_op",
    "save_report",
    "update_report_review",
    "clear_metrics_cache",
    "get_db_connection",
    "get_metrics",
    "get_timeline_data",
    "generate_word_doc",
    "generate_pdf_doc",
    "generate_html_doc",
    "generate_director_dashboard",
    "generate_pentest_dashboard",
    "generate_warroom_dashboard",
]
