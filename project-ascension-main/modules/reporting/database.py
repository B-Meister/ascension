"""Database Operations and Persistence Module.

Provides core functionality and robust utilities for the SQLite database system.
This module is designed as the centralized data layer for the Ascension reporting system.
It employs advanced concurrency controls (Write-Ahead Logging), robust error handling
via automated retries, and clean abstractions for both simple persistence and complex
analytical queries. All functions are heavily documented to adhere to enterprise-grade
software engineering principles.
"""

import functools
import os
import sqlite3
import time
from typing import Any, Callable, Dict, List, NamedTuple, Optional

import pandas as pd

try:
    import streamlit as st
except ImportError:
    st = None  # type: ignore

from modules.config import Config
from modules.logger import get_logger
from modules.utils import get_current_timestamp

logger = get_logger("ascension.reporting.database")


# --- THREAD-SAFE DECORATOR ---


# Sentinel object for distinguishing "not provided" from explicit None
_SENTINEL = object()


def retry_db_op(
    max_retries: Optional[int] = None, delay: Optional[float] = None
) -> Callable:
    """Decorator to intelligently retry database operations upon locking errors.

    In SQLite, concurrent access (e.g., from multiple Streamlit sessions or background threads)
    can occasionally lead to `sqlite3.OperationalError: database is locked`. This decorator
    transparently intercepts these errors and implements an exponential backoff or simple delay
    retry strategy, significantly enhancing system resiliency without polluting business logic.

    Config values are resolved lazily at call time (not decoration time) so that
    test-time Config overrides are respected.

    Args:
        max_retries (Optional[int]): Maximum number of retry attempts before giving up.
            Defaults to `Config.DB_MAX_RETRIES` if not provided.
        delay (Optional[float]): The base delay in seconds between consecutive retries.
            Defaults to `Config.DB_RETRY_DELAY` if not provided.

    Returns:
        Callable: The decorated function, now equipped with resilient retry logic.

    Raises:
        sqlite3.OperationalError: If the database remains locked after maximum retries.
    """
    # Store the caller-provided overrides (may be None to use Config defaults)
    _max_retries_override = max_retries
    _delay_override = delay

    def decorator(func: Callable) -> Callable:
        """Executes the decorator operation.

        Args:
            func (Callable): Function to decorate.

        Returns:
            Callable: Wrapped function.
        """

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            """Executes the wrapper operation.

            Args:
                *args: Variable length argument list.
                **kwargs: Arbitrary keyword arguments.

            Returns:
                Any: Appropriate result based on implementation.

            Raises:
                sqlite3.OperationalError: If database is locked after max retries.
            """
            # Resolve Config defaults lazily at call time so test overrides work
            effective_max_retries = (
                _max_retries_override
                if _max_retries_override is not None
                else Config.DB_MAX_RETRIES
            )
            effective_delay = (
                _delay_override
                if _delay_override is not None
                else Config.DB_RETRY_DELAY
            )

            retries = 0
            while retries < effective_max_retries:
                try:
                    return func(*args, **kwargs)
                except sqlite3.OperationalError as e:
                    if "locked" in str(e):
                        retries += 1
                        time.sleep(effective_delay)
                    else:
                        raise e
            raise sqlite3.OperationalError(
                f"Database locked after {effective_max_retries} retries."
            )

        return wrapper

    return decorator


def _cache_data_decorator(ttl=60):
    """Conditional Streamlit cache decorator that works outside Streamlit context."""
    if st is not None and hasattr(st, "cache_data"):
        return st.cache_data(ttl=ttl)

    # Return identity decorator when streamlit is not available
    def identity(func):
        return func

    return identity


LATEST_SCHEMA_VERSION = 3


def get_db_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Creates a configured SQLite connection with foreign keys and WAL mode enabled."""
    target_path = db_path or Config.DB_PATH
    db_dir = os.path.dirname(target_path)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(target_path, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA journal_size_limit = 67108864;")
    return conn


def clear_metrics_cache() -> None:
    """Deterministically clears cached metrics and timeline data."""
    if hasattr(get_metrics, "clear"):
        try:
            get_metrics.clear()
        except Exception:
            pass
    if hasattr(get_timeline_data, "clear"):
        try:
            get_timeline_data.clear()
        except Exception:
            pass


def migrate_schema(conn: sqlite3.Connection) -> int:
    """Orchestrates incremental database schema migrations.

    Ensures every existing schema version advances through all required
    migrations up to LATEST_SCHEMA_VERSION.

    Args:
        conn (sqlite3.Connection): An active, open SQLite database connection.

    Returns:
        int: The current schema version after all migrations have been applied.
    """
    c = conn.cursor()

    # Create schema_version table if not exists
    c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER)")
    c.execute("SELECT version FROM schema_version")
    row = c.fetchone()

    if row is not None:
        current_version = int(row[0])
    else:
        # Check if reports table exists to determine baseline
        c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='reports'")
        if c.fetchone():
            current_version = 1
        else:
            current_version = 0
        c.execute("INSERT INTO schema_version VALUES (?)", (current_version,))
        conn.commit()

    # Sequential migrations
    if current_version < 1:
        logger.info("Initializing schema version 1 (baseline tables)...")
        c.execute("""CREATE TABLE IF NOT EXISTS programs
                     (name TEXT PRIMARY KEY,
                      description TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS contracts
                     (id TEXT PRIMARY KEY,
                      program_name TEXT,
                      description TEXT,
                      FOREIGN KEY(program_name) REFERENCES programs(name))""")
        c.execute("""CREATE TABLE IF NOT EXISTS reports
                     (id INTEGER PRIMARY KEY,
                      date TEXT,
                      program_name TEXT,
                      contract_id TEXT,
                      finding TEXT,
                      severity TEXT,
                      saved_hours REAL,
                      cost_saved REAL,
                      content TEXT,
                      FOREIGN KEY(program_name) REFERENCES programs(name),
                      FOREIGN KEY(contract_id) REFERENCES contracts(id))""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_date ON reports(date)")
        c.execute("UPDATE schema_version SET version = 1")
        current_version = 1
        conn.commit()

    if current_version < 2:
        logger.info("Migrating database to version 2 (adding status column)...")
        c.execute("PRAGMA table_info(reports)")
        cols = [r[1] for r in c.fetchall()]
        if "status" not in cols:
            c.execute("ALTER TABLE reports ADD COLUMN status TEXT DEFAULT 'Remediated'")
        c.execute("UPDATE schema_version SET version = 2")
        current_version = 2
        conn.commit()

    if current_version < 3:
        logger.info(
            "Migrating database to version 3 (identity, verification, measured durations)..."
        )
        c.execute("PRAGMA table_info(reports)")
        existing_cols = set(r[1] for r in c.fetchall())

        new_columns = [
            ("host", "TEXT DEFAULT ''"),
            ("finding_id", "TEXT DEFAULT ''"),
            ("run_id", "TEXT DEFAULT ''"),
            ("review_status", "TEXT DEFAULT 'AI Draft — Analyst Review Required'"),
            ("reviewed_by", "TEXT DEFAULT ''"),
            ("reviewed_at", "TEXT DEFAULT ''"),
            ("ai_duration_seconds", "REAL DEFAULT 0.0"),
            ("ai_start_time", "TEXT DEFAULT ''"),
            ("ai_end_time", "TEXT DEFAULT ''"),
            ("generation_status", "TEXT DEFAULT 'success'"),
        ]
        for col_name, col_type in new_columns:
            if col_name not in existing_cols:
                c.execute(f"ALTER TABLE reports ADD COLUMN {col_name} {col_type}")

        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_program ON reports(program_name)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_contract ON reports(contract_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_finding_host ON reports(finding, host)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_run ON reports(run_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_review ON reports(review_status)")

        c.execute("UPDATE schema_version SET version = 3")
        current_version = 3
        conn.commit()

    return current_version


def init_db(db_path: Optional[str] = None):
    """Idempotently initializes the SQLite database with full migrations and pragmas."""
    conn = get_db_connection(db_path)
    try:
        migrate_schema(conn)
    finally:
        conn.close()


@retry_db_op()
def save_report(
    program: str,
    contract: str,
    finding: str,
    severity: str,
    content: str,
    status: str = "Remediated",
    host: str = "",
    finding_id: str = "",
    run_id: str = "",
    review_status: str = "AI Draft — Analyst Review Required",
    ai_duration_seconds: Optional[float] = None,
    ai_start_time: Optional[str] = None,
    ai_end_time: Optional[str] = None,
    generation_status: str = "success",
    manual_hours_override: Optional[float] = None,
    db_path: Optional[str] = None,
) -> bool:
    """Persists a security assessment report to the database with measured durations.

    Exported reports default to 'AI Draft — Analyst Review Required'.
    Failed/error generations are recorded with zero savings.
    """
    if not finding or not finding.strip():
        logger.error("Validation Error: Finding text cannot be empty.")
        return False

    valid_severities = list(Config.SEVERITY_HOURS.keys())
    if severity not in valid_severities:
        logger.warning(
            f"Validation Warning: Invalid severity '{severity}'. Defaulting to 'Info'."
        )
        severity = "Info"

    if not program or not contract:
        logger.error("Validation Error: Program and Contract ID are required.")
        return False

    conn = get_db_connection(db_path)
    try:
        c = conn.cursor()

        # Ensure Program and Contract exist (referential integrity)
        c.execute("INSERT OR IGNORE INTO programs (name) VALUES (?)", (program,))
        c.execute(
            "INSERT OR IGNORE INTO contracts (id, program_name) VALUES (?, ?)",
            (contract, program),
        )

        # ROI Accounting: Only calculate savings for successful generations
        if generation_status != "success":
            saved_hours = 0.0
            cost_saved = 0.0
        else:
            if manual_hours_override is not None:
                manual_hours = float(manual_hours_override)
            else:
                manual_hours = float(Config.SEVERITY_HOURS.get(severity, 1.0))

            if ai_duration_seconds is not None and ai_duration_seconds > 0:
                ai_hours = float(ai_duration_seconds / 3600.0)
                saved_hours = max(0.0, float(manual_hours - ai_hours))
            else:
                # Do not use fixed 0.08 hours as if it were measured runtime
                saved_hours = float(manual_hours)

            cost_saved = float(saved_hours * Config.HOURLY_RATE)

        c.execute("PRAGMA table_info(reports)")
        available_cols = set(r[1] for r in c.fetchall())

        cur_date = get_current_timestamp()

        row_data = {
            "date": cur_date,
            "program_name": program,
            "contract_id": contract,
            "finding": finding,
            "severity": severity,
            "saved_hours": saved_hours,
            "cost_saved": cost_saved,
            "content": content,
            "status": status,
            "host": host,
            "finding_id": finding_id,
            "run_id": run_id,
            "review_status": review_status,
            "reviewed_by": "",
            "reviewed_at": "",
            "ai_duration_seconds": ai_duration_seconds or 0.0,
            "ai_start_time": ai_start_time or "",
            "ai_end_time": ai_end_time or "",
            "generation_status": generation_status,
        }

        insert_keys = [k for k in row_data.keys() if k in available_cols]
        insert_vals = [row_data[k] for k in insert_keys]
        placeholders = ", ".join(["?"] * len(insert_keys))
        columns_str = ", ".join(insert_keys)

        c.execute(
            f"INSERT INTO reports ({columns_str}) VALUES ({placeholders})",
            insert_vals,
        )
        conn.commit()

        clear_metrics_cache()
        return True
    except Exception as e:
        logger.error(f"Error saving report: {e}")
        return False
    finally:
        conn.close()


@retry_db_op()
def update_report_review(
    report_id: int,
    review_status: str = "Analyst Verified",
    reviewed_by: str = "Analyst",
    notes: str = "",
    db_path: Optional[str] = None,
) -> bool:
    """Updates the review status of a report following explicit analyst review."""
    conn = get_db_connection(db_path)
    try:
        c = conn.cursor()
        c.execute("PRAGMA table_info(reports)")
        available_cols = set(r[1] for r in c.fetchall())

        cur_time = get_current_timestamp()
        if "reviewed_by" in available_cols and "reviewed_at" in available_cols:
            c.execute(
                "UPDATE reports SET review_status = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?",
                (review_status, reviewed_by, cur_time, report_id),
            )
        elif "review_status" in available_cols:
            c.execute(
                "UPDATE reports SET review_status = ? WHERE id = ?",
                (review_status, report_id),
            )
        conn.commit()
        clear_metrics_cache()
        return True
    except Exception as e:
        logger.error(f"Error updating report review: {e}")
        return False
    finally:
        conn.close()


class DirectorMetrics(NamedTuple):
    """Data transfer object encapsulating high-level organizational metrics.

    Designed specifically for executive consumption, this NamedTuple provides a
    strongly-typed bundle of aggregated security value and historical trends.

    Attributes:
        total_saved (float): The aggregate calculated financial savings across all reports.
        count (int): The total volume of reports generated.
        history_df (pd.DataFrame): A materialized view of the recent report history,
            optimized for dashboard rendering and timeline extraction.
    """

    total_saved: float
    report_count: int
    history_df: pd.DataFrame


@_cache_data_decorator(ttl=60)
@retry_db_op()
def get_metrics(
    program_name: Optional[str] = None,
    contract_id: Optional[str] = None,
    scan_df: Optional[pd.DataFrame] = None,
    db_path: Optional[str] = None,
) -> DirectorMetrics:
    """Retrieves and computes aggregated metrics for executive dashboards.

    Deterministic: all inputs must be passed explicitly; no hidden session state reads.
    Duplicate findings across different hosts are preserved as distinct records.
    Only successful/reviewed reports are counted toward financial savings.
    """
    conn = get_db_connection(db_path)
    try:
        # Ensure the schema (and the `reports` table) exists before querying it.
        # Without this, a fresh/never-initialized DB file would yield an empty
        # `cols` list below, producing an invalid "SELECT FROM reports" query.
        migrate_schema(conn)

        c = conn.cursor()
        c.execute("PRAGMA table_info(reports)")
        cols = [r[1] for r in c.fetchall()]

        base_cols = [
            "id",
            "date",
            "program_name",
            "contract_id",
            "finding",
            "severity",
            "saved_hours",
            "cost_saved",
        ]
        opt_cols = [
            "status",
            "host",
            "finding_id",
            "run_id",
            "review_status",
            "ai_duration_seconds",
            "generation_status",
        ]
        select_cols = [c_name for c_name in (base_cols + opt_cols) if c_name in cols]

        query = f"SELECT {', '.join(select_cols)} FROM reports WHERE 1=1"
        params: List[Any] = []

        if program_name:
            query += " AND program_name = ?"
            params.append(program_name)

        if contract_id:
            query += " AND contract_id = ?"
            params.append(contract_id)

        query += " ORDER BY id DESC"
        df = pd.read_sql_query(query, conn, params=params)
    finally:
        conn.close()

    # Synchronize with explicitly provided scan_df
    if scan_df is not None and isinstance(scan_df, pd.DataFrame) and not scan_df.empty:
        effective_prog = program_name or Config.DEFAULT_PROGRAM_NAME
        effective_contract = contract_id or Config.DEFAULT_CONTRACT_ID

        if df.empty:
            df = pd.DataFrame(columns=select_cols)

        if "status" not in df.columns:
            df["status"] = "Remediated"

        new_rows: List[Dict[str, Any]] = []
        for _, scan_row in scan_df.iterrows():
            f_name = str(scan_row.get("Finding") or scan_row.get("finding") or "").strip()
            if not f_name:
                continue
            host = str(scan_row.get("Host") or scan_row.get("host") or "").strip()
            fid = str(scan_row.get("Finding_ID") or scan_row.get("finding_id") or "").strip()
            status = str(scan_row.get("Status") or scan_row.get("status") or "Tested").strip()
            sev = str(scan_row.get("Severity") or scan_row.get("severity") or "Medium").strip().capitalize()
            is_mitigated = status.lower() in ["remediated", "blocked", "passed", "mitigated"]

            matched = False
            if not df.empty and "finding" in df.columns:
                # Match by host AND finding to correctly preserve duplicate findings on different hosts
                if "host" in df.columns and host:
                    mask = (
                        (df["finding"].astype(str).str.strip().str.lower() == f_name.lower())
                        & (df["host"].astype(str).str.strip().str.lower() == host.lower())
                    )
                elif fid and "finding_id" in df.columns:
                    mask = df["finding_id"].astype(str).str.strip() == fid
                else:
                    mask = (
                        (df["finding"].astype(str).str.strip().str.lower() == f_name.lower())
                        & (df["program_name"].astype(str).str.strip().str.lower() == effective_prog.lower())
                        & (df["contract_id"].astype(str).str.strip().str.lower() == effective_contract.lower())
                    )

                if mask.any():
                    matched = True
                    df.loc[mask, "status"] = status
                    if is_mitigated:
                        manual_h = float(Config.SEVERITY_HOURS.get(sev, 1.0))
                        net_h = max(0.0, manual_h - Config.AI_HOURS_PER_REPORT)
                        df.loc[mask, "saved_hours"] = net_h
                        df.loc[mask, "cost_saved"] = net_h * Config.HOURLY_RATE

            if not matched:
                manual_h = float(Config.SEVERITY_HOURS.get(sev, 1.0)) if is_mitigated else 0.0
                net_h = max(0.0, manual_h - Config.AI_HOURS_PER_REPORT) if is_mitigated else 0.0
                cost_saved = net_h * Config.HOURLY_RATE
                new_rows.append(
                    {
                        "id": -(len(new_rows) + 1),
                        "date": get_current_timestamp(),
                        "program_name": effective_prog,
                        "contract_id": effective_contract,
                        "finding": f_name,
                        "host": host,
                        "finding_id": fid,
                        "severity": sev,
                        "saved_hours": net_h,
                        "cost_saved": cost_saved,
                        "status": status,
                        "review_status": "AI Draft — Analyst Review Required",
                        "generation_status": "success" if is_mitigated else "tested_only",
                    }
                )

        if new_rows:
            df = pd.concat([df, pd.DataFrame(new_rows)], ignore_index=True)

    if df.empty:
        return DirectorMetrics(0.0, 0, df)

    if "status" not in df.columns:
        df["status"] = "Remediated"

    # Only include successfully generated/remediated reports in financial savings
    if "generation_status" in df.columns:
        valid_df = df[df["generation_status"] != "failed"]
    else:
        valid_df = df

    total_saved = float(valid_df["cost_saved"].sum()) if "cost_saved" in valid_df.columns else 0.0
    report_count = len(df)
    return DirectorMetrics(total_saved, report_count, df)


@_cache_data_decorator(ttl=60)
@retry_db_op()
def get_timeline_data(
    program_name: Optional[str] = None,
    contract_id: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    db_path: Optional[str] = None,
) -> pd.DataFrame:
    """Constructs an enriched DataFrame for timeline analytics excluding failed generations."""
    conn = get_db_connection(db_path)
    try:
        query = (
            "SELECT id, date, program_name, contract_id, finding, severity, saved_hours, cost_saved "
            "FROM reports WHERE 1=1"
        )
        params: List[Any] = []

        if program_name:
            query += " AND program_name = ?"
            params.append(program_name)

        if contract_id:
            query += " AND contract_id = ?"
            params.append(contract_id)

        if start_date:
            query += " AND date >= ?"
            params.append(start_date)

        if end_date:
            query += " AND date <= ?"
            params.append(end_date)

        c = conn.cursor()
        c.execute("PRAGMA table_info(reports)")
        cols = set(r[1] for r in c.fetchall())
        if "generation_status" in cols:
            query += " AND (generation_status IS NULL OR generation_status != 'failed')"

        query += " ORDER BY date ASC"
        df = pd.read_sql_query(query, conn, params=params)

        if not df.empty and "date" in df.columns:
            df = df.copy()
            df["date_parsed"] = pd.to_datetime(df["date"], errors="coerce")
            df["cumulative_findings"] = range(1, len(df) + 1)
            df["cumulative_savings"] = df["cost_saved"].cumsum()
            df["cumulative_hours"] = df["saved_hours"].cumsum()
            df["cumulative_net_hours"] = (
                df["cumulative_hours"]
                - (df["cumulative_findings"] * Config.AI_HOURS_PER_REPORT)
            ).clip(lower=0.0)
            df["cost_savings_delta"] = (
                df["cumulative_net_hours"] * Config.HOURLY_RATE
            ).clip(lower=0.0)

        return df
    except Exception as e:
        logger.error(f"Error fetching timeline data: {e}")
        return pd.DataFrame()
    finally:
        conn.close()
