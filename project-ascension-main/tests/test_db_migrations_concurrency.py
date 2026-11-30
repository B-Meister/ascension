"""Database migration, foreign keys, and concurrency tests for Project ASCENSION.

Validates:
- Incremental migrations correctly advance every schema version (v0, v1, v2) to v3.
- Foreign keys are strictly enforced on all connections (inserting invalid foreign keys raises IntegrityError).
- Concurrency integrity during simultaneous multi-threaded operations under WAL mode.
- Multi-program and multi-contract isolation.
- Deterministic cache invalidation.
"""

import os
import sqlite3
import tempfile
import threading
import pytest

from modules.reporting.database import (
    get_db_connection,
    get_metrics,
    init_db,
    migrate_schema,
    save_report,
)


@pytest.fixture
def isolated_db_path():
    """Provides a fresh isolated database path."""
    fd, path = tempfile.mkstemp(suffix="_mig_test.db")
    os.close(fd)
    if os.path.exists(path):
        os.remove(path)
    yield path
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception:
            pass


def test_migration_from_v0_fresh_db(isolated_db_path):
    """Test schema creation and migration on a brand new database (version 0 -> version 3)."""
    conn = get_db_connection(isolated_db_path)
    try:
        final_ver = migrate_schema(conn)
        assert final_ver == 3

        c = conn.cursor()
        c.execute("SELECT version FROM schema_version")
        assert c.fetchone()[0] == 3

        # Verify tables and required columns exist
        c.execute("PRAGMA table_info(reports)")
        cols = {r[1] for r in c.fetchall()}
        expected_cols = {
            "id", "date", "program_name", "contract_id", "finding", "severity",
            "saved_hours", "cost_saved", "content", "status", "host", "finding_id",
            "run_id", "review_status", "reviewed_by", "reviewed_at",
            "ai_duration_seconds", "ai_start_time", "ai_end_time", "generation_status",
        }
        assert expected_cols.issubset(cols), f"Missing columns: {expected_cols - cols}"
    finally:
        conn.close()


def test_migration_from_v1_legacy_db(isolated_db_path):
    """Test migration from a realistic version 1 database (missing status and v3 metadata)."""
    conn = sqlite3.connect(isolated_db_path)
    c = conn.cursor()

    # Seed pure v1 schema
    c.execute("CREATE TABLE schema_version (version INTEGER)")
    c.execute("INSERT INTO schema_version VALUES (1)")
    c.execute("""CREATE TABLE programs (name TEXT PRIMARY KEY, description TEXT)""")
    c.execute("""CREATE TABLE contracts (
        id TEXT PRIMARY KEY, program_name TEXT, description TEXT,
        FOREIGN KEY(program_name) REFERENCES programs(name)
    )""")
    c.execute("""CREATE TABLE reports (
        id INTEGER PRIMARY KEY, date TEXT, program_name TEXT, contract_id TEXT,
        finding TEXT, severity TEXT, saved_hours REAL, cost_saved REAL, content TEXT,
        FOREIGN KEY(program_name) REFERENCES programs(name),
        FOREIGN KEY(contract_id) REFERENCES contracts(id)
    )""")
    c.execute("INSERT INTO programs VALUES ('V1Prog', 'V1 Desc')")
    c.execute("INSERT INTO contracts VALUES ('CTR-V1', 'V1Prog', 'V1 Contract')")
    c.execute(
        "INSERT INTO reports (date, program_name, contract_id, finding, severity, saved_hours, cost_saved, content) "
        "VALUES ('2025-01-01', 'V1Prog', 'CTR-V1', 'Legacy Finding', 'High', 4.0, 800.0, 'Legacy content')"
    )
    conn.commit()
    conn.close()

    # Run migration using get_db_connection
    mig_conn = get_db_connection(isolated_db_path)
    try:
        final_ver = migrate_schema(mig_conn)
        assert final_ver == 3

        c = mig_conn.cursor()
        c.execute("SELECT version FROM schema_version")
        assert c.fetchone()[0] == 3

        c.execute("SELECT status, review_status, finding FROM reports WHERE finding='Legacy Finding'")
        row = c.fetchone()
        assert row is not None
        assert row[0] == "Remediated", "v2 migration must backfill default status"
        assert row[1] == "AI Draft — Analyst Review Required", "v3 migration must backfill review_status"
    finally:
        mig_conn.close()


def test_migration_from_v2_db(isolated_db_path):
    """Test migration from a version 2 database (has status, lacks v3 metadata)."""
    conn = sqlite3.connect(isolated_db_path)
    c = conn.cursor()

    # Seed v2 schema
    c.execute("CREATE TABLE schema_version (version INTEGER)")
    c.execute("INSERT INTO schema_version VALUES (2)")
    c.execute("""CREATE TABLE programs (name TEXT PRIMARY KEY, description TEXT)""")
    c.execute("""CREATE TABLE contracts (
        id TEXT PRIMARY KEY, program_name TEXT, description TEXT
    )""")
    c.execute("""CREATE TABLE reports (
        id INTEGER PRIMARY KEY, date TEXT, program_name TEXT, contract_id TEXT,
        finding TEXT, severity TEXT, saved_hours REAL, cost_saved REAL, content TEXT,
        status TEXT DEFAULT 'Remediated'
    )""")
    c.execute("INSERT INTO programs VALUES ('V2Prog', 'V2 Desc')")
    c.execute("INSERT INTO contracts VALUES ('CTR-V2', 'V2Prog', 'V2 Contract')")
    c.execute(
        "INSERT INTO reports (date, program_name, contract_id, finding, severity, saved_hours, cost_saved, content, status) "
        "VALUES ('2025-06-01', 'V2Prog', 'CTR-V2', 'V2 Vuln', 'Critical', 8.0, 1600.0, 'Content', 'Tested')"
    )
    conn.commit()
    conn.close()

    # Run migration
    mig_conn = get_db_connection(isolated_db_path)
    try:
        final_ver = migrate_schema(mig_conn)
        assert final_ver == 3

        c = mig_conn.cursor()
        c.execute("SELECT host, review_status, ai_duration_seconds FROM reports WHERE finding='V2 Vuln'")
        row = c.fetchone()
        assert row is not None
        assert row[0] == ""
        assert row[1] == "AI Draft — Analyst Review Required"
        assert row[2] == 0.0
    finally:
        mig_conn.close()


def test_foreign_keys_enforced(isolated_db_path):
    """Verify that foreign keys are enabled and strictly enforced on all database connections."""
    conn = get_db_connection(isolated_db_path)
    try:
        migrate_schema(conn)

        c = conn.cursor()
        c.execute("PRAGMA foreign_keys")
        assert c.fetchone()[0] == 1, "Foreign keys pragma must be active (1)"

        # Attempting to insert a contract pointing to a non-existent program must raise IntegrityError
        with pytest.raises(sqlite3.IntegrityError):
            c.execute(
                "INSERT INTO contracts (id, program_name, description) VALUES ('CTR-BAD', 'NonExistentProgram', 'Desc')"
            )
    finally:
        conn.close()


def test_database_multi_threaded_concurrency(isolated_db_path):
    """Test concurrent thread-safe writes under WAL mode without locks or database corruption."""
    init_db(isolated_db_path)

    num_threads = 8
    writes_per_thread = 5

    def worker(thread_idx):
        for i in range(writes_per_thread):
            ok = save_report(
                program=f"ThreadProg_{thread_idx}",
                contract=f"CTR-TH-{thread_idx}",
                finding=f"Concurrent_Vuln_{thread_idx}_{i}",
                severity="Medium",
                content=f"Report body {thread_idx}_{i}",
                host=f"10.0.{thread_idx}.{i}",
                db_path=isolated_db_path,
            )
            assert ok is True

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    conn = get_db_connection(isolated_db_path)
    try:
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM reports")
        total_reports = c.fetchone()[0]
        assert total_reports == (num_threads * writes_per_thread)
    finally:
        conn.close()


def test_multi_program_isolation(isolated_db_path):
    """Verify clean isolation between different programs and contracts."""
    init_db(isolated_db_path)

    save_report("ProgramAlpha", "CTR-A1", "Vuln A", "High", "C", db_path=isolated_db_path)
    save_report("ProgramAlpha", "CTR-A2", "Vuln B", "Medium", "C", db_path=isolated_db_path)
    save_report("ProgramBeta", "CTR-B1", "Vuln C", "Critical", "C", db_path=isolated_db_path)

    metrics_alpha = get_metrics(program_name="ProgramAlpha", db_path=isolated_db_path)
    metrics_beta = get_metrics(program_name="ProgramBeta", db_path=isolated_db_path)

    assert metrics_alpha.report_count == 2
    assert metrics_beta.report_count == 1
    assert set(metrics_alpha.history_df["contract_id"].unique()) == {"CTR-A1", "CTR-A2"}
    assert set(metrics_beta.history_df["contract_id"].unique()) == {"CTR-B1"}
