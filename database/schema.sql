-- ============================================================================
-- ModernScanWeb v1.4.0 - Skema Basis Data Lokal (SQLite3)
-- Hanya menyimpan riwayat pemindaian & daftar temuan (tanpa sistem login/akun)
-- ============================================================================

CREATE TABLE IF NOT EXISTS scan_jobs (
    id VARCHAR(36) PRIMARY KEY,
    target VARCHAR(255) NOT NULL,
    mode VARCHAR(20) NOT NULL DEFAULT 'fast',
    builtin_only BOOLEAN NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'queued',
    return_code INTEGER NULL,
    total_findings INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    raw_output TEXT DEFAULT '',
    incomplete_modules TEXT DEFAULT '',
    error_output TEXT DEFAULT '',
    report_json_path VARCHAR(255) NULL,
    report_html_path VARCHAR(255) NULL,
    started_at DATETIME NULL,
    finished_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id VARCHAR(36) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    module VARCHAR(120) NOT NULL,
    detail TEXT NOT NULL,
    recommendation TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX IF NOT EXISTS idx_scan_findings_job ON scan_findings(job_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_severity ON scan_findings(severity);
