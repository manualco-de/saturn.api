-- Run after every migration, as the role that owns the tables (saturn_migrator).
-- Safe to run repeatedly: it resets the privileges of both service roles first.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM saturn_api, saturn_worker;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM saturn_api, saturn_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO saturn_api;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO saturn_api;

GRANT SELECT ON checks, targets TO saturn_worker;
GRANT SELECT, UPDATE ON scans, scan_jobs TO saturn_worker;
GRANT INSERT ON findings TO saturn_worker;
