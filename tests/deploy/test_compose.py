import re
from pathlib import Path
from typing import Any

import yaml

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
COMPOSE: dict[str, Any] = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())
CADDYFILE = (DEPLOY / "Caddyfile").read_text()
ENV_EXAMPLE = (DEPLOY / ".env.example").read_text()
SERVICES: dict[str, Any] = COMPOSE["services"]


def test_worker_is_only_on_the_db_and_egress_networks() -> None:
    assert set(SERVICES["worker"]["networks"]) == {"db", "egress"}


def test_db_network_is_internal() -> None:
    assert COMPOSE["networks"]["db"]["internal"] is True


def test_postgres_publishes_no_port() -> None:
    assert "ports" not in SERVICES["postgres"]


def test_worker_has_resource_limits_and_single_concurrency() -> None:
    worker = SERVICES["worker"]
    assert worker["cpus"]
    assert worker["mem_limit"]
    assert worker["environment"]["WORKER_CONCURRENCY"] == "1"


def _completed_dependencies(service: str) -> dict[str, str]:
    depends_on = SERVICES[service]["depends_on"]
    return {name: dep["condition"] for name, dep in depends_on.items()}


def test_api_and_worker_start_after_grants_completes() -> None:
    for service in ("api", "worker"):
        assert _completed_dependencies(service)["grants"] == "service_completed_successfully"


def test_grants_start_after_migrate_completes() -> None:
    assert _completed_dependencies("grants")["migrate"] == "service_completed_successfully"


def test_each_service_connects_with_its_own_role() -> None:
    expected = {"api": "saturn_api", "worker": "saturn_worker", "migrate": "saturn_migrator"}
    for service, role in expected.items():
        url = SERVICES[service]["environment"]["DATABASE_URL"]
        assert f"://{role}:" in url


def test_caddy_proxies_api_and_falls_back_to_the_single_page_app() -> None:
    assert re.search(r"handle /api/\*\s*\{\s*reverse_proxy api:8000", CADDYFILE)
    assert "root * /srv/web" in CADDYFILE
    assert "try_files {path} /index.html" in CADDYFILE


def test_caddy_sets_security_headers_and_removes_server() -> None:
    for header in (
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "X-Frame-Options",
        "Permissions-Policy",
    ):
        assert header in CADDYFILE
    assert "default-src 'self'" in CADDYFILE
    assert "frame-ancestors 'none'" in CADDYFILE
    assert re.search(r"^\s*-Server\s*$", CADDYFILE, flags=re.MULTILINE)


def test_env_example_lists_every_variable_the_compose_file_requires() -> None:
    compose_text = (DEPLOY / "docker-compose.yml").read_text()
    used = set(re.findall(r"\$\{([A-Z_]+)[:}-]", compose_text))
    listed = set(re.findall(r"^([A-Z_]+)=", ENV_EXAMPLE, flags=re.MULTILINE))
    assert used <= listed


def test_env_example_holds_only_placeholders() -> None:
    for name, value in re.findall(r"^([A-Z_]+)=(.*)$", ENV_EXAMPLE, flags=re.MULTILINE):
        if name.endswith(("PASSWORD", "SECRET_KEY")):
            assert value.startswith("replace-"), name


def test_backup_is_on_the_db_and_egress_networks() -> None:
    assert set(SERVICES["backup"]["networks"]) == {"db", "egress"}


def test_backup_variables_are_listed_in_env_example() -> None:
    listed = set(re.findall(r"^([A-Z_]+)=", ENV_EXAMPLE, flags=re.MULTILINE))
    settings = set(SERVICES["backup"]["environment"])
    required = {"BACKUP_AGE_RECIPIENT", "BACKUP_REMOTE", "BACKUP_RETENTION_DAYS", "BACKUP_HOUR"}
    assert required <= settings
    assert {name for name in settings if name.startswith(("BACKUP_", "RCLONE_CONFIG_"))} <= listed


def test_backup_script_encrypts_the_dump_in_a_pipe_and_prunes_old_copies() -> None:
    script = (DEPLOY / "backup" / "backup.sh").read_text()
    assert re.search(r"pg_dump [^|]*\\\n\s*\| age .*\\\n\s*\| rclone rcat", script)
    assert "rclone delete" in script
    assert "--min-age" in script


def test_every_deploy_script_starts_with_strict_mode() -> None:
    scripts = list(DEPLOY.rglob("*.sh"))
    assert scripts
    for script in scripts:
        lines = script.read_text().splitlines()
        assert lines[0].startswith("#!"), script
        assert lines[1] == "set -euo pipefail", script
