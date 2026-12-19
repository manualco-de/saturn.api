# Deploying Saturn

One VPS with Docker runs everything from `docker-compose.yml`: Caddy, the web build, the API, the worker and PostgreSQL.

## First deploy

1. Copy this `deploy/` folder to the server, for example `/opt/saturn`.
2. Copy `.env.example` to `.env` and fill in every value. Use long random passwords.
3. Start the stack:

   ```
   docker compose up -d
   ```

   Compose runs `migrate`, then `grants`, then starts `api` and `worker`. The `web` container copies the site into a volume and exits.
4. Create the first admin (register the account on the site first):

   ```
   docker compose run --rm api python -m app.auth.cli make-admin you@example.com
   ```

5. Import and enable the checks:

   ```
   docker compose run --rm api python -m app.checks.cli import checklist
   ```

   The `checklist/` folder is not in the image; mount it with `-v ./checklist:/srv/saturn/checklist:ro`. Then enable the checks you want from the admin area.

## Checking the files

`make deploy-validate` (needs Docker) renders the Compose file with `.env.example`. `make check` also tests the Compose file and Caddyfile as text.

## Updating

- API and worker: `docker compose pull migrate api worker && docker compose up -d`.
- Web: `docker compose pull web && docker compose up web`.
