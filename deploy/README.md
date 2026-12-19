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

## Backups

The `backup` service dumps the database every day at `BACKUP_HOUR` (UTC), encrypts the dump with `age` and uploads it with `rclone`. Copies older than `BACKUP_RETENTION_DAYS` are deleted from the remote. The dump is piped straight into `age`, so no plain copy is written to disk. Generate the key pair on your own machine with `age-keygen` and put only the public key in `BACKUP_AGE_RECIPIENT`.

Run one backup now: `docker compose exec backup backup.sh`.

### Restore

A restore must be tested before launch. Do it with a throwaway database.

1. List and download a backup (use the `RCLONE_CONFIG_OFFSITE_*` values from `.env`, or your own rclone config):

   ```
   rclone ls "$BACKUP_REMOTE"
   rclone copy "$BACKUP_REMOTE/saturn-20260101T030000Z.dump.age" .
   ```

2. Decrypt with the private key:

   ```
   age --decrypt --identity key.txt --output saturn.dump saturn-20260101T030000Z.dump.age
   ```

3. Restore into an empty database:

   ```
   createdb -h localhost -U postgres saturn_restore
   pg_restore --no-owner --dbname saturn_restore -h localhost -U postgres saturn.dump
   ```

4. Delete `saturn.dump` afterwards; it is unencrypted.

## Checking the files

`make deploy-validate` (needs Docker) renders the Compose file with `.env.example`. `make check` also tests the Compose file and Caddyfile as text.

## Updating

- API and worker: `docker compose pull migrate api worker && docker compose up -d`.
- Web: `docker compose pull web && docker compose up web`.
