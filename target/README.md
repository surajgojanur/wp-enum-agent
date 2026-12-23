# Test Target — Intentionally Vulnerable WordPress

A throwaway, **self-hosted** WordPress instance used only to test the enumeration
tool. It is never exposed to the internet and is only ever run locally. This is
the "intentionally vulnerable / self-hosted" environment the assignment requires.

## What it is
- Official `wordpress:latest` + `mariadb:10.11` via Docker Compose.
- Served at **http://localhost:8899**.
- Seeded deterministically so the demo behaves identically on every run.

## Seeded users
| ID | Login        | Role          | Password     |
|----|--------------|---------------|--------------|
| 1  | `admin`      | administrator | `admin123`   |
| 2  | `editor_jane`| editor        | `Summer2024!`|
| 3  | `author_mike`| author        | `qwerty`     |

The admin password is **deliberately weak and chosen by us** — the brute-force
step is therefore an honest, controlled demo against our own box, not a real attack.
Each user authors one published post (modern WordPress only reveals a user on the
REST API if they have a published post), and pretty permalinks are enabled so the
author-archive redirect leaks the login slug.

## Run it
```bash
docker compose up -d db wordpress          # start (first run pulls images)
# wait until http://localhost:8899/wp-login.php responds, then seed:
docker compose run --rm -T --entrypoint sh wpcli < seed.sh
```
Reset to a clean state: `docker compose down -v && docker compose up -d db wordpress`
then re-run the seed.

> Podman note: this host runs Docker-compatible Podman. The compose plugin needs
> the user socket: `systemctl --user start podman.socket`. The seed is piped via
> stdin (not bind-mounted) to avoid SELinux label issues.

## Confirmed enumeration vectors (verified live)
1. **REST API** — `GET /wp-json/wp/v2/users` returns all three users without auth.
   The `slug` field **is the login username** (`admin`, `editor_jane`, `author_mike`).
2. **Author-archive routing** — `/?author=1|2|3` → `301` to `/author/<slug>/`,
   leaking the same login names. Works even if the REST API is disabled.
3. **Login oracle** — `wp-login.php` returns a different error for an unknown user
   ("not registered") vs. a valid user with a wrong password ("the password you
   entered for the username **admin** is incorrect"), confirming valid usernames.

These three give the agent a natural chain: **enumerate → confirm → brute-force the
weak `admin` password**.
