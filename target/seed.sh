#!/bin/sh
# Seeds the throwaway WordPress instance so the enumeration demo is deterministic.
# Safe to re-run: every step tolerates "already exists".
set -e

URL="http://localhost:8899"
TITLE="Astra Demo Blog"

# Wait until wp-config.php exists and the DB is reachable.
i=0
until wp core is-installed >/dev/null 2>&1 || wp db check >/dev/null 2>&1; do
  i=$((i+1)); [ "$i" -gt 60 ] && { echo "DB/WP not ready, giving up"; exit 1; }
  sleep 2
done

# 1) Core install with a deliberately WEAK admin password (our own box, honest demo).
if ! wp core is-installed >/dev/null 2>&1; then
  wp core install \
    --url="$URL" \
    --title="$TITLE" \
    --admin_user="admin" \
    --admin_password="admin123" \
    --admin_email="admin@astra-demo.local" \
    --skip-email
fi

# 2) Pretty permalinks so author-archive routing (?author=1 -> /author/<slug>/) leaks the login slug.
wp rewrite structure '/%postname%/' --hard >/dev/null 2>&1 || true

# 3) A few extra users (varied roles).
wp user create editor_jane  jane@astra-demo.local  --role=editor --user_pass="Summer2024!"  2>/dev/null || true
wp user create author_mike  mike@astra-demo.local  --role=author --user_pass="qwerty"        2>/dev/null || true

# 4) One PUBLISHED post per user. Modern WP only reveals a user on /wp-json/wp/v2/users
#    if they have authored a published post, so this is what makes the leak reproducible.
for U in admin editor_jane author_mike; do
  ID=$(wp user get "$U" --field=ID)
  wp post create --post_title="Hello from $U" --post_content="Demo post by $U." \
    --post_status=publish --post_author="$ID" >/dev/null 2>&1 || true
done

echo "---- SEED COMPLETE ----"
wp user list --fields=ID,user_login,display_name,roles
