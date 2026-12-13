#!/usr/bin/env bash
# wp-quickcheck: a read-only first look at a WordPress install for signs of a hack.
#
# It never changes, moves or deletes anything. It only lists what it finds,
# so you can decide what to look at more closely.
#
# Usage:   ./wp-quickcheck.sh /path/to/wordpress [days]
#   days   how far back to look for changed PHP files (default 7)
#
# Exit codes: 0 nothing suspicious found, 1 something worth a look, 2 usage error.
#
# Write-up: https://xuro.net/blog/is-my-wordpress-site-hacked/
# Author:   Zahid Abbasi (https://xuro.net/about/)
# License:  MIT (see LICENSE)

set -u

WP="${1:-}"
DAYS="${2:-7}"

if [ -z "$WP" ]; then
  echo "Usage: $0 /path/to/wordpress [days]" >&2
  exit 2
fi
if [ ! -f "$WP/wp-load.php" ]; then
  echo "No wp-load.php in $WP. Is this a WordPress root?" >&2
  exit 2
fi
case "$DAYS" in ''|*[!0-9]*) echo "days must be a whole number" >&2; exit 2;; esac

WP="${WP%/}"
FOUND=0

if [ -t 1 ]; then RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; BLD=$'\e[1m'; RST=$'\e[0m'
else RED=''; GRN=''; YEL=''; BLD=''; RST=''; fi

section() { printf '\n%s== %s ==%s\n' "$BLD" "$1" "$RST"; }
ok()      { printf '%s  ok%s  %s\n' "$GRN" "$RST" "$1"; }
warn()    { printf '%s  !!%s  %s\n' "$RED" "$RST" "$1"; FOUND=1; }
note()    { printf '%s  --%s  %s\n' "$YEL" "$RST" "$1"; }

# Print up to 20 lines of a list, then a count of the rest.
show() {
  local list="$1" n
  n=$(printf '%s\n' "$list" | grep -c .)
  printf '%s\n' "$list" | grep . | head -20 | sed 's/^/        /'
  [ "$n" -gt 20 ] && echo "        ... and $((n - 20)) more"
}

UPLOADS="$WP/wp-content/uploads"

section "1. PHP files inside wp-content/uploads"
# Uploads should hold media, not code. Any PHP here is the most common backdoor spot.
if [ -d "$UPLOADS" ]; then
  hits=$(find "$UPLOADS" -type f \( -iname '*.php' -o -iname '*.php[0-9]' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.php.*' \) 2>/dev/null)
  if [ -n "$hits" ]; then warn "PHP files found in uploads:"; show "$hits"
  else ok "No PHP files in uploads"; fi
else
  note "No uploads folder at $UPLOADS"
fi

section "2. PHP files changed in the last $DAYS days"
# Compare these dates with when you last updated anything yourself.
hits=$(find "$WP" -type f -name '*.php' -mtime "-$DAYS" \
  -not -path '*/wp-content/cache/*' -not -path '*/wp-content/upgrade/*' 2>/dev/null)
if [ -n "$hits" ]; then note "Changed PHP files (fine after an update, suspicious if you changed nothing):"; show "$hits"
else ok "No PHP files changed in the last $DAYS days"; fi

section "3. Code patterns common in webshells and droppers"
# Plugins rarely need these combinations. A match is a lead to read, not proof.
PATTERN='eval[[:space:]]*\([[:space:]]*(base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode|\$_(POST|GET|REQUEST|COOKIE))|assert[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)|preg_replace[[:space:]]*\([[:space:]]*["'"'"'][^"'"'"']*/e["'"'"']|create_function[[:space:]]*\(.*\$_(POST|GET|REQUEST)|(system|passthru|shell_exec|exec|popen|proc_open)[[:space:]]*\([[:space:]]*\$_(POST|GET|REQUEST|COOKIE)'
hits=$(grep -rlE --include='*.php' --include='*.phtml' --include='*.inc' "$PATTERN" "$WP" 2>/dev/null | grep -v '/wp-content/cache/')
if [ -n "$hits" ]; then warn "Files with webshell-style code:"; show "$hits"
else ok "No webshell-style patterns found"; fi

section "4. auto_prepend_file and handler tricks"
# These make PHP run a file on every request, or run PHP inside image folders.
hits=$(grep -rlE --include='.user.ini' --include='php.ini' --include='.htaccess' \
  'auto_prepend_file|auto_append_file' "$WP" 2>/dev/null)
if [ -n "$hits" ]; then warn "auto_prepend_file or auto_append_file is set in:"; show "$hits"
else ok "No auto_prepend_file or auto_append_file"; fi
if [ -d "$UPLOADS" ]; then
  hits=$(grep -rlE --include='.htaccess' 'AddHandler|SetHandler|AddType[[:space:]].*php' "$UPLOADS" 2>/dev/null)
  if [ -n "$hits" ]; then warn ".htaccess in uploads tells the server to run PHP:"; show "$hits"
  else ok "No PHP handlers in uploads .htaccess files"; fi
fi

section "5. Must-use plugins and drop-ins"
# mu-plugins load on every request and do not appear in the normal plugin list.
MU="$WP/wp-content/mu-plugins"
if [ -d "$MU" ] && [ -n "$(ls -A "$MU" 2>/dev/null)" ]; then
  note "mu-plugins present (check each one is something you or your host installed):"; show "$(ls -A "$MU")"
else ok "No mu-plugins"; fi
for f in db.php object-cache.php advanced-cache.php sunrise.php; do
  [ -f "$WP/wp-content/$f" ] && note "Drop-in wp-content/$f exists (normal for caching plugins, check it matches one you use)"
done

section "6. Unexpected PHP files in the WordPress root"
# Core ships a fixed set of root files. Names like wp-confg.php or random strings are classic.
CORE='index.php wp-activate.php wp-blog-header.php wp-comments-post.php wp-config.php wp-config-sample.php wp-cron.php wp-links-opml.php wp-load.php wp-login.php wp-mail.php wp-settings.php wp-signup.php wp-trackback.php xmlrpc.php'
extra=""
for f in "$WP"/*.php; do
  [ -e "$f" ] || continue
  b=$(basename "$f")
  case " $CORE " in *" $b "*) ;; *) extra="$extra$b"$'\n';; esac
done
if [ -n "$extra" ]; then warn "PHP files in the root that are not part of WordPress core:"; show "$extra"
else ok "Only core PHP files in the root"; fi

section "7. WP-CLI checks"
# Optional. Uses --skip-plugins --skip-themes so a malicious plugin cannot interfere.
if command -v wp >/dev/null 2>&1; then
  WPC=(wp --path="$WP" --skip-plugins --skip-themes)
  [ "$(id -u)" -eq 0 ] && WPC+=(--allow-root) && note "Running WP-CLI as root. Running as the site's own user is safer."
  if out=$("${WPC[@]}" core verify-checksums 2>&1); then ok "Core files match WordPress.org checksums"
  else warn "Core checksum problems:"; show "$(printf '%s\n' "$out" | grep -E 'Warning|Error' )"; fi
  if out=$("${WPC[@]}" plugin verify-checksums --all 2>&1); then ok "Plugin files match WordPress.org checksums"
  else note "Plugin checksum differences (premium plugins cannot be checked and show here too):"; show "$(printf '%s\n' "$out" | grep -E 'Warning|Error')"; fi
  admins=$("${WPC[@]}" user list --role=administrator --fields=user_login,user_email,user_registered --format=csv 2>/dev/null | tail -n +2)
  if [ -n "$admins" ]; then note "Administrators (check every one is someone you know):"; show "$admins"; fi
else
  note "WP-CLI not found, so core checksums and the administrator list were skipped"
fi

echo
if [ "$FOUND" -eq 1 ]; then
  printf '%sSomething here is worth a closer look.%s Nothing was changed. The write-up explains what each finding means:\n' "$RED" "$RST"
  echo "https://xuro.net/blog/how-hackers-use-php-rce-to-backdoor-wordpress-remove-malware/"
  exit 1
fi
printf '%sNo obvious signs of a hack.%s This is a quick first look, not a full malware scan.\n' "$GRN" "$RST"
exit 0
