#!/usr/bin/env bash
# wp-backdoor-hunter: a read-only first look at a WordPress install for signs of a hack.
#
# It checks the files and the database. It never changes, moves or deletes
# anything. It only lists what it finds, so you can decide what to look at.
#
# Usage:   ./wp-backdoor-hunter.sh /path/to/wordpress [days]
#   days   how far back to look for changed PHP files and new admins (default 7)
#
# The database checks need the PHP CLI with mysqli. They read the connection
# details from wp-config.php as text and run SELECT queries in a read-only
# transaction. Set WPBH_NO_DB=1 to skip them, or WPBH_NO_WPCLI=1 to skip WP-CLI. If wp-config.php reads its
# details from the environment, set WPBH_DB_NAME, WPBH_DB_USER,
# WPBH_DB_PASSWORD, WPBH_DB_HOST and WPBH_TABLE_PREFIX.
#
# Exit codes: 0 nothing suspicious found, 1 something worth a look, 2 usage error.
#
# Write-up: https://xuro.net/blog/wp-backdoor-hunter-find-wordpress-backdoors-files-database/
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
# Optional. Uses --skip-plugins --skip-themes so plugins and themes do not load.
# WP-CLI still loads wp-config.php and mu-plugins, so if section 5 or 6 found
# something you don't trust, rerun with WPBH_NO_WPCLI=1 to skip this section.
if [ "${WPBH_NO_WPCLI:-0}" = "1" ]; then
  note "Skipped because WPBH_NO_WPCLI=1"
elif command -v wp >/dev/null 2>&1; then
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

section "8. Database"
# Reads wp-config.php as text (it is never run), connects with those details and
# runs SELECT queries only, inside a read-only transaction. Set WPBH_NO_DB=1 to skip.
if [ "${WPBH_NO_DB:-0}" = "1" ]; then
  note "Skipped because WPBH_NO_DB=1"
elif ! command -v php >/dev/null 2>&1; then
  note "PHP CLI not found, so the database checks were skipped"
elif ! php -r 'exit(extension_loaded("mysqli") ? 0 : 1);' 2>/dev/null; then
  note "PHP has no mysqli extension, so the database checks were skipped"
else
  db_out=$(php -d display_errors=stderr -d log_errors=0 -- "$WP" "$DAYS" 2>&1 <<'PHPEOF'
<?php
// Every line printed is "TYPE<TAB>text": W warn, N note, O ok, L list item, H sub-heading.
[$_, $wp, $days] = $argv;
$days = (int)$days;
function out($t, $s) { echo $t, "\t", preg_replace('/[\x00-\x1f\x7f]+/', ' ', $s), "\n"; }
function snip($text, $needle) {
    $p = stripos($text, $needle);
    if ($p === false) return '';
    $s = substr($text, max(0, $p - 25), 90);
    return '"' . trim(preg_replace('/\s+/', ' ', $s)) . '"';
}

$cfg = @file_get_contents("$wp/wp-config.php");
if ($cfg === false && is_file(dirname($wp) . '/wp-config.php')) $cfg = @file_get_contents(dirname($wp) . '/wp-config.php');
if ($cfg === false) { out('N', 'Could not read wp-config.php, so the database checks were skipped'); exit; }
$cfg = preg_replace('~/\*.*?\*/~s', '', $cfg);              // drop block comments
$cfg = preg_replace('~^\s*(//|#).*$~m', '', $cfg);          // drop line comments
function cfg_const($cfg, $name) {
    $env = getenv('WPBH_' . $name);
    if ($env !== false && $env !== '') return $env;
    if (preg_match('~define\s*\(\s*[\'"]' . $name . '[\'"]\s*,\s*([\'"])((?:\\\\.|(?!\1).)*)\1\s*\)~s', $cfg, $m))
        return $m[1] === "'" ? strtr($m[2], ["\\'" => "'", '\\\\' => '\\']) : stripcslashes($m[2]);
    return null;
}
$name = cfg_const($cfg, 'DB_NAME'); $user = cfg_const($cfg, 'DB_USER');
$pass = cfg_const($cfg, 'DB_PASSWORD'); $host = cfg_const($cfg, 'DB_HOST') ?? 'localhost';
$prefix = getenv('WPBH_TABLE_PREFIX') ?: (preg_match('~\$table_prefix\s*=\s*([\'"])([A-Za-z0-9_]*)\1~', $cfg, $m) ? $m[2] : null);
if ($name === null || $user === null || $prefix === null) {
    out('N', 'Could not read the database details from wp-config.php (they may come from environment variables).');
    out('N', 'Set WPBH_DB_NAME, WPBH_DB_USER, WPBH_DB_PASSWORD, WPBH_DB_HOST and WPBH_TABLE_PREFIX to run these checks.');
    exit;
}
if (!preg_match('/^[A-Za-z0-9_]+$/', $prefix)) { out('W', 'The table prefix in wp-config.php has unexpected characters, so the database checks were skipped'); exit; }

$port = null; $sock = null;
if (preg_match('/^(.*):(\d+)$/', $host, $m)) { $host = $m[1]; $port = (int)$m[2]; }
elseif (preg_match('/^(.*):(\/.+)$/', $host, $m)) { $host = $m[1]; $sock = $m[2]; }
mysqli_report(MYSQLI_REPORT_OFF);
$db = @mysqli_connect($host ?: 'localhost', $user, $pass ?? '', $name, $port ?? 3306, $sock);
if (!$db) { out('N', 'Could not connect to the database: ' . mysqli_connect_error()); exit; }
$db->set_charset('utf8mb4');
$ro = $db->query('SET SESSION TRANSACTION READ ONLY') && $db->query('START TRANSACTION READ ONLY');
out('N', "Connected to database $name with table prefix $prefix" . ($ro ? ' (read-only transaction)' : ' (SELECT queries only)'));

function q($db, $sql, $params = []) {
    $st = $db->prepare($sql);
    if (!$st) return null;
    if ($params) $st->bind_param(str_repeat('s', count($params)), ...$params);
    if (!$st->execute()) return null;
    return $st->get_result()->fetch_all(MYSQLI_ASSOC);
}
function like($s) { return '%' . addcslashes(strtolower($s), '%_\\') . '%'; }
function list_rows($rows, $fmt) {
    foreach (array_slice($rows, 0, 20) as $r) out('L', $fmt($r));
    if (count($rows) > 20) out('L', '... and ' . (count($rows) - 20) . ' more');
}
$t = fn($n) => "`$prefix$n`";
if (!q($db, "SELECT 1 FROM {$t('options')} LIMIT 1")) { out('N', "No {$prefix}options table found, so the database checks were skipped"); exit; }

// Patterns that rarely belong in content. A match is a lead to read, not proof.
$strong = ['eval(', 'base64_decode', 'fromcharcode', 'atob(', 'unescape(', 'var _0x', 'gzinflate', 'str_rot13', '<?php', 'document.write(', "createelement('script')", 'createelement("script")'];
$embeds = ['<script', '<iframe'];
$spam   = ['viagra', 'cialis', 'casino', 'payday loan', 'porn', 'replica watches'];

function match_sql($col, $pats) { return '(' . implode(' OR ', array_fill(0, count($pats), "LOWER($col) LIKE ?")) . ')'; }
function first_hit($text, $pats) { foreach ($pats as $p) if (stripos($text, $p) !== false) return $p; return null; }

out('H', 'Posts and pages');
$cols = "ID, post_type, post_status, post_title, post_content";
$where = "post_type NOT IN ('revision')";
$rows = q($db, "SELECT $cols FROM {$t('posts')} WHERE $where AND " . match_sql('post_content', $strong), array_map('like', $strong)) ?? [];
$fmt = function ($r) use (&$pats) { $h = first_hit($r['post_content'], $pats); return "#{$r['ID']} {$r['post_type']}/{$r['post_status']} \"" . mb_strimwidth($r['post_title'], 0, 50, '...') . "\" has $h " . snip($r['post_content'], $h); };
$pats = $strong;
if ($rows) { out('W', 'Posts with code often used in injections (security tutorials can match too):'); list_rows($rows, $fmt); }
else out('O', 'No injection-style code in posts');
$ids = array_column($rows, 'ID');
$rows = array_values(array_filter(q($db, "SELECT $cols FROM {$t('posts')} WHERE $where AND " . match_sql('post_content', $embeds), array_map('like', $embeds)) ?? [], fn($r) => !in_array($r['ID'], $ids)));
$pats = $embeds;
if ($rows) { out('N', 'Posts with <script> or <iframe> (fine for embeds you added, suspicious if not):'); list_rows($rows, $fmt); }
else out('O', 'No <script> or <iframe> in posts');
$rows = q($db, "SELECT $cols FROM {$t('posts')} WHERE $where AND " . match_sql('post_content', $spam), array_map('like', $spam)) ?? [];
$pats = $spam;
if ($rows) { out('W', 'Posts with common spam words (often hidden links injected by a hack):'); list_rows($rows, $fmt); }
else out('O', 'No common spam words in posts');

out('H', 'Options');
$optSkip = "option_name NOT LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_%'";
$rows = q($db, "SELECT option_name, option_value FROM {$t('options')} WHERE $optSkip AND " . match_sql('option_value', $strong), array_map('like', $strong)) ?? [];
$ofmt = function ($r) use (&$pats) { $h = first_hit($r['option_value'], $pats); return "{$r['option_name']} has $h " . snip($r['option_value'], $h); };
$pats = $strong;
if ($rows) { out('W', 'Options with code often used in injections:'); list_rows($rows, $ofmt); }
else out('O', 'No injection-style code in options');
$rows = q($db, "SELECT option_name, option_value FROM {$t('options')} WHERE $optSkip AND " . match_sql('option_value', $embeds), array_map('like', $embeds)) ?? [];
$rows = array_values(array_filter($rows, fn($r) => first_hit($r['option_value'], $strong) === null));
$pats = $embeds;
if ($rows) { out('N', 'Options with <script> or <iframe> (normal for header/footer script plugins, check each one):'); list_rows($rows, $ofmt); }
else out('O', 'No <script> or <iframe> in options');

$urls = [];
foreach (q($db, "SELECT option_name, option_value FROM {$t('options')} WHERE option_name IN ('siteurl','home')") ?? [] as $r) $urls[$r['option_name']] = $r['option_value'];
foreach ($urls as $k => $v) out('N', "$k is $v");
$hosts = array_map(fn($u) => strtolower((string)parse_url($u, PHP_URL_HOST)), $urls);
if (count($hosts) === 2 && $hosts['siteurl'] !== $hosts['home'] && preg_replace('/^www\./', '', $hosts['siteurl']) !== preg_replace('/^www\./', '', $hosts['home']))
    out('W', 'siteurl and home point to different domains, a common redirect hack');
foreach ($urls as $k => $v) if (!preg_match('~^https?://~i', $v)) out('W', "$k is not a normal http(s) address");

$ap = q($db, "SELECT option_value FROM {$t('options')} WHERE option_name = 'active_plugins'");
if ($ap) {
    $list = @unserialize($ap[0]['option_value'], ['allowed_classes' => false]);
    $bad = [];
    if (is_array($list)) foreach ($list as $p) {
        if (!is_string($p) || strpos($p, '..') !== false || !preg_match('/\.php$/', $p)) $bad[] = "$p (unusual entry)";
        elseif (!is_file("$wp/wp-content/plugins/$p")) $bad[] = "$p (not found on disk)";
    }
    if ($bad) { out('W', 'Active plugins in the database that do not match a plugin file:'); list_rows($bad, fn($r) => $r); }
    else out('O', 'Every active plugin in the database has its file on disk');
}

out('H', 'Users');
$capKey = $prefix . 'capabilities';
$admins = q($db, "SELECT u.ID, u.user_login, u.user_email, u.user_registered FROM {$t('users')} u JOIN {$t('usermeta')} m ON m.user_id = u.ID
                  WHERE m.meta_key = ? AND m.meta_value LIKE ? ORDER BY u.user_registered DESC", [$capKey, '%"administrator"%']) ?? [];
if ($admins) { out('N', 'Administrators, read from the database so plugins cannot hide any (check every one):'); list_rows($admins, fn($r) => "{$r['user_login']}  {$r['user_email']}  registered {$r['user_registered']}"); }
$cut = gmdate('Y-m-d H:i:s', time() - $days * 86400);
$new = array_values(array_filter($admins, fn($r) => $r['user_registered'] >= $cut));
if ($new) { out('W', "Administrators registered in the last $days days:"); list_rows($new, fn($r) => "{$r['user_login']}  {$r['user_email']}  registered {$r['user_registered']}"); }
else out('O', "No administrators registered in the last $days days");

$orph = q($db, "SELECT m.user_id FROM {$t('usermeta')} m LEFT JOIN {$t('users')} u ON u.ID = m.user_id WHERE m.meta_key = ? AND u.ID IS NULL", [$capKey]) ?? [];
if ($orph) { out('W', 'Role entries for user IDs that no longer exist (users removed straight from the database):'); list_rows($orph, fn($r) => "user_id {$r['user_id']}"); }
$multi = (bool)q($db, "SELECT 1 FROM {$t('blogs')} LIMIT 1");
$other = q($db, "SELECT m.user_id, m.meta_key, u.user_login FROM {$t('usermeta')} m LEFT JOIN {$t('users')} u ON u.ID = m.user_id
                 WHERE m.meta_key LIKE ? AND m.meta_key <> ? AND m.meta_value LIKE ?", ['%capabilities', $capKey, '%"administrator"%']) ?? [];
if ($other) {
    out($multi ? 'N' : 'W', $multi ? 'Administrator roles on other sites of this multisite:' : 'Administrator roles under another table prefix (left from a prefix change, or written by an attacker who guessed the prefix):');
    list_rows($other, fn($r) => ($r['user_login'] ?? '(missing user)') . "  {$r['meta_key']}  user_id {$r['user_id']}");
}
if (!$orph && !$other) out('O', 'No hidden administrator entries');

out('H', 'Comments');
$pats = array_merge($strong, $embeds);
$rows = q($db, "SELECT comment_ID, comment_approved, comment_content FROM {$t('comments')} WHERE comment_approved = '1' AND " . match_sql('comment_content', $pats), array_map('like', $pats)) ?? [];
if ($rows) { out('N', 'Approved comments with script, iframe or injection-style code:'); list_rows($rows, fn($r) => "comment #{$r['comment_ID']} " . snip($r['comment_content'], first_hit($r['comment_content'], $pats))); }
else out('O', 'No script or injection-style code in approved comments');

if ($ro) $db->query('ROLLBACK');
PHPEOF
)
  while IFS=$'\t' read -r kind text; do
    case "$kind" in
      W) warn "$text" ;;
      N) note "$text" ;;
      O) ok "$text" ;;
      L) printf '        %s\n' "$text" ;;
      H) printf '  %s%s%s\n' "$BLD" "$text" "$RST" ;;
      *) [ -n "$kind$text" ] && note "PHP: $kind $text" ;;
    esac
  done <<< "$db_out"
fi

echo
if [ "$FOUND" -eq 1 ]; then
  printf '%sSomething here is worth a closer look.%s Nothing was changed. The write-up explains what each finding means:\n' "$RED" "$RST"
  echo "https://xuro.net/blog/how-hackers-use-php-rce-to-backdoor-wordpress-remove-malware/"
  exit 1
fi
printf '%sNo obvious signs of a hack.%s This is a quick first look, not a full malware scan.\n' "$GRN" "$RST"
exit 0
