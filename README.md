# wp-backdoor-hunter

A read-only first look at a WordPress site for the signs I check first when it might be hacked. It checks both the files and the database, and it is one Bash script.

It never changes, moves or deletes anything. It lists what it finds so you can decide what to read more closely.

## Install

```bash
curl -fsSLO https://raw.githubusercontent.com/madzahid/wp-backdoor-hunter/main/wp-backdoor-hunter.sh
chmod +x wp-backdoor-hunter.sh
```

Or clone the repo with `git clone https://github.com/madzahid/wp-backdoor-hunter.git`.

**Needs:** Bash with the usual `find` and `grep`.
**Optional:** the PHP CLI with the `mysqli` extension for the database checks (almost every WordPress server has it), and [WP-CLI](https://wp-cli.org/) for checksum checks.

## Usage

```bash
./wp-backdoor-hunter.sh /path/to/wordpress              # look back 7 days for changed PHP files and new admins
./wp-backdoor-hunter.sh /path/to/wordpress 30           # look back 30 days
WPBH_NO_DB=1 ./wp-backdoor-hunter.sh /path/to/wordpress # files only, skip the database
WPBH_NO_WPCLI=1 ./wp-backdoor-hunter.sh /path/to/wordpress # skip WP-CLI
```

Run it as the site's own user, not root. Exit code `0` means nothing suspicious was found, `1` means something is worth a look, and `2` means the path or arguments were wrong, so you can use it in a cron job or a script across many sites.

## What it checks

**Files**

1. PHP files inside `wp-content/uploads`, the most common place for a backdoor.
2. PHP files changed in the last N days, to compare with when you last updated anything.
3. Code patterns common in webshells and droppers, such as `eval(base64_decode(...))` or `system($_POST[...])`.
4. `auto_prepend_file` in `.user.ini`, `php.ini` or `.htaccess`, and `.htaccess` files in uploads that tell the server to run PHP.
5. Must-use plugins and drop-ins, which load on every request and don't show in the normal plugin list.
6. PHP files in the WordPress root that are not part of core, such as `wp-confg.php`.
7. With WP-CLI: core and plugin checksums against WordPress.org, and the list of administrators. WP-CLI runs with `--skip-plugins --skip-themes`, but it still loads `wp-config.php` and mu-plugins. If checks 5 or 6 found something you don't trust, run again with `WPBH_NO_WPCLI=1`.

**Database**

8. Posts and pages with injected code such as `eval(`, `atob(`, `base64_decode` or obfuscated `var _0x` JavaScript, plus `<script>` and `<iframe>` tags and common spam words. Revisions are skipped.
9. Options with the same code, which is where injected widgets and header scripts hide. Transients are skipped.
10. `siteurl` and `home`, and whether they point to different domains.
11. Active plugins listed in the database that have no file on disk.
12. Administrators, read straight from the database so a plugin that hides users from the Users screen can't hide them here, and any registered in the last N days.
13. Leftover role entries: administrator roles under another table prefix, which is what an attacker writes when they guess the default `wp_` prefix, and role entries for users deleted straight from the database.
14. Approved comments with scripts, iframes or injected code.

A match is a lead, not proof. Plugins sometimes use the same functions for good reasons, security tutorials quote the same code, and premium plugins can't be checked against WordPress.org. A clean result is not a full malware scan either.

## Example output

```
== 8. Database ==
  --  Connected to database wp_example with table prefix xq7_ (read-only transaction)
  Posts and pages
  !!  Posts with code often used in injections (security tutorials can match too):
        #4 page/publish "About us" has eval( "Our team <script>eval(atob("ZG9j"))</script>"
  Options
  !!  Options with code often used in injections:
        widget_text has unescape( "=['\x68'];document.write(unescape(x))</script>";}}"
  --  siteurl is https://example.com
  --  home is https://evil-redirect.example
  !!  siteurl and home point to different domains, a common redirect hack
  !!  Active plugins in the database that do not match a plugin file:
        wp-cache-fix/index.php (not found on disk)
  Users
  !!  Administrators registered in the last 7 days:
        wp_support  attacker@example.net  registered 2026-12-13 06:38:25
  !!  Administrator roles under another table prefix (left from a prefix change, or written by an attacker who guessed the prefix):
        editor1  wp_capabilities  user_id 2
```

`!!` is worth a look, `--` is information to check, and `ok` means that check found nothing.

## How the database checks stay read-only

The script reads the database name, user, password, host and table prefix from `wp-config.php` as plain text. It looks in the WordPress folder and one folder above, like WordPress does. It never runs `wp-config.php` or loads WordPress, so malicious code in the site can't run. It then connects with PHP's mysqli, starts a read-only transaction and runs only `SELECT` queries. The password is never printed.

If `wp-config.php` reads its details from environment variables, set `WPBH_DB_NAME`, `WPBH_DB_USER`, `WPBH_DB_PASSWORD`, `WPBH_DB_HOST` and `WPBH_TABLE_PREFIX` before running it.

## What the findings mean

- [wp-backdoor-hunter: find WordPress backdoors in files and the database](https://xuro.net/blog/wp-backdoor-hunter-find-wordpress-backdoors-files-database/) explains every check and what to do with each finding.
- [Is my WordPress site hacked?](https://xuro.net/blog/is-my-wordpress-site-hacked/) covers the signs and what to do first.
- [How hackers use PHP RCE to backdoor WordPress](https://xuro.net/blog/how-hackers-use-php-rce-to-backdoor-wordpress-remove-malware/) walks through each place a backdoor hides and how to remove it.

## Author

[Zahid Abbasi](https://xuro.net/about/). I've cleaned more than 500 hacked WordPress sites, and these are the checks I run before anything else.

## License

MIT. See [LICENSE](LICENSE).
