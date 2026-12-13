# wp-backdoor-hunter

A read-only first look at a WordPress install for the signs I check first when a site might be hacked. It checks both the files and the database. It is one Bash script. The database checks need the PHP CLI with mysqli, which almost every WordPress server already has. [WP-CLI](https://wp-cli.org/) is optional and adds checksum checks.

It never changes, moves or deletes anything. It lists what it finds so you can decide what to read more closely.

## Usage

```bash
./wp-backdoor-hunter.sh /path/to/wordpress        # look back 7 days for changed PHP files and new admins
./wp-backdoor-hunter.sh /path/to/wordpress 30     # look back 30 days
WPBH_NO_DB=1 ./wp-backdoor-hunter.sh /path/to/wordpress   # files only, skip the database
```

Run it as the site's own user, not root. Exit code `0` means nothing suspicious was found, `1` means something is worth a look, and `2` means the path or arguments were wrong.

## What it checks

1. PHP files inside `wp-content/uploads`, the most common place for a backdoor.
2. PHP files changed in the last N days, to compare with when you last updated anything.
3. Code patterns common in webshells and droppers, such as `eval(base64_decode(...))` or `system($_POST[...])`.
4. `auto_prepend_file` in `.user.ini`, `php.ini` or `.htaccess`, and `.htaccess` files in uploads that tell the server to run PHP.
5. Must-use plugins and drop-ins, which load on every request and don't show in the normal plugin list.
6. PHP files in the WordPress root that are not part of core, such as `wp-confg.php`.
7. With WP-CLI: core and plugin checksums against WordPress.org, and the list of administrators.
8. The database:
   - posts and pages with injected code such as `eval(`, `atob(`, `base64_decode` or obfuscated `var _0x` JavaScript, plus `<script>` and `<iframe>` tags and common spam words
   - options with the same code, which is where injected widgets and header scripts hide (transients are skipped)
   - `siteurl` and `home`, and whether they point to different domains
   - active plugins listed in the database that have no file on disk
   - administrators, and any registered in the last N days
   - hidden administrators: role entries under another table prefix, or for user IDs that don't exist
   - approved comments with scripts or iframes

## How the database checks stay read-only

The script reads the database name, user, password, host and table prefix from `wp-config.php` as plain text. It never runs `wp-config.php` or loads WordPress, so malicious code in the site can't run. It then connects with PHP's mysqli, starts a read-only transaction and runs only `SELECT` queries. The password is never printed.

If `wp-config.php` reads its details from environment variables, set `WPBH_DB_NAME`, `WPBH_DB_USER`, `WPBH_DB_PASSWORD`, `WPBH_DB_HOST` and `WPBH_TABLE_PREFIX` before running it.

A match is a lead, not proof. Plugins sometimes use the same functions for good reasons, and premium plugins can't be checked against WordPress.org. A clean result is not a full malware scan either.

## What the findings mean

- [Is my WordPress site hacked?](https://xuro.net/blog/is-my-wordpress-site-hacked/) covers the signs and what to do first.
- [How hackers use PHP RCE to backdoor WordPress](https://xuro.net/blog/how-hackers-use-php-rce-to-backdoor-wordpress-remove-malware/) walks through each place a backdoor hides and how to remove it.

## Author

[Zahid Abbasi](https://xuro.net/about/). I've cleaned more than 500 hacked WordPress sites, and these are the checks I run before anything else.

## License

MIT. See [LICENSE](LICENSE).
