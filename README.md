# wp-quickcheck

A read-only first look at a WordPress install for the signs I check first when a site might be hacked. It is one Bash script with no dependencies. [WP-CLI](https://wp-cli.org/) is optional and adds checksum and administrator checks.

It never changes, moves or deletes anything. It lists what it finds so you can decide what to read more closely.

## Usage

```bash
./wp-quickcheck.sh /path/to/wordpress        # look back 7 days for changed PHP files
./wp-quickcheck.sh /path/to/wordpress 30     # look back 30 days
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

A match is a lead, not proof. Plugins sometimes use the same functions for good reasons, and premium plugins can't be checked against WordPress.org. A clean result is not a full malware scan either.

## What the findings mean

- [Is my WordPress site hacked?](https://xuro.net/blog/is-my-wordpress-site-hacked/) covers the signs and what to do first.
- [How hackers use PHP RCE to backdoor WordPress](https://xuro.net/blog/how-hackers-use-php-rce-to-backdoor-wordpress-remove-malware/) walks through each place a backdoor hides and how to remove it.

## Author

[Zahid Abbasi](https://xuro.net/about/). I've cleaned more than 500 hacked WordPress sites, and these are the checks I run before anything else.

## License

MIT. See [LICENSE](LICENSE).
