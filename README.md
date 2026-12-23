# WordPress Guard for Traefik

Every WordPress site gets a steady stream of requests that no visitor made. They are bots that try passwords on `wp-login.php`, call `xmlrpc.php`, and look for a forgotten `.env` file or a copy of `wp-config.php`. Each request starts PHP and often the database. This plugin answers them in Traefik, before WordPress wakes up.

It needs no database, no account and no plugin inside WordPress, and it uses only the Go standard library. Every change is tested on a real WordPress behind Traefik 3.8 and 2.11.

## What it stops

| Request | Setting |
|---|---|
| `xmlrpc.php`, in any folder and any spelling of the path | `blockXmlrpc` |
| PHP files inside `wp-content/uploads`, where only media belongs | `blockUploadsPhp` |
| `.env`, `.git`, `.htaccess` and every other hidden file except `.well-known`, copies of `wp-config.php`, `debug.log`, and database dumps such as `backup.sql.gz` | `blockPrivateFiles` |
| `?author=1` and `/wp-json/wp/v2/users` for visitors who are not signed in, which give away usernames | `blockUserLists` |
| More than 10 failed sign-ins from one address in 10 minutes | `loginAttempts`, `loginWindow` |

A right password is never counted. WordPress says itself whether the sign-in worked, so an office where thirty people sign in from one address does not lock itself out. A visitor who is stopped sees how long to wait, in English or Arabic.

## Set it up

In the static configuration:

```yaml
experimental:
  plugins:
    wordpress:
      moduleName: github.com/arabyhost/traefik-wordpress-guard
      version: v1.0.0
```

In the dynamic configuration:

```yaml
http:
  routers:
    my-site:
      rule: Host(`example.com`)
      service: wordpress
      middlewares:
        - guard

  middlewares:
    guard:
      plugin:
        wordpress:
          loginAttempts: 10
          loginWindow: 10m
```

Or with Docker labels on the WordPress container:

```yaml
labels:
  - traefik.http.routers.my-site.rule=Host(`example.com`)
  - traefik.http.routers.my-site.middlewares=guard
  - traefik.http.middlewares.guard.plugin.wordpress.loginAttempts=10
```

On a site that is already busy, add `reportOnly: true` first. Nothing is refused, and Traefik's log shows what would have been.

## Settings

| Name | Default | What it does |
|---|---|---|
| `blockXmlrpc` | `true` | Closes `xmlrpc.php` |
| `xmlrpcAllow` | | Addresses or ranges that may still use it |
| `blockUploadsPhp` | `true` | Refuses PHP files in uploads |
| `blockPrivateFiles` | `true` | Refuses the files in the table above |
| `blockUserLists` | `true` | Hides usernames from signed-out visitors |
| `loginAttempts` | `10` | Failed sign-ins one address may make. `0` turns the limit off |
| `loginWindow` | `10m` | When the count starts again |
| `extraLoginPaths` | | Other sign-in pages to count, such as `my-account` in WooCommerce |
| `loginAllow` | | Addresses or ranges without a sign-in limit |
| `trustedProxies` | | Proxies in front of Traefik whose `X-Forwarded-For` is believed |
| `reportOnly` | `false` | Refuses nothing, and writes to the log |
| `log` | `false` | Writes each refused request to the log |

## Good to know

- **Behind Cloudflare or a load balancer**, set `trustedProxies` to its ranges, and the same ranges in `forwardedHeaders.trustedIPs` of the entry point. Otherwise all visitors look like one address.
- **Jetpack and the old mobile apps** use `xmlrpc.php`. Add their addresses to `xmlrpcAllow`, or set `blockXmlrpc: false`.
- **Plain permalinks**: a site whose author pages are `?author=1` should set `blockUserLists: false`.
- **WooCommerce**: with `my-account` in `extraLoginPaths`, every form sent on that page counts, saving an address included. Choose a higher number.
- The count is kept in memory, for each router and each Traefik instance. It starts again when Traefik restarts.
- This is one layer. It does not replace updates, strong passwords and backups, and it does not read uploaded files for malware.

## More

- [How to secure a WordPress site](https://arabyhost.com/en/guides/secure-wordpress/): the checklist that comes after this plugin.
- [What a brute-force attack is](https://arabyhost.com/en/glossary/brute-force/), and how to protect the login page without Traefik.

Made by [ArabyHost](https://arabyhost.com/en/), a web hosting company for Egypt and the Arab world. The plugin works on any server and is not made by WordPress or Traefik Labs. Questions: support@arabyhost.com. Security reports: see [SECURITY.md](SECURITY.md).

MIT licence.
