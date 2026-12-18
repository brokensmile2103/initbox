# InitBox v2.1.0

> **One-command Nginx + PHP upload server for Ubuntu 24.04 LTS and 26.04 LTS.**
> Up to 3 independent sites on one VPS (landing page, upload API, upload manager), auto-tuned for every VPS tier.

[![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04%20%7C%2026.04%20LTS-E95420?logo=ubuntu&logoColor=white)](https://ubuntu.com/)
[![Nginx](https://img.shields.io/badge/Nginx-1.24+-009639?logo=nginx&logoColor=white)](https://nginx.org/)
[![PHP](https://img.shields.io/badge/PHP-8.3%20%7C%208.4%20%7C%208.5%20%7C%208.6-777BB4?logo=php&logoColor=white)](https://www.php.net/)
![License MIT](https://img.shields.io/badge/License-MIT-green?logo=opensourceinitiative&logoColor=white)

**InitBox** is a single-file, interactive Python CLI that turns a fresh Ubuntu server into a storage, upload and media-delivery server in minutes:

- **Nginx + PHP-FPM 8.3–8.6** tuned for large uploads (512M per file, 300s processing time)
- **Up to 3 sites in parallel**, each with its own domain and document root
- **Security**: iptables, Fail2Ban (SSH + Nginx bot jails), PHP fully blocked in `/uploads/`
- **SSL** via Certbot with HTTP → HTTPS redirect
- **6 hardware profiles** for PHP-FPM, OPcache and Nginx

## What's New in v2.1.0

- **PHP 8.6** on both Ubuntu releases.
- **PHP 8.5 is now the default on Ubuntu 24.04** (PHP 8.4 leaves active support on Dec 31, 2026).
- **Ubuntu 26.04 now installs PHP 8.5 / 8.6 from packages.sury.org**, with an **automatic fallback to Ubuntu's own PHP 8.5** if Sury is unreachable or its packages fail to install.
- **Lost-HTTPS fix.** Adding or removing a tool, or changing a domain, used to rewrite the Nginx config and drop SSL on every other site. Existing certificates are now re-applied with `certbot install`, offline and without requesting new ones.
- **Init Uploader domain change** now updates `BASE_URL` immediately, even before SSL is issued.
- **`/uploads/`** gets 30-day browser caching and no access logging, and `.php` / `.phtml` / `.phar` return 403 (never executed, never downloadable).
- **Safer updates**: `initbox update` validates the download and keeps a `.bak`, and `install.sh` no longer reports a failed download as success.
- **Faster permission changes** on large upload folders, plus support for kernels with IPv6 disabled.

## Quick Start

```bash
# Run as root on a fresh Ubuntu 24.04 or 26.04 LTS server
curl -fsSL https://raw.githubusercontent.com/brokensmile2103/initbox/main/install.sh | bash
```

Or via the mirror:

```bash
curl -fsSL https://inithtml.com/initbox/install.sh | bash
```

Both installers download the engine from this repository (`main/setup.py`), and `initbox update` pulls from the same place. Relaunch the menu any time with `initbox`.

## Requirements

| Requirement | Details |
|---|---|
| **OS** | Ubuntu 24.04 LTS or 26.04 LTS (anything else stops immediately) |
| **Privileges** | root |
| **Server** | A fresh OS install with Internet access |

| | Ubuntu 24.04 LTS | Ubuntu 26.04 LTS |
|---|---|---|
| **PHP source** | packages.sury.org | packages.sury.org, falling back to Ubuntu's repositories |
| **PHP versions** | 8.3, 8.4, **8.5 (default)**, 8.6 | **8.5 (default)**, 8.6 |
| **Fail2Ban backend** | iptables | nftables + systemd journal |

## The Three Sites

Pick any combination at deploy time, and add or remove sites later from the menu.

| Site | Document root | Domain | Purpose |
|---|---|---|---|
| **Default Site** | `/var/www/initbox` | Domain or bare public IP | Plain landing page |
| **Init Uploader** | `/var/www/inituploader` | Own domain required | Upload API with `X-API-Key` auth, clean links like `https://cdn.example.com/uploads/xxx` |
| **Init Local Uploader** | `/var/www/initlocaluploader` | Own domain required | Web UI with login, upload history and SQLite storage |

The API key, secret key and Local Uploader password are generated with Python's `secrets` module and shown only once.

## Menu

| Option | What it does |
|---|---|
| **[1] Deploy Base Stack** | First-time install: PHP version, sites, domains |
| **[2] Manage Optional Tools** | Add, remove or reinstall any site (which also rotates its key or password) without touching the others, HTTPS included |
| **[3] Change Domain** | Move any site to a new domain and issue SSL |
| **[4] Re-Optimize** | Re-tune for the current CPU/RAM after a VPS resize or OS upgrade |

## Tuning

RAM and CPU are detected automatically, and one of 6 profiles is applied (`micro` < 1.5 GB → `xlarge` 24 GB+):

- **PHP-FPM**: `pm.max_children` is calculated from the RAM left after the OS and OPcache.
- **OPcache**: 96–512 MB, per profile. It is built into core from PHP 8.5 on, so no separate package is installed.
- **PHP limits**: 512M upload/post size, 300s execution and input time, `memory_limit` 256M–1024M, up to 200 files per request.
- **Nginx**: `client_max_body_size 512m`, fastcgi buffers and `open_file_cache` per profile, gzip for text and fonts only (images are already compressed), 30 requests/second per-IP limit zones.

## Security

- Only ports 22, 80 and 443 are open (iptables, persisted across reboots).
- Fail2Ban jails: `sshd` (5 retries = 1-hour ban), `nginx-http-auth` and `nginx-botsearch`.
- Blocked paths: `/data/`, `/includes/`, `.git`, `.htaccess`, `.svn`, and scripts inside `/uploads/`.
- `expose_php = Off`, `server_tokens off`.
- Permissions: directories 755, files 644, Local Uploader `data/` 750, everything owned by `www-data`.

## Configuration Files

| Component | Path |
|---|---|
| Nginx | `/etc/nginx/nginx.conf`, `/etc/nginx/sites-available/initbox` |
| PHP-FPM pool | `/etc/php/<ver>/fpm/pool.d/z_custom_pm.conf` |
| PHP upload limits / OPcache | `/etc/php/<ver>/fpm/conf.d/99-initbox-uploads.ini`, `98-initbox-opcache.ini` |
| Fail2Ban | `/etc/fail2ban/jail.local` |
| Sury source / pin | `/etc/apt/sources.list.d/php.sources`, `/etc/apt/preferences.d/initops-php-sury.pref` (26.04) |
| Deploy state | `/etc/.initbox_deployed.lock` |

## Upgrading from v2.0.x

```bash
initbox update && initbox
```

The update only replaces the engine; your sites, keys and certificates are untouched. The new `/uploads/` caching rules are written the next time the Nginx config is regenerated (`[2]` or `[3]`).

## License, Support & Disclaimer

MIT. See [LICENSE](LICENSE). Issues and pull requests are welcome at [github.com/brokensmile2103/initbox](https://github.com/brokensmile2103/initbox/issues).

**Use at your own risk**: InitBox changes system-level configuration (nginx, php, iptables, fail2ban). Back up first, or test on a non-production VM.

**Thanks to** [Ondřej Surý](https://deb.sury.org/) for packages.sury.org, and to the Ubuntu, Nginx and PHP communities.
