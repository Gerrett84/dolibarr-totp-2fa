# Dolibarr TOTP 2FA 🔐

**Free & Open Source Two-Factor Authentication for Dolibarr**

[![Dolibarr](https://img.shields.io/badge/Dolibarr-21.0%2B-blue.svg)](https://www.dolibarr.org)
[![License](https://img.shields.io/badge/license-GPL--3.0-green.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-7.4%2B-purple.svg)](https://www.php.net)
[![TOTP](https://img.shields.io/badge/RFC-6238-orange.svg)](https://tools.ietf.org/html/rfc6238)

Add enterprise-grade Two-Factor Authentication (2FA) to your Dolibarr installation - completely free and open source.

-----

## 🎯 Features

- **TOTP Standard** - RFC 6238 compliant Time-based One-Time Passwords
- **Universal Compatibility** - Works with Google Authenticator, Apple Passwords, Authy, Microsoft Authenticator, etc.
- **QR Code Setup** - Scan and configure in seconds
- **User Self-Service** - Each user manages their own 2FA settings
- **Backup Codes** - Emergency access codes for recovery
- **Trusted Devices** - Skip 2FA on trusted devices for configurable days (1-90)
- **IP Blocking** - Block suspicious IPs manually, view login attempts and statistics
- **Login Logging** - Track all login attempts (success, failed 2FA, blocked)
- **Optional Enforcement** - Make 2FA mandatory with a grace period: a short one for selected groups, another one for everybody else
- **Multi-Company Support** - Works with Dolibarr Multi-Company module
- **Secure** - Industry-standard TOTP with 30-second rotating codes

-----

## 🔐 How It Works

1. **User enables 2FA** in their profile settings
2. **Scan QR code** with authenticator app (Google Auth, Apple Passwords, etc.)
3. **Enter 6-digit code** after normal login
4. **Done!** Account is now protected with 2FA

-----

## 📦 Installation

```bash
# 1. Clone into custom modules directory
cd /var/www/dolibarr/htdocs/custom
git clone https://github.com/Gerrett84/dolibarr-totp-2fa.git totp2fa

# 2. Set permissions
chown -R www-data:www-data totp2fa
chmod -R 755 totp2fa

# 3. Activate in Dolibarr
# Setup → Modules → TOTP 2FA → Activate
```

**Requirements:** Dolibarr 21.0+, PHP 7.4+, MySQL/MariaDB

-----

## 🚀 Quick Start

### For Users

1. Go to **User Profile → 2FA**
2. Click **Enable 2FA**
3. Scan QR code with your authenticator app
4. Enter verification code
5. Save backup codes in a safe place

### For Administrators

1. Activate the module in **Setup → Modules**
2. Configure settings in **Setup → TOTP 2FA**
3. Optionally enforce 2FA for specific users/groups

-----

## 🔧 Compatible Authenticator Apps

- ✅ **Google Authenticator** (iOS, Android)
- ✅ **Apple Passwords** (iOS 15+, macOS Monterey+)
- ✅ **Microsoft Authenticator** (iOS, Android)
- ✅ **Authy** (iOS, Android, Desktop)
- ✅ **1Password** (iOS, Android, Desktop)
- ✅ **Bitwarden** (iOS, Android, Desktop)
- ✅ Any RFC 6238 compliant TOTP app

-----

## 📋 Roadmap

### v1.7.0 (Current Release) ✅ – Security hardening
- The code is only checked after the password: a wrong password no longer uses up a code, shows who uses 2FA or counts towards the account lock
- Switching off or renewing your own 2FA needs a current code or a backup code
- A code (and every older one) is accepted only once
- Without `TOTP2FA_TRUSTED_PROXIES` only the address added by the last proxy is used
- A forced password change comes before the mandatory 2FA setup
- IP block list and mandatory 2FA also apply to other entity numbers
- Warning in the setup if WebDAV or SOAP WebServices are enabled
- Parallel requests cannot get around the attempt limit or use a backup code twice
- A new password ends the trust of all browsers
- Output in the activity log is escaped
- Thanks to [@boartts](https://github.com/boartts) for reporting

**Where 2FA is not asked:** REST API keys, WebDAV and SOAP WebServices (password or key only, keep them off if you do not need them) and sign-in through an external provider (OpenID Connect, Google, web server), which is responsible for the second factor. Behind several reverse proxies set `TOTP2FA_TRUSTED_PROXIES` (IPs/CIDRs).

### v1.6.2 ✅ – Security fix
- Closes a further way around the login check. All earlier versions, including 1.6.1, are affected, please update immediately.
- The module is now registered for all entities.
- Thanks to [@boartts](https://github.com/boartts) for the responsible report.

### v1.6.1 ✅ – Security fix
- Security fix for the login check. All earlier versions are affected, please update immediately.

### v1.6.0 ✅ – Mandatory 2FA with grace period

- [x] **Module setup → "Make 2FA mandatory".** Selected groups get a short period (default 3 days), optionally everybody else gets their own (default 14 days). The clock starts at the first login after the rule applies.
- [x] **After the deadline** only the 2FA setup page and logout are reachable. Administrators can also always reach the module setup.
- [x] **Disabling 2FA** restarts nothing for your own account (you have to set it up again at once); an administrator resetting another user starts a new period.

> **Upgrade note:** replace the module files, then disable and re-enable the module once (registers the new `main` hook). The rule is **off** after the update.

### v1.5.2 ✅ – Multi-Company encryption-key fix

*Thanks to Frédéric Marie ([@fefed22](https://github.com/fefed22)) for finding and fixing this (PR #6).*

- [x] **Fix 2FA login regression introduced in v1.5.0 on Multi-Company installations.** v1.5.0 introduced random encryption keys and AES-256-GCM, but provisioned `TOTP2FA_ENCRYPTION_KEY` on the entity that was active when the module was enabled. Dolibarr executes `beforeLoginAuthentication` before the user's target entity is fully selected, so `$conf->global` may expose a different entity's key at login. The user is found and the attempt is logged as `failed_2fa`, but the stored TOTP secret cannot be decrypted with that key.
- [x] **Use a global key for new installations.** New keys are stored on entity `0`, making the same canonical key available regardless of the entity active during login.
- [x] **Preserve existing v1.5.0/v1.5.1 installations.** All existing `TOTP2FA_ENCRYPTION_KEY` constants are loaded in deterministic entity order and retained as read keys. Existing TOTP secrets and backup-code HMACs can therefore still be verified even if they were created with different entity-specific keys. No database schema change, secret regeneration, QR-code rescan, or 2FA reset is required.
- [x] **Use Dolibarr's sensitive-constant API correctly.** Dolibarr automatically encrypts constants whose names end in `_KEY` before writing them to `llx_const`. Values read directly from that table are now passed through `dolDecrypt()` before key derivation. `$dolibarr_main_totp2fa_encryption_key` from `conf.php` remains the highest-priority canonical key.

> **Upgrade note for v1.5.0/v1.5.1 Multi-Company users:** replace the module files and clear PHP OPcache if necessary. Do not delete `TOTP2FA_ENCRYPTION_KEY` rows, regenerate user secrets, or disable/re-enable 2FA. Existing entity-specific keys are intentionally required for backward-compatible decryption.

### v1.5.1 ✅
- **Upgrade note:** disable and re-enable the module once after updating, so the new permission *Manage own two-factor authentication* is registered, then assign it to the users/groups that should be able to set up their own 2FA.
- [x] **Hardening of direct web access** – new `.htaccess` files: no directory listing, documentation/SQL/log files (`*.md`, `*.sql`, …) are not downloadable, and `sql/`, `class/`, `lib/`, `langs/` are not served over HTTP (requires `AllowOverride` for `.htaccess`, the Apache default for Dolibarr vhosts).
- [x] **New permission „Manage own two-factor authentication“** (`totp2fa → self → manage`) – Users (or groups, e.g. technician accounts) can set up and change their own 2FA without the broader Dolibarr right to edit their own user record (`user → self → creer`, which remains accepted for compatibility). Disable and re-enable the module once to register the permission, then assign it to users/groups.

### v1.5.0 ✅ – security audit
- [x] **Security: Random encryption key + AES-256-GCM** – `TOTP2FA_ENCRYPTION_KEY` is generated on activation (or via the setup page button); existing secrets are migrated automatically. In v1.5.0 and v1.5.1 the generated constant was stored on the active entity; the Multi-Company compatibility fix above preserves those keys while provisioning future keys globally. The key can alternatively be set as `$dolibarr_main_totp2fa_encryption_key` in `conf.php`. **Back up every existing key together with the database.**
- [x] **Security: Backup codes** – generated with `random_int()`, stored as keyed HMAC; regenerating invalidates the old codes; failed attempts are rate-limited.
- [x] **Security: Trusted devices** – now bound to a random per-user cookie token (`totp2fa_did_<id>`, HttpOnly, SameSite=Lax); only its hash is stored. The device is trusted only after code *and* password were accepted. A wrong code on a trusted device is no longer accepted. Devices are revoked when 2FA is disabled. *Existing trusted devices must verify once more.*
- [x] **Security: Client IP** – `X-Forwarded-For`/`X-Real-IP` are only honoured when the peer is a trusted proxy (default: loopback/private networks, override with the constant `TOTP2FA_TRUSTED_PROXIES`, comma separated IPs/CIDRs). IP blacklist now supports real CIDR ranges (IPv4/IPv6) and validates input.
- [x] **Security: Throttling and replay** – per IP+user (5 / 5 min) and per user (30 / 15 min) limits so one attacker cannot lock out a user; TOTP codes cannot be re-used within the drift window.
- [x] **Logging** – wrong passwords are logged as `failed_password` (needs the module to be re-activated once to register the trigger).
- [x] **REST API** – setup page shows and toggles the Dolibarr API password login (`/login`), which bypasses 2FA. Use personal API keys instead.
- [x] **Cleanup** – removed unused `login_2fa.php`, `ajax/check_user_2fa.php` (user enumeration), debug pages, the dead login-mode file and the unenforced `TOTP2FA_ENFORCE_ALL` option.

### v1.4.5 ✅
- [x] **Fix: 2FA field misaligned on the login form** – The input sat shifted to the left and rendered narrower than the username and password fields above it, on both mobile and desktop. Dolibarr's theme styles the login inputs *by id* (`.login_table input#username, input#password, input#securitycode`) rather than by class, so padding, margins and font-size were never inherited by a field with a different id. The theme's declarations are now mirrored onto `#totp_code`, and the 2FA row is cloned from the username row so it picks up every class and attribute the theme relies on.
- [x] **Fix: shield icon clipped** – `fa-shield-alt` is a wider glyph than `fa-user`/`fa-key`; it is now centred inside the theme's 14px icon box and allowed to render past it instead of being cut off on the right.

> **Note:** The mirrored CSS in `login_extension.php` reproduces values from `theme/eldy/global.inc.php`. If a future Dolibarr release changes the login field spacing, that block needs to be updated to match.

### v1.4.4 ✅
- [x] **Fix: 2FA-Feld erscheint nicht auf HTTPS-Installationen** – Login-Injektion von jQuery `.clone()` auf Vanilla-JS `createElement` umgeschrieben. Der Clone kopierte stillschweigend den eingebetteten `<script nonce="...">` des Passwort-Toggle-Handlers mit; auf HTTPS-Seiten schlug die Injektion damit lautlos fehl. Das Feld erscheint nun immer korrekt.

### v1.4.3 ✅
- [x] **Security: Remaining XSS fixes** – `ip_address` and `user_agent` values in Stats tab and Login Attempts tab now correctly escaped
- [x] **Security: Trusted-device fingerprint** – Device ID cookie (`totp2fa_did`) added as unforgeable component of device hash (HttpOnly, Secure, SameSite=Lax)
- [x] **Security: Open redirect prevention** – `urlfrom` parameter only accepts relative paths starting with `/`
- [x] **Security: Debug pages access-restricted** – `debug_hooks.php` and `test_hook_call.php` now require admin login (403 for non-admins)
- [x] **Dolibarr v23 compatibility** – `isModEnabled()` used instead of deprecated `$conf->totp2fa->enabled`

### v1.4.2 ✅
- [x] **Fix Dolibarr v23 Compatibility** - 2FA tab now correctly appears in user profile on Dolibarr v23+

### v1.4.1 ✅
- [x] **Fix CSRF Token Error** - Disable/Regenerate buttons now work with `MAIN_SECURITY_CSRF_WITH_TOKEN=2` (fixes #4)

### v1.4 ✅
- [x] **IP Blocking** - Manually block suspicious IP addresses
- [x] **Login Attempt Logging** - Track all login attempts with IP, browser, timestamp
- [x] **IP Management Admin Page** - Three tabs: Login Attempts, IP Blacklist, Statistics
- [x] **Top Failing IPs** - View and block top failing IPs with one click
- [x] **Purge Old Logs** - Clean up old login attempt records
- [x] Menu only visible in Setup section (not permanently)

### v1.3.1 ✅
- [x] **Dolibarr 21 Support** - Lowered minimum version requirement
- [x] **Multi-Company Support** - Confirmed working with Multi-Company module (thanks @fefed22!)

### v1.3 ✅
- [x] **Trust Renewal** - Enter code on trusted device to renew trust period
- [x] Show remaining trust days on login page
- [x] Skip button for trusted devices (proceed without code)
- [x] Improved UX for trusted device handling

### v1.2 ✅
- [x] Trusted Devices - Skip 2FA for trusted devices (configurable 1-90 days)
- [x] Admin-only setting to enable/disable trusted devices
- [x] Detailed trusted devices overview in admin panel
- [x] Automatic device detection (Windows, Mac, Linux, iOS, Android)

### v1.1 ✅
- [x] Email notifications (2FA enabled/disabled, 3 failed attempts warning)
- [x] Activity log for all 2FA events
- [x] Admin can disable 2FA for users (emergency)
- [x] Backup codes can be used at login

### v1.0 ✅
- [x] Basic TOTP implementation (RFC 6238)
- [x] QR code generation for easy setup
- [x] User profile integration (tab in user settings)
- [x] Login page integration (2FA field on main login)
- [x] Backup codes (10 single-use codes)
- [x] Admin configuration panel with statistics
- [x] German and English translations
- [x] AES-256 encryption for stored secrets
- [x] Rate limiting (5 attempts/minute)

-----

## 🛡️ Security

- **Standard Compliant** - Implements RFC 6238 TOTP
- **Secure Secrets** - 160-bit secrets, cryptographically random
- **Rate Limiting** - Protection against brute-force attacks
- **Time-based Codes** - 30-second validity window
- **Database Encryption** - Secrets stored encrypted
- **No External Dependencies** - All TOTP logic is self-contained

-----

## 🆚 Why This Module?

Compared to commercial 2FA modules for Dolibarr:

| Feature | This Module | Commercial Modules |
|---------|-------------|-------------------|
| **Price** | Free (GPL-3.0) | €30-50 |
| **Open Source** | ✅ Yes | ❌ No |
| **TOTP/RFC 6238** | ✅ Yes | ✅ Yes |
| **QR Code Setup** | ✅ Yes | ✅ Yes |
| **Backup Codes** | ✅ Yes | ⚠️ Some |
| **Self-Service** | ✅ Yes | ✅ Yes |
| **Community Support** | ✅ Yes | ❌ Paid only |

-----

## 🤝 Contributing

Contributions are welcome! This is a community project.

```bash
git checkout -b feature/NewFeature
git commit -m 'Add: Cool Feature'
git push origin feature/NewFeature
# → Create Pull Request
```

-----

## 📄 License

GPL v3 or higher - Same as Dolibarr

-----

## 👤 Author

**Gerrett84** - [GitHub](https://github.com/Gerrett84)

-----

## 🙏 Acknowledgments

- Dolibarr Community
- RFC 6238 TOTP Standard
- Open Source Security Community
- [@fefed22](https://github.com/fefed22) - Multi-Company & Dolibarr 21 compatibility testing

-----

**Questions?** → [GitHub Issues](https://github.com/Gerrett84/dolibarr-totp-2fa/issues)

-----

## ⚠️ Backup

Before upgrading, always backup your database:

```bash
# Backup 2FA tables
mysqldump -u root -p dolibarr llx_totp2fa_user_settings llx_totp2fa_backup_codes llx_totp2fa_activity_log llx_totp2fa_trusted_devices llx_totp2fa_login_attempts llx_totp2fa_ip_blacklist > totp2fa_backup.sql
```

-----

**Current Version:** 1.7.0
**Status:** Stable
**Compatibility:** Dolibarr 21.0+
