# Changelog

All notable changes to `filament-loginguard` will be documented in this file.

## v0.8.1 - 2026-12-05

Dependency maintenance release. No application code or public API changes.

### Changed

- Bump GitHub Actions dependencies:
  - `zizmorcore/zizmor-action` from 0.6.2 to 0.9.2
  - `actions/upload-artifact` from 6.0.0 to 7.0.2
  - `stefanzweifel/changelog-updater-action` from 1.12.0 to 1.13.3
  - `actions/setup-node` from 6.5.0 to 7.1.0
  - `stefanzweifel/git-auto-commit-action` from 7.2.0 to 7.2.1
  - `shivammathur/setup-php` from 2.37.2 to 2.40.0
  

## Unreleased

## v0.8.0 - 2026-11-28

See [Upgrading from 0.7.x to 0.8.0](README.md#from-07x-to-080) in the README.

### Added

- **Multi-panel and tenancy support.** `FilamentLoginGuardPlugin` gains a per-panel API: `loginGuardPage()`, `userSessionsPage()`, `myDevicesPage(condition, userMenu:)` and the `authorizeAttemptsUsing()` / `authorizeUnblockUsing()` / `authorizeSessionsUsing()` / `authorizeRevokeUsing()` callbacks, which take precedence over the `pages.*.authorize*` config abilities. Authorization is evaluated against the current panel's auth guard. On tenant panels the My Devices user-menu item stays hidden until a tenant is resolved (no `UrlGenerationException` on `/login`).
  
- **Non-database session drivers** (Redis/Valkey, file, array) for My Devices. Sessions are destroyed through the configured session handler instead of the `sessions` table, and a device session counts as live while its mapping was seen within `session.lifetime`; the mapping is refreshed at most once a minute while the session is in use.
  
- Feature regressions for correct-password lockouts and expiry, independent page/action permissions, actual CSV downloads and values, statistics/chart boundaries, cookie identities, session lifecycle and retention, and real MaxMind fixture lookups. MaxMind's synthetic MIT-licensed test databases are included with upstream attribution; production GeoLite databases are not bundled.
  
- Extended CI for strict MySQL 8.4 integration, independent-process concurrency on SQLite and MySQL, Chromium login/device workflows, and downloadable PCOV coverage reports.
  
- **IP intelligence (GeoIP enrichment) foundation** — the first, independently-shippable layer for risk-based login. It only *produces* signals; it never blocks or challenges a login on its own.
  
  - `IpLocation` value object (country / country name / city / subdivision / latitude / longitude / accuracy radius / ASN / ASN organization) and an `IpIntelligence` interface with a single `MaxmindIpIntelligence` implementation that reads local GeoLite2-Country / -City / -ASN `.mmdb` files. The `Reader` is cached per database kind, guarded by `class_exists()` (the package is optional) and degrades silently to `null` on any error — IP intelligence can never break the login flow.
  - `ip_intel` config section: `enabled` (default **`false`**), `databases.{country,city,asn}` (each optional), and `novelty_window_days` (default `90`).
  - `filament_loginguard_location_history` aggregate table + `LocationHistory` model (`record()` / `isNewCountry()` / `isNewAsn()`) keyed by `guard + user_type + user_identifier + country + asn` for O(1) "new country / new ASN" lookups.
  - `AuthenticationListener` integration: on `handleFailed` and `handleLogin` the resolved location is written into `SecurityEvent.metadata`; on successful login `is_new_country` / `is_new_asn` are computed *before* recording and the location history is upserted.
  - `geoip2/geoip2` added to `suggest` (and `require-dev` for tests/analysis).
  - `filament-loginguard:ip-intel:test` diagnostic command — reports whether the feature is enabled, whether `geoip2/geoip2` is installed, each database's path/state, and the resolved signals for a test IP (exit code `1` when nothing resolves).
  - **Country badge** on the Login Attempts admin table: each IP shows its most recently resolved country (ISO code), eager-loaded via an of-many relationship. ASN is deliberately not shown.
  

### Fixed

- My Devices no longer queries the `sessions` table on non-database session drivers (it failed when the table did not exist, and showed every device as signed out when it did). The page, **Forget device**, the device cap and cleanup now share one liveness rule, so a device listed as signed in always offers **Sign out** / **This isn't me** and a device listed as signed out can always be forgotten.
- Stale device↔session mappings (older than `session.lifetime`) are pruned on every session driver by `filament-loginguard:cleanup-devices` and on session rotation; previously they were only pruned with the database driver.
- Sign-out counts on the file and Redis drivers only include sessions that were still live; their handlers report success for any session id.
- With the `cookie` session driver, **Sign out** and **Sign out other sessions** are hidden with an explanatory notice instead of reporting a success that cannot happen (the session lives in the other browser's cookie). No `sessions_revoked_others` event is recorded.
- Page authorization no longer falls back to the default guard's user when a Filament panel is current: a user signed in only on another guard is denied.
- The MaxMind readers clear PHP's stat cache before checking the database file, so a long-lived Octane worker picks up a replaced `.mmdb` file.
- The My Devices user-menu item is registered once per panel instead of on every `Filament::serving()` call, so Octane workers no longer accumulate duplicate items.
- Cookie-identity new-device notifications now honour `devices.notifications`, including its queue setting, and avoid duplicate legacy fingerprint notifications when both systems are enabled.
- Device caps and cleanup retain live sessions, remove eligible inactive identities, and reject forgetting a device that has become active. Device-cookie deletion now uses the same root path as creation.
- Device/session association uses the final session ID persisted after Fortify or Filament finishes login and validates each guard's final account. If the pending device was revoked or removed during login, the newly persisted session is discarded; the user must sign in again. New-device mail transport errors are reported without interrupting login or leaving its mapping incomplete.
- Multi-guard logins retain earlier accounts' device associations across session regeneration. Guards share the issued cookie even when a revoked identity rotates it later in the request. Session-bound device identities prevent a concurrent revocation from being lost when its old database mapping is deleted.
- Explicit device revocation rotates the account's Laravel remember token, preventing an old remember cookie from restoring access. Other devices' existing sessions remain signed in; all previously issued remember cookies for that account become invalid.
- SQLite failures acquire the write reservation before reading the attempt row, preventing concurrent failures from losing their read-to-write upgrade with `database is locked`.
- MySQL/MariaDB counter aggregation and lock/history decisions use current locking reads, including recovery when concurrent requests create the same pair. First successful logins claim their canonical attempt row before resetting counters, avoiding missing-row gap locks. Deadlocks receive a bounded transaction retry. Failures already in flight cannot extend or re-escalate a lock another request just created. Independent-process tests cover first successes, new failure pairs, existing/expired windows, shared IP/email scopes, and requests beyond the threshold.
- Attempt windows roll over at the exact configured boundary and reset their start on successful login. Long User-Agent values fit the 255-character column, including the truncation marker. IPv4-mapped IPv6 addresses normalize consistently across equivalent representations. Testing helpers now include exact-pair locks.
- Historical mapped-IPv4 spellings remain readable for active locks, attempt aggregation and escalation. Successful login, manual release, table filters, exports and retention use the same logical address; existing history is not rewritten.
- Attempt CSV exports show the furthest applicable active scoped lock expiry, clear expired values, and avoid duplicate `.csv` extensions. Both exporters defensively escape formula-leading IP and device display fields as well as email fields.
- The device identity unique index uses a name within MySQL's identifier limit, allowing fresh MySQL migrations to run. Existing installed indexes do not need renaming.

### Changed

- **Breaking:** the My Devices user-menu item and page are only registered on panels that register `FilamentLoginGuardPlugin`. Previously the item was added to every panel. Apps that used My Devices on a panel without the plugin must register the plugin there, optionally `->myDevicesPage()` only (see the README upgrade guide).
- **Breaking:** the minimum supported Filament version is now 5.8.3 (raised from 5.8.2). 5.8.2 is affected by `PKSA-cnr1-6g7k-bp3d` (multi-factor authentication management actions missing password reauthentication); 5.8.3 is the first 5.x release without a known advisory.
- **Breaking:** Laravel 11 support is dropped. Laravel 11 is end-of-life and its final releases carry unpatched security advisories (`PKSA-b41t-wbzk-9q51` TokenGuard authentication bypass, among others); the fixes only exist in Laravel 12.68+ / 13.29+. The CI matrix and documented support now cover Laravel 12 and 13 only.

### Upgrade notes

- Composer constraint: `^0.8`. No configuration keys or tables were renamed; the only new migration creates `filament_loginguard_location_history`.
- With no `authorize*` callbacks and no `pages.*.authorize*` config abilities, **every authenticated user of a panel that registers the plugin can view login attempts, unblock them, and view/revoke sessions.** Configure them on multi-panel and multi-tenant apps.
- Existing multi-guard sessions recover their device bindings from surviving session mappings. If an authenticated guard's old mapping has disappeared, a subsequent login transition requires reauthentication instead of preserving an unverifiable session.
- **The IP intelligence feature is non-breaking.** It is opt-in: with `ip_intel.enabled` left at its `false` default (or with no databases configured), `lookup()` returns `null` and login behaviour is byte-for-byte unchanged. Existing published configs that lack the `ip_intel` key merge the new defaults, so no config republish is required.
- The new migration only **creates** a new table; no existing table is altered. `php artisan migrate` applies it automatically.
- To enable: `composer require geoip2/geoip2`, download the GeoLite2 `.mmdb` files yourself (MaxMind's licence does not permit redistribution), point `ip_intel.databases.*` at them, and set `ip_intel.enabled` to `true`.

## v0.7.1 - 2026-10-06

### Fixed

- **Security:** "This isn't me" device revocation now also deletes the device's real Laravel session rows — previously only the device↔session mappings were removed, leaving the compromised session still authenticated. Revocation is wrapped in a transaction (session deletion + identity/trust changes), reuses the existing sign-out path, clears `trusted_at`, and additionally rejects (403) at the service boundary any attempt to revoke the device mapped to the current session.

## v0.7.0 - 2026-10-06

### Added

- **Device identity foundation (My Devices)**: a new opaque cookie-token device layer. Each successful login resolves (or creates) a device identity bound to `guard + user_type + user_identifier + token_hash` — the database only stores the SHA-256 hash of the cookie token, so two machines both reporting "Chrome on Windows" are two distinct devices. Supports integer ids, UUIDs and ULIDs (the identifier is a string) and multi-guard setups without collisions.
- **My Devices page** (`pages.my_devices`): a self-service account-security page in the user menu. Devices are grouped by live-session state — **This device** (pinned on top, no destructive actions), **Other signed-in devices** (devices with live sessions), and a collapsible **Recently signed out** section — so a known device is never shown as online just because it was seen before. Each row shows a type-aware icon (desktop / mobile / tablet, falling back to a terminal icon for scripts and unrecognized clients), the device name, "Last active · IP", and a **View details** slide-over (client, browser/OS, first seen, last active, last IP, active-session count and the full user agent). Operations run through Filament Actions with confirmation modals: **Sign out** (secondary button, keeps recognition), **This isn't me** (danger, revokes sessions + identity) and **Forget device** (removes the identity) in a per-row menu, plus a **Sign out other sessions** header action that keeps the current session and all device recognitions. The query is always scoped server-side to the authenticated user; there is no user_id parameter anywhere.
- **Device lifecycle semantics**: "Sign out" deletes the device's live sessions but keeps recognition; "Forget device" removes the identity so the next sign-in is a NEW device; "This isn't me" revokes all device sessions AND the identity — a revoked token can never silently become recognized again.
- New device identity tables: `filament_loginguard_devices` and `filament_loginguard_device_sessions` (device↔session mapping; the Laravel sessions table is never modified).
- New `DeviceManager` service (`resolveOrCreate`, `associateSession`, `signOutDevice`, `revoke`, `forget`, `signOutOthers`, `cleanup`), `filament-loginguard:cleanup-devices` command, `devices.*` config section (cookie, retention_days, max_devices_per_user, notifications) and `pages.my_devices.*` config section.
- New security event types: `device_registered`, `device_seen`, `device_forgotten`, `device_revoked`, `session_revoked_by_user`, `sessions_revoked_others`.
- `NewDeviceLoginNotification` now links to the My Devices page.
- Scoped Tailwind stylesheet for the My Devices page, compiled from `resources/css/my-devices.css` and registered via `FilamentAsset` (`npm run build:css`) so the page is styled in any host app — no reliance on a custom panel theme or Tailwind CDN.

### Changed

- `sessions.new_device.*` config keys are **deprecated** (still honoured) — device identity and its notification now live under `devices.*`. The legacy fingerprint logic still runs alongside the token layer so v0.6.x behaviour is preserved.
- **Breaking:** the minimum supported Filament version is now 5.8.2 (raised from 5.7.6). 5.7.6 became affected by security advisory `PKSA-cnr1-6g7k-bp3d` (MFA management actions missing password reauthentication); 5.8.2 is the first 5.x release without a known advisory.

## v0.6.1 - 2026-10-05

Repairs the v0.5 → v0.6 schema/lock-state upgrade path. If you upgraded straight from v0.5.0 to v0.6.0, this release is required: v0.6.0 edited already-released migrations, so upgraded databases kept the old NOT NULL history schema and never received backfilled locks.

### Fixed

- **P0:** `filament_loginguard_lockout_histories.ip/email` are now made nullable by a new alter migration. v0.6.0 edited the create migration instead of adding one, so v0.5 databases kept NOT NULL columns and the first scoped lockout insert would fail (500 on login). Released migrations are no longer modified; all paths (fresh, v0.5 → v0.6.1, v0.6.0 → v0.6.1) converge on the same schema.
- **P0:** active v0.5 locks are backfilled into `filament_loginguard_locks` (both the IP and the email scope, preserving the old `ip OR email` enforcement semantics) instead of silently disappearing after the upgrade.
- The escalation lookup is now scope-aware `MAX(lockout_count)` — IP scope reads `where('ip', $ip)`, email scope `where('email', $email)`, pair scope the exact pair. Pre-v0.6 history rows (with both columns filled) naturally count towards the IP and email ladders without synthetic backfill; escalation no longer resets after upgrading.
- Admin unblock now releases the **pair** scope as well (`releaseLocksForPair()`); previously, in per-pair tracking mode, the pair lock survived the unblock while the UI reported success. The "Locked" filter and the attempts cleanup command also account for pair locks now, and the pair scope key is built with the concat operator native to the current database (CONCAT on MySQL/MariaDB).
- `releaseLock()` accepts a reason (`self_unlock`, `admin_unblock`, `successful_login`) and records an `unlocked` security event with the scope metadata — but only when a lock row was actually deleted, so no-op releases never pollute the event log. `lockout_started` events now carry the scope too.
- The locks table's `scope_key` is widened to 320 characters (emails can exceed 191; a pair key is up to 45 + 1 + 254) and `scope_type` to 16.

### Changed

- `recordFailure()` wraps window rollover, increment, threshold check and lock application in a transaction with a `lockForUpdate()` on the attempt row, closing the rollover race for the same (ip, email) pair. Cross-row aggregate races (two different emails from one IP failing simultaneously) are narrowed but not fully eliminated.

## v0.6.0 - 2026-10-05

### Added

- Charts widget on the Login Attempts page: a daily failed-attempts trend (7/30-day filter) and Top-10 leaderboards for attacked emails and source IPs. Charts read from the new event log, so the history is accurate across window resets and cleanups; leaderboards aggregate across IPs/emails correctly.
- Append-only security event log (`filament_loginguard_events`): every failed login, successful login, lockout and unlock is recorded. This is the data source for the charts and the 24h stats widget.
- Scoped lock-state table (`filament_loginguard_locks`): IP locks and email locks are now fully independent rows, so releasing an email lock (self-unlock, admin unblock, successful login) can never clear an IP lock that shares the same attempt row.
- CSV export for the Login Attempts and User Sessions admin pages, built on Filament's export system (queued, with column mapping and a signed download link). Emails are sanitized against CSV formula injection. Only CSV is offered (`ExportFormat::Csv`).

### Fixed

- **Breaking (architecture):** lock state moved out of the attempts table. A single attempt row could previously hold both the IP lock and the email lock in one `locked_until` column — clearing the email lock also cleared the IP lock on the same row, and admin "unblock" on one row left the rest of the IP's rows locked while the UI showed them unlocked. Locks are now their own table; the `locked_until` column on attempts is legacy only.
- Self-unlock confirmation form now posts to the full signed URL (`request()->fullUrl()`), preserving the `expires`/`signature` query string. The previous form action dropped the query string, which would have caused a 403 on the real flow (tests only exercised the URL directly, not the rendered form).
- The stats widget's "successful logins (24h)" now counts real success events instead of summing lifetime `success_count` counters; "locked out now" counts the lock-state table directly (early-released locks disappear immediately) instead of a DB-specific `||` concat that does not work on MySQL.
- The charts' "24h" leaderboards now use a rolling `now()->subDay()` window instead of "since midnight" semantics.
- The attempts cleanup command no longer sweeps rows whose IP or email scope still has an active lock.

### Changed

- **Breaking:** the `pages.attempts.stats_widget` config key now controls only the numeric stats widget; the new `pages.attempts.charts` key (default `true`) controls the charts, and the new `pages.attempts.export` / `pages.sessions.export` keys (default `true`) control the CSV export actions.
- **Breaking:** lockout history rows are now scoped (`ip` or `email` set, the other null) instead of always carrying both values.

> [!WARNING]
**Upgrade from v0.5.0:** v0.6.0 edited the already-released history migration instead of adding an alter migration, so databases that ran the v0.5 migrations kept NOT NULL history columns and never received the scoped schema. **Do not stop at v0.6.0 — upgrade straight to v0.6.1**, which ships the alter migration and backfills the locks table. Also note that existing v0.5 locks are not carried into v0.6.0's locks table until v0.6.1's backfill runs.

## v0.5.0 - 2026-09-28

### Added

- IP address normalization: IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) are reduced to their plain IPv4 form, and IPv6 addresses are canonicalized, so the same client always maps to the same lockout key regardless of protocol or textual representation.
- Trusted proxy support via `lockout.trusted_proxies` (IPs or CIDR ranges): when the immediate request IP matches a trusted proxy, the real client IP is read from the `X-Forwarded-For` header (walking right-to-left past trusted proxies, so clients cannot spoof it).
- Composite indexes on `filament_loginguard_attempts` (`ip, last_attempt_at` and `email, last_attempt_at`) so the per-IP / per-email aggregate SUM queries stay fast as the table grows.
- Self-service unlock (anti-DoS): when `lockout.notifications.self_unlock.enabled`, the lockout email sent to the blocked address carries a signed, single-use "unlock now" link that clears the email lock immediately. Attempt counters are kept (repeat lockouts still escalate) and IP locks are never lifted through the link. Off by default.
- Append-only lockout history table (`filament_loginguard_lockout_histories`): every applied lockout is recorded there, so the attempts cleanup command can delete stale rows without ever resetting the escalation ladder.
- Windowed attempt counting via `window_started_at`: the attempt counter is now a true fixed window — a slow drip with gaps shorter than `attempts_window_minutes` no longer accumulates forever; each window only counts failures that actually happened inside it.

### Changed

- **Breaking:** the minimum supported Filament version is now 5.7.6 (earlier 5.x releases have known security advisories).
- Clarified the README install instructions: `filament-loginguard:install` publishes the config file only; migrations run automatically and `php artisan migrate` applies them.
- **Breaking:** the self-unlock email is now sent to the blocked address itself, independent of `lockout.notifications.mail.to` — admins no longer receive (and can no longer act on) the victim's unlock link, and self-unlock works even with no admin recipients configured.
- **Breaking:** the self-unlock link now shows a confirmation page (GET) and performs the unlock on POST; the URL carries an opaque random token instead of the email address, so the address never appears in proxy logs, browser history or mail-scanner trails.
- **Breaking:** session security features (new-device detection, new-device notifications, concurrent-session limit) are now gated by the new `sessions.enabled` config key instead of `pages.sessions.enabled` — hiding the admin page no longer silently disables the security behavior.
- **Breaking:** the stats widget now counts failures inside active windows only, actual successful logins (not rows), and distinct locked (IP, email) pairs from the history table — matching real-world semantics.
- Failed-attempt counters are incremented atomically in SQL, so concurrent login failures can no longer lose updates under high load.
- The bulk revoke action on the sessions page no longer deletes the current session, and the split `authorize_view` / `authorize_unblock` / `authorize_revoke` page abilities let admins grant read-only or action-specific access.

## v0.4.0 - 2026-08-31

### Added

- Livewire test helpers `assertLoginGuardAttempts`, `assertLoginGuardLocked`, and `assertLoginGuardNotLocked`, mixed into `Livewire\Features\SupportTesting\Testable` for asserting login-guard state in application tests.

### Changed

- **Breaking:** the new-device notification (`sessions.new_device.notifications`) now emails the account owner instead of a static `mail.to` recipient list. The `sessions.new_device.notifications.mail.to` config key is removed; only `mail.queue` remains. Accounts without an email are skipped.

### Removed

- **Breaking:** removed the unused `FilamentLoginGuard` class and the `FilamentLoginGuard` facade alias (skeleton stubs that exposed no API). Use the `LoginGuardService` (resolvable via the container) instead.
