# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

## [v0.2.0] - 2026-11-27

First release of the idtusky fork. Everything up to the fork point, plus:

### Added

- License key issuance per product/customer with a configurable per-license
  device (seat) limit.
- `/v1/activate`, `/v1/validate`, `/v1/deactivate`, `/v1/pubkey` and
  `/v1/revocations` API endpoints, returning Ed25519-signed envelopes clients
  can cache and verify offline for a 7-day grace period.
- Offline activation flow: an air-gapped client generates a request file, an
  admin pastes it into the dashboard, and the resulting signed activation
  file verifies offline for the configured validity window (default 365
  days, `offline_token_days`) or until the license's expiry.
- **Signed revocation list** (`GET /v1/revocations`, downloadable from
  Settings): freeing a seat or revoking a license records an idempotent
  entry, and clients refuse offline tokens whose `issued_at` predates the
  matching `revoked_at`.
- Web dashboard: product and license management, device/seat view with the
  ability to free a seat, license revocation, webhook configuration, the
  signed revocation list, and admin password management.
- HMAC-signed webhooks fired on activation and deactivation, so a vendor can
  wire up their own billing without Seatkey integrating with it directly.
- `democli`, a reference client demonstrating activation, seat-limit
  enforcement, offline verification and revocation-list pulls against a
  running `seatkeyd`.
- Single-binary server (`seatkeyd`) backed by embedded SQLite - no external
  database required to self-host.

### Fixed

- **Device activation oversell race**: the seat-count check and insert now
  run in one transaction (`ActivateDeviceIfSeat`), so concurrent activations
  can never exceed a license's seat limit.
- **Login brute force**: after 5 failed passwords within 15 minutes a client
  is locked out for 15 minutes (HTTP 429 + Retry-After), correct password or
  not; a successful login or a quiet window resets the counter.
- **Missing CSRF protection**: every state-changing dashboard form now carries
  a CSRF token derived from the HttpOnly session cookie; changing the admin
  password invalidates every session.
- **Limits and headers**: per-client rate limiting on the public API and
  login, 1 MiB API body cap and field-length caps, input caps on admin
  forms, strict security headers (nosniff, DENY, CSP without inline
  handlers).
- **Offline activation could not be revoked and lasted 100 years**: now a
  signed revocation list revokes them, and the default window is 365 days
  (configurable).
- Offline activation results travel through a one-shot flash instead of a
  redirect's query string (no leakage into logs/history, no URL-length cap).
- Graceful shutdown on SIGINT/SIGTERM; `democli` refuses a cached license
  issued for a different device.

[Unreleased]: https://github.com/idtusky/seatkey/compare/v0.2.0...HEAD
[v0.2.0]: https://github.com/idtusky/seatkey/compare/v0.1.0...v0.2.0