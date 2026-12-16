# Installer reference catalog

The 2026-12-16 build bundles pending SHA-256 observations for Homebrew HEAD, rustup 1.29.3 (both root URL spellings) and nvm v0.42.0. All four URLs returned the saved bytes when rechecked on December 16. The observations expire on January 15, 2027 UTC. The vulnerable nvm v0.40.3 is excluded.

Until two people sign off, identical bytes remain **Unverified** and different bytes trigger **Review changes**. Either outcome keeps exit code 10 or higher. All three scripts have partial analysis. No action comparison is available. A difference can be a legitimate update.

## Review before release

1. Locate an immutable, independently trusted upstream revision. Check its provenance and read the complete installer, including platform branches and later downloads. Never promote a live inspection result to a reference.
2. Add one record per exact eligible HTTPS URL. Keep slashes, path and nvm version intact. Homebrew HEAD and rustup can change without a URL change. Record the actual reviewed revision for each snapshot.
3. Compute SHA-256 over the reviewed file bytes without newline conversion. Review the ordered action keys against the script, including duplicates. A second person independently checks the source, digest and actions before approval.
4. Set the publication time and run the catalog checks. Confirm the reference remains current at release. Never advertise coverage without an approved current record for that family.

## Version 1 fields

The root contains `version` (1), `published_at`, `revoked` (global SHA-256 strings) and approved `records`. The optional `pending` array stores only `url`, `source`, `revision`, `sha256`, `observed_at` and `expires_at`. Its 30-day maximum starts at capture. Remove a pending observation when promoting or replacing it. Overlapping current entries for one URL prevent a match.

All times are UTC Unix seconds. Each approved record contains these fields.

- `url`, `source` (immutable HTTPS reference link), `revision` and `sha256` (64 hexadecimal digits).
- `reviewer` and `approver` identify distinct people. These identifiers and the revision use 1–128 ASCII letters, digits or characters from `._-@`.
- `reviewed_at` must be at or before publication. `expires_at` is exclusive and at most 30 days after review. An unavailable clock or a time before publication prevents a match.
- `actions_version` (1) and `actions` (up to 64 ordered comparison keys). Use the analyzer's unmasked keys, never display strings. An empty inventory means a reviewed absence of actions.

## Replace or revoke

Replace superseded records instead of leaving overlapping entries. Remove withdrawn entries. To withdraw a digest everywhere, retain its hash in `revoked` across subsequent releases even after expiry. Update `published_at`, repeat review and ship a corrected build. A match establishes byte equality only. It says nothing about later downloads or future responses.

Installed builds use the catalog they shipped with and the local clock. They cannot learn new revocations until updated. Expiry ends a match independently. A compromised build or manipulated clock can invalidate these assumptions.

## Check a candidate offline

From the crate directory, use a reviewed local file with `cargo run --offline --locked --example inventory < reviewed-installer.sh`. Compare the output with the independent review. It prints raw action keys to the terminal, which can include secrets. Use only public, reviewed material. The tool never updates the catalog. For partial coverage, use `actions_version` 0 and an empty list. This disables behavioral comparison while preserving the digest check.

Run `cargo test --locked bundled_catalog_is_well_formed` after editing. Before claiming coverage, check that the chosen records are still in their review window and each target has independent approval.

With the local December review bundle under `references/review/2026-12-16`, run `cargo test --locked --offline --bin yopo-rs replay_pending_installer_urls -- --ignored --nocapture`. This replays the URL-only flow at catalog publication time using saved bytes and a one-byte change. It also checks the excluded nvm version. The review bundle stays outside the build.
