# Final operational follow-up audit — 2026-12-12

Scope: security reporting, README transfer and reconciliation of final release gates. No application source, dependency, privilege boundary or release artifact changed. This is a focused follow-up to the prior full release audit, not a new independent security certification.

## Verified

- Prepared source began clean at commit ca159f0f948e5b4a195f52132cce63c26db265d6. Repository owner/admin is Sajadapp; repository remains private. Source: https://github.com/Sajadapp/Marshal .
- Actual hosted Windows CI for that commit completed successfully, including formatting, minimum compiler, strict Clippy, workspace tests and all four cargo-deny categories. Source: https://github.com/Sajadapp/Marshal/actions/runs/48898166479 . This reuses successful engineering evidence; no unnecessary full local test rerun is claimed for documentation changes.
- README now has the four requested compact two-color badges. Badge values agree with Cargo.toml and WINDOWS_SUPPORT.md; local link destinations exist. The license badge links to LICENSE-MIT; Apache licensing also remains linked in the README text.
- Private vulnerability reporting GET and enable PUT returned exactly `gh: Not Found (HTTP 404)` at the repository endpoint. No activation or external-reporter usability is established. API: https://docs.github.com/en/rest/private-vulnerability-reporting/private-vulnerability-reporting .

## F11 — RESOLVED (email route)

The harmless verification message MSH-F11-20261212-A was sent to the designated security mailbox on 2026-12-12 at 08:50:16 UTC (12:20:16 Asia/Tehran). A reply from that exact mailbox arrived at 08:52:15 UTC (12:22:15 Asia/Tehran), quoting the same verification identifier and confirming personal responsibility. The connected Gmail thread was read independently and contains both messages; the reply was in the inbox. This establishes an actual round trip, not merely send acceptance. Private message identifiers and sender-account details are retained outside the repository.

The project owner separately confirmed in this task that they personally are responsible for regularly monitoring the mailbox. Monitoring responsibility is owner-attested; no claim of independent continuous monitoring or guaranteed response time is made. Together, actual mailbox receipt/reply and explicit owner responsibility close F11 for this preview's documented security reporting channel.

The README transfer was verified remotely: GitHub README blob f516b2b3f35550a7cc82ec5010c6ececcefb8d4f exactly matched the local committed blob. Documentation links and whitespace checks passed. No application source/dependency changes were made; hosted CI for the unchanged engineering baseline remains successful. Documentation pushes start fresh CI, whose completion is tracked separately.

Private vulnerability reporting remains unverified after HTTP 404; the accepted alternative email route closes F11 without changing repository visibility. No release upload, public publication or broad Windows compatibility certification is claimed.
