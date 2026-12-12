# Final operational follow-up audit — 2026-12-12

Scope: security reporting, README transfer and reconciliation of final release gates. No application source, dependency, privilege boundary or release artifact changed. This is a focused follow-up to the prior full release audit, not a new independent security certification.

## Verified

- Prepared source began clean at commit ca159f0f948e5b4a195f52132cce63c26db265d6. Repository owner/admin is Sajadapp; repository remains private. Source: https://github.com/Sajadapp/Marshal .
- Actual hosted Windows CI for that commit completed successfully, including formatting, minimum compiler, strict Clippy, workspace tests and all four cargo-deny categories. Source: https://github.com/Sajadapp/Marshal/actions/runs/48898166479 . This reuses successful engineering evidence; no unnecessary full local test rerun is claimed for documentation changes.
- README now has the four requested compact two-color badges. Badge values agree with Cargo.toml and WINDOWS_SUPPORT.md; local link destinations exist. The license badge links to LICENSE-MIT; Apache licensing also remains linked in the README text.
- Private vulnerability reporting GET and enable PUT returned exactly `gh: Not Found (HTTP 404)` at the repository endpoint. No activation or external-reporter usability is established. API: https://docs.github.com/en/rest/private-vulnerability-reporting/private-vulnerability-reporting .

## F11 — PARTIALLY RESOLVED

The owner-designated mailbox is documented in SECURITY.md. A harmless message with verification identifier MSH-F11-20261212-A was sent using the connected Gmail account to that mailbox on 2026-12-12 at 08:50:16 UTC. The sending service returned a message/thread identifier. A subsequent thread read showed only the sent message, not an acknowledgement. Private message metadata is intentionally omitted from the repository.

The project owner explicitly confirmed in this task on 2026-12-12 that they personally are responsible for regularly monitoring the mailbox. This is owner attestation, not an independent long-term observation. Actual test-message receipt still must be confirmed by a reply from the designated mailbox before F11 can be closed. A sent message is not proof of delivery or monitoring. No response guarantee or ongoing unattended monitoring is invented. This audit does not authorize public publication or certify broad Windows compatibility.
