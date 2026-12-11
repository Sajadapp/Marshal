# Runtime catalog maintenance verification

Date: 2026-12-11. Scope: isolated Windows x64 source/build/test roots. This is
local runtime installation evidence, not hosted CI or a general release certification.

The catalog and initial setup changes prepare PHP/Apache, MySQL, optional MariaDB,
Mailpit, Nginx, Node.js and embedded Python after verified archive extraction.
The remaining Nginx defect was corrected: registration now passes the generated
configuration using `-c` when present, retaining upstream configuration fallback.
Previously it used the upstream default and attempted port 80 instead of the
configured port. A regression covers both managed and fallback registration.

## Actual verification

- Fresh catalog installation of all nine entries succeeded. PHP/Apache and the
  other ZIPs in this final run were served from an isolated loopback mirror of
  the reviewed official archives; production SHA-256 and extraction checks ran.
  cloudflared used its configured HTTPS endpoint. This does not prove direct
  upstream availability for every entry. Earlier direct MySQL requests timed out
  or returned HTTP 403; no checksum/TLS bypass or invented network success.
- Native MySQL and MariaDB initialized empty disposable data directories, started
  on distinct test ports, and answered `SELECT VERSION(), 1+1`:

  ```text
  mysql 8.4.13    2
  mariadb 11.4.14-MariaDB    2
  MARSHAL_PHP_OK:8.3.37 CURL=yes
  NGINX HTTP OK
  REAL STACK VERIFIED
  SHUTDOWN daemon shutting down
  OWNED DAEMON EXIT 0
  ```

  MySQL's artifact version is 8.4.13.1; its server reports 8.4.13. PHP executed
  through Apache, including cURL. Nginx served the expected static sentinel on
  its configured port. Node.js reported v22.24.0 and Python reported 3.14.11.
  Mailpit's owned SMTP listener started; no SMTP delivery assertion is claimed.
- `cargo test -p marshal-packages --lib --locked --offline`: 32 passed, 0 failed.
- `cargo test -p marshal --test phase7_catalog --locked --offline`: 1 passed.
- Core: 12 passed, 1 optional test ignored; services: 16 passed; desktop state:
  5 passed. No full workspace test claim.
- Workspace formatting and strict workspace/all-target Clippy passed.

## Failures retained

The restricted native run failed with `AH00414: Parent: Unable to create child
stdin pipe` / `Access is denied`, followed by `[WinError 10061] No connection
could be made because the target machine actively refused it`. The same disposable
installation passed the native run outside that sandbox. Its earlier PHP cURL load
warning did not reproduce there; no speculative PHP DLL/configuration change was
made. A new regression initially failed because expected and actual Windows path
separators differed; the fixture now constructs path components consistently.

Only source, metadata, documentation and validation scripts are prepared for Git.
No runtime archive/executable, database, token, test root or log belongs in Git.
Active Marshal/MCP and existing user projects/databases were not changed. Database
root accounts initially have no password and bind loopback; set a password before
using real data. Native clean shutdown and expanded migration support are not
inferred from this smoke test. See [installation and publisher provenance](RUNTIME_INSTALLATION.md).
