# ADR-0017 — Download-on-install runtime catalog

Status: accepted for owner-authorized catalog maintenance, 2026-12-11.

The source repository contains code and embedded versioned runtime metadata only.
Marshal binaries belong in GitHub Releases. Upstream runtime archives are fetched
when the user installs them; archives, executables, caches and user data do not
belong in Git. Keep one reviewed version per supported catalog entry.

Every installable entry uses a direct HTTPS artifact URL and a reviewed SHA-256
pin. Prefer publisher checksum metadata; where unavailable, record the official
HTTPS artifact used to establish the reviewed pin without calling that a publisher
signature. Do not enable unverified entries or bypass checksum/extraction checks.
An unavailable upstream project is not advertised as an installable runtime.

Catalog HTTP honors process-local HTTPS_PROXY/HTTP_PROXY overrides without
mutating Windows proxy settings. Loopback test servers bypass proxy overrides.
Use bounded connect/read/overall timeouts and retain TLS/checksum validation.
Ureq agent configuration: https://docs.rs/ureq/2.12.1/ureq/struct.AgentBuilder.html .

Catalog installation must prepare usable local configuration and register services
after configuration exists. PHP changes must refresh managed Apache integration;
custom configuration remains preserved. Database initialization is confined to a
new empty, private data directory, binds loopback and must not install a Windows
service. Never initialize or modify the owner's existing database.

MySQL and MariaDB are independently downloaded upstream products with their own
licenses, not dependencies redistributed under Marshal's source license. They
are alternative database services; MariaDB defaults to a separate local port.

Use an isolated source copy, build directory and portable test root. Tests may
start only their own processes on dynamically selected ports and must clean up
their own process trees. Do not call or change the active Marshal/MCP installation.

Publisher references: https://www.apachelounge.com/download/ ;
https://downloads.php.net/~windows/releases/releases.json ;
https://dev.mysql.com/downloads/mysql/ ; https://archive.mariadb.org/ ;
https://nodejs.org/dist/ ; https://www.python.org/downloads/windows/ ;
https://nginx.org/en/download.html ; https://github.com/axllent/mailpit/releases .
