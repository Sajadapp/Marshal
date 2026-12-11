# Install development runtimes

Marshal downloads runtime archives when you request installation. Runtime ZIPs,
executables, databases and caches are not part of the source repository or bundled
with Marshal. Each catalog entry pins one Windows x64 artifact and its SHA-256.

## Before installing

Use an ordinary Windows account and a private writable portable root. Install the
Microsoft Visual C++ v14 x64 Redistributable if absent; Marshal does not install it
or change Windows services, machine PATH, hosts or certificates during runtime
installation. Microsoft instructions:
https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist .

An Internet connection and sufficient disk space for compressed archives,
extraction and database data are required. Download/extraction limits still apply.
The process may use HTTPS_PROXY or HTTP_PROXY environment overrides; it does not
change Windows proxy settings. Downloads retain TLS and SHA-256 verification.

## Desktop

Open the runtime manager and choose **Install Default Stack** for PHP, Apache,
MySQL and Mailpit. Alternatively install individual entries. MariaDB is optional
and uses a separate default port (3307); MySQL uses 3306. Configure other ports
before starting services if they are occupied. Installation prepares configuration
and registers services; start services explicitly afterward.

PHP uses the thread-safe x64 build with its Apache module. Installing PHP refreshes
Marshal-managed Apache configuration; custom Apache configuration is preserved
and may need manual module configuration. Existing php.ini is preserved. Newly
generated php.ini enables available mysqli, PDO MySQL, OpenSSL, cURL, mbstring and
fileinfo extensions using the installed extension directory.

MySQL/MariaDB initialize only empty private data directories. Initial root access
has no password and database networking binds loopback. Set a password before
using real data. An incomplete nonempty initialization is preserved for inspection;
do not delete data or retry blindly. Neither initializer installs a Windows service.
MySQL X Plugin is disabled in the generated configuration to avoid a second
unmanaged listener. Installing another version never migrates existing databases.

## CLI

Use the extracted Marshal executable and the same private root for every command:

```powershell
New-Item -ItemType Directory -Force ./sandbox
./marshal.exe --root ./sandbox catalog list --json
./marshal.exe --root ./sandbox catalog install php --json
./marshal.exe --root ./sandbox catalog install apache --json
./marshal.exe --root ./sandbox catalog install mysql --json
./marshal.exe --root ./sandbox catalog install mailpit --json
```

Start the daemon in one terminal:

```powershell
./marshal.exe --root ./sandbox daemon
```

Then start the desired services from another terminal:

```powershell
./marshal.exe --root ./sandbox start apache --json
./marshal.exe --root ./sandbox start mysql --json
./marshal.exe --root ./sandbox status --json
./marshal.exe --root ./sandbox shutdown --json
```

MariaDB can be installed with `catalog install mariadb`. Do not run two servers on
the same port. CLI exit codes are 0 for success, 1 for a reported operation failure
and 2 for input/startup/transport failures. Check `$LASTEXITCODE` after each command
and stop on a nonzero result; JSON errors also contain `Err`. A checksum failure never authorizes bypassing the
pin. Correct download/proxy access or wait for a reviewed catalog update.

Use the CLI above when no daemon is running to install the stack, then start the
daemon and services. For the desktop, run `./marshal-desktop.exe --root ./sandbox`,
open the runtime manager and install the default stack. No machine PATH setup is
needed. Apache normally uses port 80 and MySQL 3306; change occupied ports in
settings before starting. Open `http://localhost/` for Apache at its default port
after creating an index file in `sandbox/www`. The preview does not create a
WordPress project or configure database passwords automatically.

The VC++ Redistributable is an external prerequisite, not included with Marshal.
Use Microsoft's x64 installer from the linked Microsoft page; restart the app
after installation. Missing VCRUNTIME/MSVCP DLLs can prevent Windows from starting
the process before Marshal can produce JSON. Never download individual DLLs from
third-party sites. This preview has not been tested on a clean machine without
the prerequisite; a check on the current machine does not prove that scenario.

## Catalog and provenance

The embedded catalog is the default. An explicit `--catalog` file or
`<root>/config/catalog.toml` overrides it for operators who maintain reviewed
metadata. Do not copy another user's configuration, registry or database paths.

| Entry | Artifact and checksum provenance |
|---|---|
| Apache 2.4.72 x64 | [Apache Lounge](https://www.apachelounge.com/download/), [publisher SHA-256](https://www.apachelounge.com/download/VS18/binaries/httpd-2.4.72-261209-Win64-VS18.zip.txt) |
| PHP 8.3.37 TS x64 | [Publisher release metadata and SHA-256](https://downloads.php.net/~windows/releases/releases.json) |
| MySQL 8.4.13.1 | [Publisher Windows ZIP and MD5](https://dev.mysql.com/downloads/mysql/8.4.html); SHA-256 independently calculated from the [official HTTPS artifact](https://cdn.mysql.com/Downloads/MySQL-8.4/mysql-8.4.13.1-winx64.zip), with published MD5 also matched; no signature-verification claim |
| MariaDB 11.4.14 | [Publisher SHA-256](https://archive.mariadb.org/mariadb-11.4.14/winx64-packages/sha256sums.txt) |
| Mailpit 1.35.0 | [Publisher release asset digest](https://api.github.com/repos/axllent/mailpit/releases/tags/v1.35.0) |
| Nginx 1.30.9 | SHA-256 independently calculated from the [official HTTPS ZIP](https://nginx.org/download/nginx-1.30.9.zip); [publisher download page](https://nginx.org/en/download.html); no signature-verification claim |
| Node.js 22.24.0 | [Publisher SHA-256](https://nodejs.org/dist/v22.24.0/SHASUMS256.txt) |
| Python 3.14.11 embedded | SHA-256 matches the message digest in the [publisher Sigstore bundle](https://www.python.org/ftp/python/3.14.11/python-3.14.11-embed-amd64.zip.sigstore); bundle signature not independently verified |
| cloudflared 2026.12.0 | Retained [versioned release pin](https://github.com/cloudflare/cloudflared/releases/tag/2026.12.0) |

WPRS is not offered for download because a usable release endpoint was not
established. Previously installed optional WPRS binaries remain discoverable.
Python is the embedded distribution; it does not include pip or a general-purpose
Python installer. Nginx sites are static-only; PHP/FastCGI integration is unsupported.
MySQL migration retains its existing 8.4.3-only support boundary; downloading a
new server does not extend migration compatibility. WordPress installation is a
separate project operation and requires a working PHP/database stack.

Upstream licenses remain upstream licenses. Downloading MySQL/MariaDB does not
relicense them under Marshal's MIT OR Apache-2.0 source license. Review their terms:
https://www.mysql.com/about/legal/licensing/ and
https://mariadb.com/kb/en/mariadb-licenses/ .
