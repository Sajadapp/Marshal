# Privilege boundaries

The core and managed services run unprivileged. Startup/spawn refuse elevated tokens. Privileged hosts and CA operations use a narrow, authenticated, one-shot helper rather than a general elevated command server.

Default unprovisioned builds refuse privileged effects before UAC. They require a separately provisioned matching trusted helper and pairing configuration for privileged operation. Do not weaken authentication to enable these actions.

The helper protocol validates peer identity, operation identity and bounded authorization frames. The client requests identification-level security quality of service. The final effect dispatcher independently requires elevated high integrity before opening system targets. Elevation alone is not authorization.

After dispatch begins, uncertain transport/reply outcomes return `E_RECOVERY_REQUIRED`; inspect actual state before retrying. Failed impersonation reversion aborts before dispatch. Privileged operations and inverses require isolated Windows validation before broader support.

Windows references: https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels ; https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-getnamedpipeserverprocessid ; https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-reverttoself .
