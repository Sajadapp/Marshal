//! Windows 10/11 implementations of the Marshal OS abstraction traits.
//! All Win32 FFI in the workspace lives in this crate.

mod desktop_os;
mod dpapi;
mod env;
mod helper_acl;
mod helper_effects;
mod helper_pairing;
mod helper_protocol;
mod integrity;
pub use helper_protocol::{run_system_operation, serve_system_operation};
mod ipc;
mod ipc_identity;
mod ipc_io;
pub use integrity::require_unprivileged_process;
mod ownership;
mod pairing_anchor;
mod pairing_policy;
mod pairing_review;
mod pairing_review_io;
mod pairing_review_store;
mod path;
pub use pairing_review::{review_pairing_build, review_signed_pairing_build};
mod ports;
mod process;
mod proxy;
mod sqlite;
mod trust;
mod tunnel;
pub use sqlite::WindowsSqliteDatabase;

pub use desktop_os::{
    flush_dns_cache, format_windows_args, hosts_contains_domain, hosts_contains_domain_in_file,
    launch_heidisql, launch_notepad_pp, launch_terminal, local_ipv4, open_explorer,
    open_file_in_editor, open_in_code_editor, open_url, resolve_system_helper_exe,
    run_elevated_system_helper, run_elevated_system_helper_checked, run_netstat, system_hosts_path,
    windows_ui_fonts, WindowsStartupRegistry,
};
pub use dpapi::WindowsDataProtector;
pub use env::WindowsEnvironmentBuilder;
pub use ipc::{new_token, WindowsNamedPipe};
pub use ownership::WindowsEngineOwnership;
pub use path::WindowsPathPolicy;
pub use ports::{
    diagnose_port_conflict, find_next_free_port, PortConflictDiagnostic, WindowsPortInspector,
};
pub use process::{
    read_capture, CompositeStopStrategy, ConsoleCtrlBreakStrategy, StopSignalFileStrategy,
    WindowsSupervisor,
};
pub use proxy::{
    ensure_local_proxy_bypass, is_system_proxy_or_pac_active, merge_proxy_override,
    normalize_proxy_server, read_windows_system_proxy,
};
pub use trust::{is_root_ca_trusted, BrokerTrustStore, WindowsTrustStore};
pub use tunnel::{
    extract_trycloudflare_url, find_cloudflared_exe, LanPreviewManager, TunnelManager,
};
