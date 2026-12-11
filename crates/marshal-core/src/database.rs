//! OS boundary for consistent SQLite maintenance; no native handles cross this API.
use crate::MarshalError;
use std::path::Path;

pub trait SqliteDatabase: Send + Sync {
    fn initialize(&self, path: &Path) -> Result<(), MarshalError>;
    fn backup(&self, source: &Path, destination: &Path) -> Result<(), MarshalError>;
    fn restore(&self, source: &Path, destination: &Path) -> Result<(), MarshalError>;
    fn verify(&self, path: &Path) -> Result<(), MarshalError>;
}
