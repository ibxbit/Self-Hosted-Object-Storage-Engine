//! VaultMesh — Self-Hosted Object Storage Engine.
//!
//! This crate exposes the library surface for the VaultMesh server.
//! Subsequent modules will be re-exported here as they are implemented.

pub mod api;
pub mod app;
pub mod auth;
pub mod cli;
pub mod config;
pub mod db;
pub mod error;
pub mod ingest;
pub mod middleware;
pub mod observability;
pub mod security;
pub mod services;
pub mod storage;
pub mod workers;

pub const APP_NAME: &str = "vaultmesh";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
