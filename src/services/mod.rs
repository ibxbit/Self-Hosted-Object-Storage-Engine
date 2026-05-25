//! Service layer: domain operations called by HTTP handlers.

pub mod audit;
pub mod batch_service;
pub mod bucket_service;
pub mod config_center;
pub mod lifecycle;
pub mod listing_service;
pub mod multipart_service;
pub mod object_service;
pub mod quota;
pub mod tiering;
pub mod versioning_service;
