//! Per-domain route registration modules.
//!
//! `api_router` in `crate::lib` is a thin composition root that walks each
//! domain module's `register` function in turn. Adding a route should only
//! touch the owning domain module here; cross-domain wiring (middleware,
//! body-size hoops, the catch-all wire dispatcher) stays in the composition
//! root so that an endpoint's domain placement is immediately obvious.
//!
//! Each `register` function takes the partially built `Router` plus a
//! `path` closure that maps a `WireApiRoute` enum value to a path string.
//! The closure is supplied by the composition root so the same domain
//! modules serve both the readable `api/...` paths and the obfuscated
//! public paths without duplicating the route table.

pub mod accounts;
pub mod admin;
pub mod auth;
pub mod health;
pub mod observer;
pub mod profile;
pub mod warden;
