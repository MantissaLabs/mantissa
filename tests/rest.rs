#![allow(clippy::unwrap_used)]

#[macro_use]
mod common;

#[path = "rest/agents.rs"]
mod agents;
#[path = "rest/auth.rs"]
mod auth;
#[path = "rest/clusters.rs"]
mod clusters;
#[path = "rest/harness.rs"]
mod harness;
#[path = "rest/health.rs"]
mod health;
#[path = "rest/ingress.rs"]
mod ingress;
#[path = "rest/jobs.rs"]
mod jobs;
#[path = "rest/networks.rs"]
mod networks;
#[path = "rest/nodes.rs"]
mod nodes;
#[path = "rest/sandboxes.rs"]
mod sandboxes;
#[path = "rest/scheduler.rs"]
mod scheduler;
#[path = "rest/secrets.rs"]
mod secrets;
#[path = "rest/service_exec.rs"]
mod service_exec;
#[path = "rest/services.rs"]
mod services;
#[path = "rest/tasks.rs"]
mod tasks;
#[path = "rest/volumes.rs"]
mod volumes;
