//! Reads and non-creating writes for Device and EventSubscription.

mod device;
mod event_subscription;
mod patch;
mod read;
mod resource;
mod write;

pub(crate) use read::{get, list, search};
pub(crate) use resource::AuxiliaryResource;
pub(crate) use write::{create, create_record, delete, delete_record, mutate_record, update};
