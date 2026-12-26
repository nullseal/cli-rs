//! A web clip, the `html` share type (contract `docs/tasks/html-share/CONTRACT.md`): its sealed body
//! is the container `NSC1`, read by [`read`].

mod container;
mod list;

pub use container::{image_type, read};

#[cfg(test)]
pub(crate) mod tests;
