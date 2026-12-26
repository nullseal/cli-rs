//! A web clip, the `html` share type (contract `docs/tasks/html-share/CONTRACT.md`): its sealed body
//! is the container `NSC1`, read by [`read`]; its fragment is shown only after [`clean`].

mod clean;
mod container;
mod list;
mod markup;

pub use clean::clean;
pub use container::{image_type, read};

#[cfg(test)]
pub(crate) mod tests;
