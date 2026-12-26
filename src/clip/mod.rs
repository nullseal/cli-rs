//! A web clip, the `html` share type (contract `docs/tasks/html-share/CONTRACT.md`): its sealed body
//! is the container `NSC1`, read by [`read`]; what `get` saves of it is [`document`], whose fragment
//! has been cleaned.

mod clean;
mod container;
mod document;
mod list;
mod markup;
mod shown;

#[cfg(test)]
pub use clean::clean;
pub use container::read;
#[cfg(test)]
pub use container::{image_type, Clip};
pub use document::document;

#[cfg(test)]
pub(crate) mod tests;
