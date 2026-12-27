//! A web clip, the `html` share type (contract `docs/tasks/html-share/CONTRACT.md`): its sealed body
//! is the container `NSC1`, read by [`read`]; what `get` saves of it is [`document`], whose fragment
//! has been cleaned.

mod clean;
mod container;
mod document;
mod form;
mod list;
mod markup;

#[cfg(test)]
pub use clean::clean;
pub use container::read;
#[cfg(test)]
pub use container::{image_type, judge, shown_types, Clip, Refusal};
pub use document::document;

#[cfg(test)]
mod form_tests;
#[cfg(test)]
pub(crate) mod tests;
