//! A web clip, the `html` share type (contract `docs/tasks/html-share/CONTRACT.md`): its sealed body
//! is the container `NSC1`, read by [`read`], which also judges the form of its fragment; what `get`
//! saves of it is [`document`], whose fragment has been cleaned.

mod clean;
mod container;
mod document;
mod form;
mod list;
mod markup;
mod pixels;

#[cfg(test)]
pub use clean::clean;
pub use container::read;
#[cfg(test)]
pub use container::{judge, Clip, Refusal};
#[cfg(test)]
pub use pixels::shown_types;
pub use document::document;

#[cfg(test)]
mod form_tests;
#[cfg(test)]
mod pixels_tests;
#[cfg(test)]
pub(crate) mod tests;
