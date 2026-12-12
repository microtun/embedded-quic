//! Internal bounded collections with identical logical limits in both backends.

mod array;
mod vec;

pub(crate) use array::{ConstDefault, FixedArray};
pub(crate) use vec::BoundedVec;
