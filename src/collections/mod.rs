//! Internal bounded collections with identical logical limits in both backends.

mod deque;
mod vec;

pub(crate) use deque::BoundedDeque;
pub(crate) use vec::BoundedVec;
