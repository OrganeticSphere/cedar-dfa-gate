#![forbid(unsafe_code)]
//! No stack probe. Inputs are limited to shallow, generated policies.
pub fn remaining_stack() -> Option<usize> { None }
