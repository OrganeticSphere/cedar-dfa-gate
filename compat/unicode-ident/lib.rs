#![forbid(unsafe_code)]
#![no_std]
use unicode_xid::*;
pub fn is_xid_continue(c: char) -> bool { c.is_xid_continue() }
pub fn is_xid_start(c: char) -> bool { c.is_xid_start() }
