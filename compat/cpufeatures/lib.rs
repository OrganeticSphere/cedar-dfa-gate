#![forbid(unsafe_code)]
//! Request portable software hashing only.
#[macro_export]
macro_rules! new {
    ($module:ident, $($feature:literal),+ $(,)?) => {
        mod $module {
            pub fn get() -> bool { false }
        }
    };
}
