pub mod entry;
pub mod utils;

pub trait ErrorKind {
    fn kind(&self) -> &'static str;
    fn reason(&self) -> &'static str;
}
