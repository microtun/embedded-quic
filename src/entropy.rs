//! Randomness supplied by the firmware for each handshake.

mod sealed {
    pub trait Sealed {}
    impl Sealed for () {}
    impl<E> Sealed for Result<(), E> {}
}

/// What a random-fill closure returns: `()` for an infallible source, or
/// `Result<(), E>` for a fallible one, such as `|b| rng.try_fill_bytes(b)`
/// with a [`rand_core::TryCryptoRng`]. On failure the connection is closed
/// without producing packets.
pub trait FillResult: sealed::Sealed {
    #[doc(hidden)]
    fn succeeded(self) -> bool;
}

impl FillResult for () {
    fn succeeded(self) -> bool {
        true
    }
}

impl<E> FillResult for Result<(), E> {
    fn succeeded(self) -> bool {
        self.is_ok()
    }
}
