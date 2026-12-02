use embedded_quic::{Connection, Instant};

#[test]
fn const_initialized_connection_is_idle() {
    // Const initialization is supported; object representation is not inspected.
    const IDLE: Connection<'static, 4, 2048> = Connection::new();
    let mut c = IDLE;
    assert!(!c.is_established());
    assert!(c.is_closed());
    assert!(c.close_reason().is_none());
    assert!(c.alpn().is_empty());
    assert_eq!(c.stats().cwnd, 0);
    assert!(c.poll_event().is_none());
    assert!(c.poll_timeout().is_none());
    let mut out = [0; 1200];
    assert!(c.poll_transmit(Instant(0), &mut out).is_none());
}

#[test]
fn tuned_connections_and_stores_are_const_initializable() {
    use embedded_quic::{ArrayStore, Config, Endpoint, bitmap_bytes};
    const B: usize = 513;
    const P: usize = 24;
    const M: usize = bitmap_bytes(B);
    type Compact = Connection<'static, 1, B, P, M>;
    type Store = ArrayStore<'static, u8, 1, 1, B, P, M>;
    const IDLE: Compact = Compact::new();
    const STORE: Store = Store::new();
    static ALPN: [&[u8]; 1] = [b"test"];
    static CONFIG: Config<'static> = Config::new(&ALPN);
    let c = IDLE;
    assert!(c.is_closed());
    let mut ep: Endpoint<'static, u8, Store, 1, B, P, M> = Endpoint::new(&CONFIG, STORE);
    assert!(ep.poll_event().is_none());
    assert!(core::mem::size_of::<Compact>() < core::mem::size_of::<Connection<'static>>());
    #[cfg(feature = "alloc")]
    {
        use embedded_quic::HeapStore;
        type Heap = HeapStore<'static, u8, 1, B, P, M>;
        let mut ep: Endpoint<'static, u8, Heap, 1, B, P, M> = Endpoint::new(&CONFIG, Heap::new(1));
        assert!(ep.poll_event().is_none());
    }
}

#[test]
#[should_panic(expected = "need at least 4 normal sent-packet slots")]
fn undersized_packet_table_is_rejected() {
    let _ = Connection::<1, 64, 19, 8>::new();
}
