type SliceBuffer = Box<Vec<u8>>;

/// Returns a 1600-byte buffer.
pub fn get_buf() -> SliceBuffer {
    Box::new(vec![0; 1600])
}

/// Returns a buffer. Like Go's sync.Pool, the pool is permitted to discard it.
pub fn put_buf(buffer: SliceBuffer) {
    drop(buffer);
}

/// Returns a 2048-byte packet buffer used by the raw TUN downlink path.
pub fn get_buf_2048() -> Vec<u8> {
    vec![0; 2048]
}

/// Returns a packet buffer to the pool only when its capacity is exactly 2048.
/// The pool may discard the buffer, as Go's sync.Pool is allowed to do.
pub fn put_buf_2048(buffer: Vec<u8>) {
    if buffer.capacity() != 2048 {
        return;
    }
    drop(buffer);
}
