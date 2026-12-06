use std::sync::{Mutex, OnceLock};

type SliceBuffer = Box<Vec<u8>>;

static BUF_POOL: OnceLock<Mutex<Vec<SliceBuffer>>> = OnceLock::new();
static BUF_2048_POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

fn buf_pool() -> &'static Mutex<Vec<SliceBuffer>> {
    BUF_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

fn buf_2048_pool() -> &'static Mutex<Vec<Vec<u8>>> {
    BUF_2048_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

/// Returns a pooled 1600-byte buffer.
///
/// The boxed vector represents the pointer to a slice header returned by the
/// original Go implementation.
pub fn get_buf() -> SliceBuffer {
    buf_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop()
        .unwrap_or_else(|| Box::new(vec![0; 1600]))
}

/// Returns a buffer to the pool.
pub fn put_buf(buffer: SliceBuffer) {
    buf_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(buffer);
}

/// Returns a 2048-byte packet buffer used by the raw TUN downlink path.
pub fn get_buf_2048() -> Vec<u8> {
    let mut buffer = buf_2048_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop()
        .unwrap_or_else(|| vec![0; 2048]);
    buffer.resize(2048, 0);
    buffer
}

/// Returns a packet buffer to the pool only when its capacity is exactly 2048.
pub fn put_buf_2048(mut buffer: Vec<u8>) {
    if buffer.capacity() != 2048 {
        return;
    }
    buffer.resize(2048, 0);
    buf_2048_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(buffer);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_pool_returns_1600_byte_buffer() {
        let buffer = get_buf();
        assert_eq!(buffer.len(), 1600);
        put_buf(buffer);
    }

    #[test]
    fn packet_pool_returns_2048_byte_buffer() {
        let buffer = get_buf_2048();
        assert_eq!(buffer.len(), 2048);
        put_buf_2048(buffer);
    }

    #[test]
    fn packet_pool_rejects_other_capacities() {
        put_buf_2048(vec![0; 1024]);
        let buffer = get_buf_2048();
        assert_eq!(buffer.len(), 2048);
    }
}
