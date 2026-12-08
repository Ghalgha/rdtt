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

pub fn get_buf() -> SliceBuffer {
    buf_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop()
        .unwrap_or_else(|| Box::new(vec![0; 1600]))
}

pub fn put_buf(buffer: SliceBuffer) {
    buf_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(buffer);
}

pub fn get_buf_2048() -> Vec<u8> {
    let mut buffer = buf_2048_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop()
        .unwrap_or_else(|| vec![0; 2048]);
    // The pooled buffer was initialized to 2048 bytes; restore its slice length without clearing retained bytes.
    unsafe { buffer.set_len(2048) };
    buffer
}

pub fn put_buf_2048(buffer: Vec<u8>) {
    if buffer.capacity() != 2048 {
        return;
    }
    buf_2048_pool()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(buffer);
}
