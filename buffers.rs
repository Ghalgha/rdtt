use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, OnceLock};

static BUFFER_POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();
static BUFFER_2048_POOL: OnceLock<Mutex<Vec<Vec<u8>>>> = OnceLock::new();

fn buffer_pool() -> &'static Mutex<Vec<Vec<u8>>> {
    BUFFER_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

fn buffer_2048_pool() -> &'static Mutex<Vec<Vec<u8>>> {
    BUFFER_2048_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

pub struct SliceBuffer(Vec<u8>);

impl Deref for SliceBuffer {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SliceBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for SliceBuffer {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.0);
        buffer_pool().lock().unwrap().push(buffer);
    }
}

pub fn get_buf() -> SliceBuffer {
    let buffer = buffer_pool()
        .lock()
        .unwrap()
        .pop()
        .unwrap_or_else(|| vec![0; 1600]);
    SliceBuffer(buffer)
}

pub fn put_buf(buffer: SliceBuffer) {
    drop(buffer);
}

pub fn get_buf_2048() -> Vec<u8> {
    buffer_2048_pool()
        .lock()
        .unwrap()
        .pop()
        .unwrap_or_else(|| vec![0; 2048])
}

pub fn put_buf_2048(mut buffer: Vec<u8>) {
    if buffer.capacity() != 2048 {
        return;
    }
    // The buffer was originally allocated with 2048 initialized bytes.
    // truncate() only changes Vec's length; it does not overwrite the bytes.
    // Restore that length without zero-filling the packet tail, matching
    // Go's b[:2048] when a pooled slice is checked out again.
    if buffer.len() < 2048 {
        // SAFETY: every byte in this allocation was initialized when the
        // buffer was created, and Vec::truncate does not modify the backing
        // allocation. The capacity check above guarantees room for 2048.
        unsafe { buffer.set_len(2048) };
    }
    buffer_2048_pool().lock().unwrap().push(buffer);
}
