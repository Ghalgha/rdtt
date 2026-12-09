type SliceBuffer = Box<Vec<u8>>;

pub fn get_buf() -> SliceBuffer {
    Box::new(vec![0; 1600])
}

pub fn put_buf(_buffer: SliceBuffer) {}

pub fn get_buf_2048() -> Vec<u8> {
    vec![0; 2048]
}

pub fn put_buf_2048(buffer: Vec<u8>) {
    if buffer.capacity() != 2048 {
        return;
    }
    drop(buffer);
}
