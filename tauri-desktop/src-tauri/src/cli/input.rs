//! Own stdin's application buffer so consumed credentials can be erased even
//! when the headless service keeps running. No process-global Stdin buffer.
use std::io::{self, BufRead, Read};
use zeroize::{Zeroize, Zeroizing};
pub struct Input<R> {
    reader: R,
    buffer: Zeroizing<Vec<u8>>,
    position: usize,
    end: usize,
}
impl<R: Read> Input<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buffer: Zeroizing::new(vec![0; 65536]),
            position: 0,
            end: 0,
        }
    }
}
impl<R: Read> Read for Input<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let bytes = self.fill_buf()?;
        let size = out.len().min(bytes.len());
        out[..size].copy_from_slice(&bytes[..size]);
        self.consume(size);
        Ok(size)
    }
}
impl<R: Read> BufRead for Input<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.position == self.end {
            self.buffer.as_mut_slice().zeroize();
            self.end = self.reader.read(&mut self.buffer)?;
            self.position = 0;
        }
        Ok(&self.buffer[self.position..self.end])
    }
    fn consume(&mut self, size: usize) {
        let end = self.end.min(self.position.saturating_add(size));
        self.buffer[self.position..end].zeroize();
        self.position = end;
    }
}
impl Input<std::fs::File> {
    #[cfg(unix)]
    pub fn stdin() -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        let fd = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::new(unsafe { std::fs::File::from_raw_fd(fd) }))
    }
    #[cfg(windows)]
    pub fn stdin() -> io::Result<Self> {
        use std::os::windows::io::FromRawHandle;
        use windows::Win32::{
            Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE},
            System::{
                Console::{GetStdHandle, STD_INPUT_HANDLE},
                Threading::GetCurrentProcess,
            },
        };
        let mut handle = HANDLE::default();
        let process = unsafe { GetCurrentProcess() };
        unsafe {
            DuplicateHandle(
                process,
                GetStdHandle(STD_INPUT_HANDLE).map_err(io::Error::other)?,
                process,
                &mut handle,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .map_err(io::Error::other)?;
        Ok(Self::new(unsafe {
            std::fs::File::from_raw_handle(handle.0)
        }))
    }
    #[cfg(not(any(unix, windows)))]
    pub fn stdin() -> io::Result<Self> {
        Err(io::Error::other("Stdin natif indisponible"))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_consumed_password_is_wiped_before_the_next_json_record() {
        let mut input = Input::new(std::io::Cursor::new(
            b"synthetic-password\n{\"title\":\"fixture\"}",
        ));
        let mut password = Zeroizing::new(String::with_capacity(128));
        input.read_line(&mut password).unwrap();
        assert_eq!(&*password, "synthetic-password\n");
        assert!(input.buffer[..input.position].iter().all(|b| *b == 0));
        let mut record = Zeroizing::new(String::new());
        input.read_to_string(&mut record).unwrap();
        assert_eq!(&*record, "{\"title\":\"fixture\"}");
        assert!(input.buffer.iter().all(|b| *b == 0));
    }
}
