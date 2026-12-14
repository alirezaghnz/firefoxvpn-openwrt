use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::AsRawFd,
};

use tokio::io::unix::AsyncFd;

use super::device::TunDevice;

/// Async adapter for the Linux TUN file descriptor.
///
/// AsyncFd requires the underlying descriptor to be non-blocking.
pub struct AsyncTunDevice {
    io: AsyncFd<File>,
    name: String,
}

impl AsyncTunDevice {
    pub fn create(name: &str) -> io::Result<Self> {
        // Reuse the existing TUN creation and ioctl implementation.
        let tun = TunDevice::create(name)?;

        let actual_name = tun.name().to_owned();
        let file = tun.into_file();

        // Enable O_NONBLOCK before registering the descriptor with Tokio.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };

        if flags < 0 {
            return Err(io::Error::last_os_error());
        }

        let result =
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };

        if result < 0 {
            return Err(io::Error::last_os_error());
        }

        let async_fd = unsafe { AsyncFd::register(file) }.map_err(io::Error::from)?;

        Ok(Self {
            io: async_fd,
            name: actual_name,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read one complete IP packet from TUN.
    pub async fn read_packet(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut readiness = self.io.readable().await?;

            match readiness.try_io(|inner| {
                let mut file = inner.get_ref();
                file.read(buffer)
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one complete IP packet into TUN.
    pub async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        let written = loop {
            let mut readiness = self.io.writable().await?;

            match readiness.try_io(|inner| {
                let mut file = inner.get_ref();
                file.write(packet)
            }) {
                Ok(result) => break result?,
                Err(_would_block) => continue,
            }
        };

        // A TUN write represents exactly one packet.
        if written != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!(
                    "Incomplete TUN packet write: {written}/{} bytes",
                    packet.len()
                ),
            ));
        }

        Ok(written)
    }
}
