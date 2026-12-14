use std::{
    ffi::CStr,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
};

const TUN_DEVICE_PATH: &str = "/dev/net/tun";

pub struct TunDevice {
    file: File,
    name: String,
}

impl TunDevice {
    pub fn create(name: &str) -> io::Result<Self> {
        // Linux interface names must fit into IFNAMSIZ,
        // including the terminating NUL byte.
        if name.is_empty() || !name.is_ascii() || name.len() >= libc::IFNAMSIZ as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid TUN interface name",
            ));
        }

        // Open the kernel TUN device
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(TUN_DEVICE_PATH)?;

        // Prepare the Linux interface req structure.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };

        //Copy the req interface name into ifr_name
        for (destination, source) in request
            .ifr_name
            .iter_mut()
            .zip(name.as_bytes().iter().copied())
        {
            *destination = source as libc::c_char;
        }

        // Configure a Layer 3 TUN interface.
        // IFF_NO_PI disables the extra 4-byte packet information header.
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;

        // Ask the kernel to create or attach the TUN interface.
        let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };

        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        // The kernel writes the actual interface name back into ifr_name.
        let actual_name = unsafe { CStr::from_ptr(request.ifr_name.as_ptr()) }
            .to_string_lossy()
            .into_owned();

        Ok(Self {
            file,
            name: actual_name,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn into_file(self) -> File {
        self.file
    }

    // Read one complete IP packet from the TUN interface
    pub fn read_packet(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }

    //Inject one IP packet into kernel
    pub fn write_packet(&mut self, packet: &[u8]) -> io::Result<usize> {
        let written = self.file.write(packet)?;

        // A TUN write represent one packet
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
