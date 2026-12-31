use anyhow::{Context, Result, bail};
use nix::sys::ptrace::{self, AddressType};
use nix::unistd::Pid;
use std::mem::{offset_of, size_of};

use crate::seccomp::bpf::{FilterProgram, MAX_BPF_INSTRUCTIONS, SockFilter};

const COMPAT32_SOCK_FPROG_SIZE: usize = 8;

fn read_child_bytes_vm(pid: Pid, address: usize, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let local_iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote_iov = libc::iovec {
        iov_base: address as *mut libc::c_void,
        iov_len: len,
    };

    let read = unsafe { libc::process_vm_readv(pid.as_raw(), &local_iov, 1, &remote_iov, 1, 0) };
    if read == len as isize {
        Some(buf)
    } else {
        None
    }
}

fn read_child_bytes_ptrace(pid: Pid, address: usize, len: usize) -> Result<Vec<u8>> {
    let word_size = size_of::<libc::c_long>();
    let mut bytes = Vec::with_capacity(len);
    let mut offset = 0usize;

    while offset < len {
        let cur = address
            .checked_add(offset)
            .context("tracee memory read address overflowed")?;
        let aligned = cur & !(word_size - 1);
        let skip = cur - aligned;

        let word = ptrace::read(pid, aligned as AddressType)
            .with_context(|| format!("ptrace read failed at {aligned:#x}"))?;
        let chunk = word.to_ne_bytes();
        let take = (word_size - skip).min(len - offset);
        bytes.extend_from_slice(&chunk[skip..skip + take]);
        offset += take;
    }

    Ok(bytes)
}

fn read_child_bytes(pid: Pid, address: usize, len: usize) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if address == 0 {
        bail!("tracee memory read address is null");
    }
    address
        .checked_add(len - 1)
        .context("tracee memory read range overflowed address space")?;

    if let Some(bytes) = read_child_bytes_vm(pid, address, len) {
        return Ok(bytes);
    }

    read_child_bytes_ptrace(pid, address, len)
}

fn validate_filter_program(len: usize, filter_ptr: usize) -> Result<FilterProgram> {
    if len == 0 {
        bail!("seccomp program length is zero");
    }
    if len > MAX_BPF_INSTRUCTIONS {
        bail!(
            "seccomp program length {} exceeds kernel limit {}",
            len,
            MAX_BPF_INSTRUCTIONS
        );
    }
    if filter_ptr == 0 {
        bail!("seccomp filter pointer is null");
    }

    Ok(FilterProgram { len, filter_ptr })
}

fn read_filter_program_header(pid: Pid, address: usize, compat32: bool) -> Result<FilterProgram> {
    if compat32 {
        let bytes = read_child_bytes(pid, address, COMPAT32_SOCK_FPROG_SIZE)?;
        let len = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        let filter_ptr = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        return validate_filter_program(len, filter_ptr);
    }

    let bytes = read_child_bytes(pid, address, size_of::<libc::sock_fprog>())?;

    let len_offset = offset_of!(libc::sock_fprog, len);
    let ptr_offset = offset_of!(libc::sock_fprog, filter);
    let len_end = len_offset + size_of::<libc::c_ushort>();
    let ptr_end = ptr_offset + size_of::<usize>();

    let len = u16::from_ne_bytes(bytes[len_offset..len_end].try_into().unwrap()) as usize;
    let filter_ptr = usize::from_ne_bytes(bytes[ptr_offset..ptr_end].try_into().unwrap());

    validate_filter_program(len, filter_ptr)
}

pub(crate) fn read_filter_program(
    pid: Pid,
    address: usize,
    compat32: bool,
) -> Result<Vec<SockFilter>> {
    let header = read_filter_program_header(pid, address, compat32)?;
    let byte_len = header
        .len
        .checked_mul(size_of::<libc::sock_filter>())
        .context("seccomp program size overflowed usize")?;
    let bytes = read_child_bytes(pid, header.filter_ptr, byte_len)?;

    let chunks = bytes.chunks_exact(size_of::<libc::sock_filter>());
    debug_assert!(chunks.remainder().is_empty());
    Ok(chunks
        .map(|chunk| SockFilter::from_bytes(chunk.try_into().unwrap()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::read_child_bytes;
    use nix::unistd::Pid;

    #[test]
    fn read_child_bytes_rejects_null_and_overflowing_ranges() {
        let pid = Pid::from_raw(1);
        assert!(read_child_bytes(pid, 0, 8).is_err());
        assert!(read_child_bytes(pid, usize::MAX - 3, 8).is_err());
        assert!(read_child_bytes(pid, 0, 0).unwrap().is_empty());
    }
    #[test]
    fn filter_program_header_reads_only_len_and_pointer_bytes() {
        let len = 1u16;
        #[cfg(target_pointer_width = "64")]
        let filter_ptr = 0x1122_3344_5566_7788usize;
        #[cfg(target_pointer_width = "32")]
        let filter_ptr = 0x1122_3344usize;
        let mut bytes = vec![0x41u8; std::mem::size_of::<libc::sock_fprog>()];

        let len_offset = std::mem::offset_of!(libc::sock_fprog, len);
        let ptr_offset = std::mem::offset_of!(libc::sock_fprog, filter);

        bytes[len_offset..len_offset + std::mem::size_of::<u16>()]
            .copy_from_slice(&len.to_ne_bytes());
        bytes[ptr_offset..ptr_offset + std::mem::size_of::<usize>()]
            .copy_from_slice(&filter_ptr.to_ne_bytes());

        let parsed_len =
            u16::from_ne_bytes(bytes[len_offset..len_offset + 2].try_into().unwrap()) as usize;
        let parsed_ptr = usize::from_ne_bytes(
            bytes[ptr_offset..ptr_offset + std::mem::size_of::<usize>()]
                .try_into()
                .unwrap(),
        );

        assert_eq!(parsed_len, 1);
        assert_eq!(parsed_ptr, filter_ptr);
    }
}
