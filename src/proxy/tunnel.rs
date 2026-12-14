use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proxy::http2::Http2Tunnel;

/// Maximum amount of local TCP data read at once.
const BUFFER_SIZE: usize = 16 * 1024;

/// Forward local TCP data into the HTTP/2 CONNECT stream.
async fn forward_to_proxy<R>(
    mut reader: R,
    mut sender: h2::SendStream<Bytes>,
) -> Result<u64, String>
where
    R: AsyncRead + Unpin,
{
    let mut total = 0u64;

    loop {
        let mut buffer = BytesMut::with_capacity(BUFFER_SIZE);

        let count = reader
            .read_buf(&mut buffer)
            .await
            .map_err(|error| format!("Local TCP read failed: {error}"))?;

        if count == 0 {
            sender
                .send_data(Bytes::new(), true)
                .map_err(|error| format!("Failed to close HTTP/2 send stream: {error}"))?;

            break;
        }

        while !buffer.is_empty() {
            let remaining = buffer.len();

            sender.reserve_capacity(remaining);

            let capacity = std::future::poll_fn(|cx| sender.poll_capacity(cx))
                .await
                .ok_or_else(|| "HTTP/2 send stream closed".to_string())?
                .map_err(|error| format!("HTTP/2 capacity error: {error}"))?;

            if capacity == 0 {
                continue;
            }

            let chunk_size = capacity.min(remaining);

            // Split w/o copying the underlying data.
            let chunk = buffer.split_to(chunk_size).freeze();

            sender
                .send_data(chunk, false)
                .map_err(|error| format!("HTTP/2 send failed: {error}"))?;

            total += chunk_size as u64;
        }
    }
    Ok(total)
}

/// Forward HTTP/2 CONNECT response data to local TCP.
async fn forward_to_local<W>(mut receiver: h2::RecvStream, mut writer: W) -> Result<u64, String>
where
    W: AsyncWrite + Unpin,
{
    let mut total = 0u64;

    while let Some(chunk) = receiver.data().await {
        let chunk = chunk.map_err(|error| format!("HTTP/2 receive failed: {error}"))?;

        writer
            .write_all(&chunk)
            .await
            .map_err(|error| format!("Local TCP write failed: {error}"))?;

        total += chunk.len() as u64;

        receiver
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(|error| format!("HTTP/2 flow-control error: {error}"))?;
    }

    writer
        .shutdown()
        .await
        .map_err(|error| format!("Local TCP write shutdown failed: {error}"))?;

    Ok(total)
}

/// Bridge a TCP connection to an established HTTP/2 CONNECT tunnel.
pub async fn relay<S>(local_stream: S, mut tunnel: Http2Tunnel) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (local_reader, local_writer) = tokio::io::split(local_stream);

    let send_stream = tunnel
        .send_stream
        .take()
        .ok_or("HTTP/2 send stream is missing")?;

    let recv_stream = tunnel
        .recv_stream
        .take()
        .ok_or("HTTP/2 receive stream is missing")?;

    let upload = forward_to_proxy(local_reader, send_stream);
    let download = forward_to_local(recv_stream, local_writer);

    let (sent, received) = tokio::try_join!(upload, download)?;

    log::debug!("TCP tunnel upload completed: {sent} bytes");
    log::debug!("TCP tunnel download completed: {received} bytes");

    Ok(())
}
