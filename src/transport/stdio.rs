use super::{process_in, Disposition, GatewayPipeline};
use futures_util::StreamExt;
use std::{ffi::OsString, process::Stdio};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    process::Command,
    sync::Mutex,
};
use tokio_util::codec::{FramedRead, LinesCodec};

const MAX_LINE: u64 = 16 * 1024 * 1024;

// Tokio stdin uses a blocking read that can hold runtime shutdown open after
// the child exits. A detached reader lets the CLI exit even with stdin open.
fn stdin_lines() -> tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
    use std::io::{BufRead, Error, ErrorKind, Read};
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        loop {
            let mut line = Vec::new();
            match input
                .by_ref()
                .take(MAX_LINE + 1)
                .read_until(b'\n', &mut line)
            {
                Ok(0) => break,
                Ok(n) if n as u64 > MAX_LINE => {
                    let _ = tx.blocking_send(Err(Error::new(
                        ErrorKind::InvalidData,
                        "oversize MCP frame",
                    )));
                    break;
                }
                Ok(_) => {
                    if tx.blocking_send(Ok(line)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    break;
                }
            }
        }
    });
    rx
}

async fn write_line(writer: &mut (impl AsyncWrite + Unpin), line: &[u8]) -> std::io::Result<()> {
    writer.write_all(line).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}
pub async fn wrap(command: &[OsString], pipeline: &dyn GatewayPipeline) -> anyhow::Result<()> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("missing command"))?;
    crate::sandbox::reject_world_writable_path_env()?;
    let resolved = crate::sandbox::resolve_program(program)?;
    pipeline.verify_child_binary(&resolved)?;
    let mut cmd = Command::new(&resolved);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    pipeline.session_opened_for(None, "default");
    pipeline.configure_child(&mut cmd)?;
    let mut child = cmd.spawn()?;
    let mut sink = child.stdin.take().unwrap();
    let codec = LinesCodec::new_with_max_length(MAX_LINE as usize);
    let mut responses = FramedRead::new(child.stdout.take().unwrap(), codec);
    let mut requests = stdin_lines();
    let output = Mutex::new(tokio::io::stdout());
    let send = async {
        while let Some(line) = requests.recv().await {
            match process_in(pipeline, &line?, Some("default")).await {
                Disposition::Forward(bytes) => write_line(&mut sink, &bytes).await?,
                Disposition::Reply(value) => {
                    write_line(&mut *output.lock().await, value.to_string().as_bytes()).await?
                }
                Disposition::Drop => {}
            }
        }
        drop(sink);
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut overlap = String::new();
        while let Some(line) = responses.next().await {
            let (bytes, tail) =
                pipeline.response_overlap(line?.into_bytes(), Some("default"), None, &overlap)?;
            overlap = tail;
            write_line(&mut *output.lock().await, &bytes).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::pin!(receive);
    tokio::select! {
    result=send=>{result?;receive.await?;}
    result=&mut receive=>{result?;}
    }
    anyhow::ensure!(child.wait().await?.success(), "child exited unsuccessfully");
    Ok(())
}
