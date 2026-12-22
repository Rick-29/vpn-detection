#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use vpn_detection::{Category, DatabaseInfo, Dataset, Source};

pub fn info(id: &str, category: Category) -> DatabaseInfo {
    DatabaseInfo::new(id, category).unwrap()
}

pub fn memory(id: &str, category: Category, list: &str) -> Source {
    Source::Memory(Dataset::parse(info(id, category), list).unwrap())
}

/// Minimal HTTP server: answers every request with the current `(status, body)`.
/// Sends `ETag: "v1"` and answers 304 to a matching `If-None-Match`.
pub fn serve(response: Arc<Mutex<(u16, String)>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut cached = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                let line = line.to_ascii_lowercase();
                cached |= line.starts_with("if-none-match:") && line.contains("\"v1\"");
            }
            let (mut status, mut body) = response.lock().unwrap().clone();
            if cached && status == 200 {
                (status, body) = (304, String::new());
            }
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}
