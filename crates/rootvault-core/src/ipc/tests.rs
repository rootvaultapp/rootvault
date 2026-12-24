//! What `browser.rs` and the native host rely on, on every system.

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::time::Duration;

use super::*;

const SOON: Option<Duration> = Some(Duration::from_secs(10));

#[test]
fn both_directions_at_once() {
    // More than any buffer in between holds, so both writers wait for their readers.
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let (a, b) = Stream::pair().unwrap();
    std::thread::scope(|s| {
        for end in [&a, &b] {
            let (data, mut writer, mut reader) = (&data, end, end);
            s.spawn(move || writer.write_all(data).unwrap());
            s.spawn(move || {
                let mut got = vec![0; data.len()];
                reader.read_exact(&mut got).unwrap();
                assert!(got == *data);
            });
        }
    });
}

#[test]
fn what_was_written_arrives_before_the_end() {
    // The connecting end first, then the listening end: on Windows they differ.
    for swap in [false, true] {
        let (a, b) = Stream::pair().unwrap();
        let (mut a, mut b) = if swap { (b, a) } else { (a, b) };
        a.write_all(b"last words").unwrap();
        a.shutdown(Shutdown::Both).unwrap();
        b.set_read_timeout(SOON).unwrap();
        let mut got = String::new();
        b.read_to_string(&mut got).unwrap();
        assert_eq!(got, "last words");
        assert!(b.write_all(b"too late").is_err());
    }
}

#[test]
fn shutdown_ends_a_waiting_read_and_every_clone() {
    let (a, mut b) = Stream::pair().unwrap();
    let mut reader = a.try_clone().unwrap();
    let waiting = std::thread::spawn(move || reader.read(&mut [0; 8]).unwrap());
    std::thread::sleep(Duration::from_millis(100));
    a.shutdown(Shutdown::Both).unwrap();
    assert_eq!(waiting.join().unwrap(), 0);
    assert_eq!((&a).read(&mut [0; 8]).unwrap(), 0);
    assert!((&a).write_all(b"x").is_err());
    b.set_read_timeout(SOON).unwrap();
    assert_eq!(b.read(&mut [0; 8]).unwrap(), 0, "the other end sees it while a clone is still open");
}

#[test]
fn timeouts_do_not_break_the_connection() {
    let (mut a, mut b) = Stream::pair().unwrap();
    b.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let e = b.read(&mut [0; 8]).unwrap_err().kind();
    assert!(matches!(e, ErrorKind::TimedOut | ErrorKind::WouldBlock), "{e:?}");
    a.write_all(b"ok").unwrap();
    let mut got = [0; 2];
    b.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ok");

    // A reader that stops must not hold up the writer for ever.
    a.set_write_timeout(Some(Duration::from_millis(50))).unwrap();
    let e = a.write_all(&vec![0; 10_000_000]).unwrap_err().kind();
    assert!(matches!(e, ErrorKind::TimedOut | ErrorKind::WouldBlock), "{e:?}");
}

#[test]
fn listener_serves_several_and_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run").join("app.sock");
    assert!(Stream::connect(&path).is_err(), "nobody listens");
    for _ in 0..3 {
        let listener = Listener::bind(&path).unwrap();
        std::thread::scope(|s| {
            for i in 0..4u8 {
                let path = &path;
                s.spawn(move || {
                    let mut c = Stream::connect(path).unwrap();
                    c.set_read_timeout(SOON).unwrap();
                    c.write_all(&[i]).unwrap();
                    let mut back = [0];
                    c.read_exact(&mut back).unwrap();
                    assert_eq!(back[0], i + 100);
                });
            }
            for _ in 0..4 {
                let mut c = listener.accept().unwrap();
                let mut b = [0];
                c.read_exact(&mut b).unwrap();
                c.write_all(&[b[0] + 100]).unwrap();
            }
        });
        drop(listener);
        Listener::remove(&path);
        assert!(Stream::connect(&path).is_err(), "stopped listening");
    }
}
