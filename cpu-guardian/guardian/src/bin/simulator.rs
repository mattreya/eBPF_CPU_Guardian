use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::process::Command;
use std::thread;
use std::time::Duration;

fn main() {
    println!("Starting bot behavior simulator...");

    // 1. Rapid file opens
    println!("Simulating rapid file opens...");
    for _ in 0..15 {
        let _ = fs::File::open("/etc/passwd");
        thread::sleep(Duration::from_millis(50));
    }

    // 2. Accessing sensitive documents
    println!("Simulating access to sensitive documents...");
    let docs = ["report.pdf", "data.txt", "notes.doc"];
    for doc in docs {
        let _ = fs::File::create(doc).and_then(|mut f| f.write_all(b"dummy data"));
        let _ = fs::File::open(doc);
        let _ = fs::remove_file(doc);
    }

    // 3. Network connections
    println!("Simulating network connections...");
    let _ = TcpStream::connect("8.8.8.8:53");

    // 4. Spawning helper processes
    println!("Simulating spawning of helper processes...");
    let _ = Command::new("ls").output();

    println!("Simulation complete.");
}
