use std::fs::File;
use std::io::Write;
use std::net::TcpStream;
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    println!("Starting simulation for PID: {}", process::id());

    // 1. Rapid file opens
    println!("Simulating rapid file opens...");
    for i in 0..15 {
        let filename = format!("temp_file_{}.tmp", i);
        let _ = File::create(&filename);
        thread::sleep(Duration::from_millis(50));
    }

    // 2. Sensitive file access and deletion
    println!("Simulating sensitive file access and deletion...");
    let docs = ["report.pdf", "data.txt", "notes.doc"];
    for doc in docs {
        {
            let mut f = File::create(doc).unwrap();
            f.write_all(b"sensitive content").unwrap();
        }
        thread::sleep(Duration::from_millis(200));
        std::fs::remove_file(doc).unwrap();
    }

    // 3. Network connection
    println!("Simulating network connection...");
    let _ = TcpStream::connect("8.8.8.8:53");

    println!("Simulation complete. Entering busy loop to consume CPU...");
    loop {
        // Busy loop to show CPU throttling
        let mut _x = 0;
        for i in 0..1000000 {
            _x += i;
        }
    }
}
