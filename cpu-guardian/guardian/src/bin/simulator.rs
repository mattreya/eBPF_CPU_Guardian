use std::fs::{File, remove_file};
use std::io::Write;
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

fn main() {
    println!("Bot Simulator starting... (PID: {})", std::process::id());

    // 1. Simulate network connections (5 points each)
    println!("Simulating network connections...");
    for _ in 0..5 {
        let _ = TcpStream::connect_timeout(
            &"8.8.8.8:53".parse().unwrap(),
            Duration::from_millis(100),
        );
        thread::sleep(Duration::from_millis(100));
    }

    // 2. Simulate rapid file opens (20 points for > 10 rapid opens)
    println!("Simulating rapid file opens...");
    for i in 0..15 {
        let filename = format!("temp_file_{}.tmp", i);
        if let Ok(mut file) = File::create(&filename) {
            let _ = file.write_all(b"test");
        }
        thread::sleep(Duration::from_millis(50));
    }

    // 3. Simulate sensitive document deletion (20 points each)
    println!("Simulating sensitive document deletion...");
    let docs = ["report.pdf", "notes.txt", "data.doc"];
    for doc in docs {
        if let Ok(mut file) = File::create(doc) {
            let _ = file.write_all(b"sensitive content");
        }
        thread::sleep(Duration::from_millis(100));
        let _ = remove_file(doc);
    }

    // 4. Cleanup rapid files
    for i in 0..15 {
        let _ = remove_file(format!("temp_file_{}.tmp", i));
    }

    println!("Simulation complete. If I am a bot, I should be throttled by now!");

    // Busy loop to show CPU usage
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(30) {
        // Just consume CPU
    }
}
