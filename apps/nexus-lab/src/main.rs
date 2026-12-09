use nexus_protocol::{Frame, MessageType};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut frame = Frame::new(
        MessageType::Ping,
        1,
        b"Nexus protocol codec is operational".to_vec(),
    );
    frame.session_id = [0x2A; 16];

    let wire_bytes = frame.encode()?;
    let parsed = Frame::decode(&wire_bytes)?;

    println!("Nexus Protocol v0.1");
    println!("Encoded frame: {} bytes", wire_bytes.len());
    println!("Message type: {:?}", parsed.message_type);
    println!("Message ID: {}", parsed.message_id);
    println!("Session ID: {:02x?}", parsed.session_id);
    println!("Payload: {}", String::from_utf8_lossy(&parsed.payload));
    println!("Round-trip: OK");

    Ok(())
}
