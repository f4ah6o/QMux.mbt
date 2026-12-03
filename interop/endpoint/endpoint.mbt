// Small application used in the cross-implementation TLS test.

///|
pub struct Endpoint {
  priv conn : @qmux.Connection
  priv server : Bool
  priv mut stream_ok : Bool
  priv mut datagram_ok : Bool
  priv collected : @buffer.Buffer
}

///|
#export_name("new_endpoint")
pub fn new_endpoint(server : Bool) -> Endpoint {
  let p = { ..@qmux.Parameters::default(), max_datagram_frame_size: 256, }
  let conn = try! @qmux.Connection::new(
    if server {
      Server
    } else {
      Client
    },
    parameters=p,
  )
  {
    conn,
    server,
    stream_ok: false,
    datagram_ok: false,
    collected: @buffer.Buffer(),
  }
}

///|
#export_name("take_output")
pub fn take_output(e : Endpoint, push : (Bytes) -> Unit) -> Unit {
  for bytes in e.conn.take_output() {
    push(bytes)
  }
}

///|
#export_name("sent_record")
pub fn sent_record(e : Endpoint, now_ms : Int32) -> Unit {
  e.conn.record_sent(now_ms.to_int64())
}

///|
#export_name("end_input")
pub fn end_input(e : Endpoint) -> Unit {
  try! e.conn.end_input()
}

///|
#export_name("ending")
pub fn ending(e : Endpoint) -> Bool {
  e.conn.phase() == Closing
}

///|
#export_name("succeeded")
pub fn succeeded(e : Endpoint) -> Bool {
  e.stream_ok && e.datagram_ok
}

///|
#export_name("step")
pub fn step(e : Endpoint, input : Bytes, now_ms : Int32) -> Unit {
  let events : Array[@qmux.Event] = []
  try! e.conn.receive(input[:], v => events.push(v), now_ms=now_ms.to_int64())
  for v in events {
    match v {
      Ready(_) if !e.server => {
        guard (try! e.conn.open_stream(Bidi)) is Some(id) else {
          abort("missing stream credit")
        }
        guard (try! e.conn.write(id, b"MoonBit stream", fin=true)) == 14 else {
          abort("short write")
        }
        try! e.conn.send_datagram(b"MoonBit datagram")
      }
      Data(id, bytes, fin) => {
        e.collected.write_bytesview(bytes[:])
        if fin {
          let msg = e.collected.to_bytes()
          if e.server {
            guard msg == b"Go stream" else { abort("unexpected request") }
            guard (try! e.conn.write(id, msg[:], fin=true)) == msg.length() else {
              abort("short write")
            }
          } else {
            guard msg == b"MoonBit stream" else { abort("bad stream echo") }
          }
          e.stream_ok = true
        }
      }
      Datagram(bytes) => {
        if e.server {
          guard bytes == b"Go datagram" else { abort("unexpected datagram") }
          try! e.conn.send_datagram(bytes[:])
        } else {
          guard bytes == b"MoonBit datagram" else { abort("bad datagram echo") }
        }
        e.datagram_ok = true
      }
      _ => ()
    }
  }
  if !e.server && succeeded(e) && e.conn.phase() == Active {
    try! e.conn.close(0, reason="done")
  }
}
