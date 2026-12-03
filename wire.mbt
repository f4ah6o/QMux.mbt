// Numeric assignments from draft-ietf-quic-qmux-02, sections 4 and 5.

///|
const TP_FRAME : Int64 = 0x3f5153300d0a0d0aL

///|
const PING_REQ : Int64 = 0x348c67529ef8c7bdL

///|
const PING_RES : Int64 = 0x348c67529ef8c7beL

///|
const RECORD_PARAM : Int64 = 0x0571c59429cd0845L

///|
const MAX_VAR : Int64 = 0x3fffffffffffffffL

///|
const MAX_STREAMS : Int64 = 0x1000000000000000L

///|
const DEFAULT_RECORD : Int64 = 16382L

///|
#derive(Eq)
pub suberror QmuxError {
  // A local API operation failed. It did not close the connection.
  Local(String)
  // A peer violated a transport rule. Drain the queued CONNECTION_CLOSE.
  Transport(Int64, Int64) // transport error code, offending frame type
}

///|
fn width(n : Int64) -> Int32 {
  if n < 64 {
    1
  } else if n < 16384 {
    2
  } else if n < 1073741824 {
    4
  } else {
    8
  }
}

///|
fn put(b : @buffer.Buffer, n : Int64) -> Unit {
  let w = width(n)
  let prefix = match w {
    1 => 0
    2 => 64
    4 => 128
    _ => 192
  }
  b.write_byte(((n >> ((w - 1) * 8)).to_int() | prefix).to_byte())
  for i = w - 2; i >= 0; i = i - 1 {
    b.write_byte((n >> (8 * i)).to_byte())
  }
}

///|
fn record(body : BytesView) -> Bytes {
  let b = @buffer.Buffer()
  put(b, body.length().to_int64())
  b.write_bytesview(body)
  b.to_bytes()
}

///|
priv struct Cursor {
  bytes : BytesView
  mut pos : Int32
  mut kind : Int64
  error_code : Int64
}

///|
fn Cursor::new(bytes : BytesView, code~ : Int64 = 7L) -> Cursor {
  { bytes, pos: 0, kind: 0L, error_code: code, }
}

///|
fn Cursor::remaining(self : Cursor) -> Int32 {
  self.bytes.length() - self.pos
}

///|
fn Cursor::take(self : Cursor, n : Int64) -> BytesView raise QmuxError {
  if n < 0 || n > self.remaining().to_int64() {
    raise Transport(self.error_code, self.kind)
  }
  let start = self.pos
  self.pos += n.to_int()
  self.bytes[start:self.pos]
}

///|
fn Cursor::number(self : Cursor) -> Int64 raise QmuxError {
  if self.remaining() == 0 {
    raise Transport(self.error_code, self.kind)
  }
  let head = self.bytes[self.pos].to_int()
  let block = self.take((1 << (head >> 6)).to_int64())
  let mut n = (head & 63).to_int64()
  for i = 1; i < block.length(); i = i + 1 {
    n = (n << 8) | block[i].to_int64()
  }
  n
}

///|
fn fields(
  kind : Int64,
  values : ArrayView[Int64],
  tail~ : BytesView = b"",
) -> Bytes {
  let b = @buffer.Buffer()
  put(b, kind)
  for n in values {
    put(b, n)
  }
  b.write_bytesview(tail)
  b.to_bytes()
}

///|
fn check_var(n : Int64) -> Unit raise QmuxError {
  if n < 0 || n > MAX_VAR {
    raise Local("value outside QUIC varint range")
  }
}

// Limits this endpoint grants to its peer. All sizes and offsets are bytes.

///|
#derive(Eq)
pub(all) struct Parameters {
  idle_timeout_ms : Int64
  max_data : Int64
  bidi_local : Int64
  bidi_remote : Int64
  uni : Int64
  streams_bidi : Int64
  streams_uni : Int64
  max_record_size : Int64
  max_datagram_frame_size : Int64
  reset_stream_at : Bool
}

///|
pub fn Parameters::default() -> Parameters {
  {
    idle_timeout_ms: 0,
    max_data: 1048576,
    bidi_local: 65536,
    bidi_remote: 65536,
    uni: 65536,
    streams_bidi: 16,
    streams_uni: 16,
    max_record_size: DEFAULT_RECORD,
    max_datagram_frame_size: 0,
    reset_stream_at: false,
  }
}

///|
fn wire_defaults() -> Parameters {
  {
    idle_timeout_ms: 0,
    max_data: 0,
    bidi_local: 0,
    bidi_remote: 0,
    uni: 0,
    streams_bidi: 0,
    streams_uni: 0,
    max_record_size: DEFAULT_RECORD,
    max_datagram_frame_size: 0,
    reset_stream_at: false,
  }
}

///|
fn Parameters::pairs(self : Parameters) -> Array[(Int64, Int64)] {
  [
    (1L, self.idle_timeout_ms),
    (4L, self.max_data),
    (5L, self.bidi_local),
    (6L, self.bidi_remote),
    (7L, self.uni),
    (8L, self.streams_bidi),
    (9L, self.streams_uni),
    (RECORD_PARAM, self.max_record_size),
    (32L, self.max_datagram_frame_size),
  ]
}

///|
fn Parameters::encode(self : Parameters) -> Bytes {
  let b = @buffer.Buffer()
  for pair in self.pairs() {
    let (k, v) = pair
    if v != 0 && !(k == RECORD_PARAM && v == DEFAULT_RECORD) {
      put(b, k)
      put(b, width(v).to_int64())
      put(b, v)
    }
  }
  if self.reset_stream_at {
    put(b, 29)
    put(b, 0)
  }
  let body = b.to_bytes()
  fields(TP_FRAME, [body.length().to_int64()], tail=body[:])
}

///|
fn parse_parameters(payload : BytesView) -> Parameters raise QmuxError {
  let r = Cursor::new(payload, code=8L)
  r.kind = TP_FRAME
  let seen : Map[Int64, Bool] = Map([])
  let mut p = wire_defaults()
  while r.remaining() > 0 {
    let id = r.number()
    if seen.contains(id) {
      raise Transport(8, TP_FRAME)
    }
    seen[id] = true
    let value = r.take(r.number())
    match id {
      0L | 2L | 3L | 10L | 11L | 12L | 13L | 14L | 15L | 16L =>
        raise Transport(8, TP_FRAME)
      29L => {
        if value.length() != 0 {
          raise Transport(8, TP_FRAME)
        }
        p = { ..p, reset_stream_at: true, }
      }
      1L | 4L | 5L | 6L | 7L | 8L | 9L | 32L | RECORD_PARAM => {
        let v = Cursor::new(value, code=8L)
        v.kind = TP_FRAME
        let n = v.number()
        if v.remaining() != 0 ||
          ((id == 8 || id == 9) && n > MAX_STREAMS) ||
          (id == RECORD_PARAM && n < DEFAULT_RECORD) {
          raise Transport(8, TP_FRAME)
        }
        p = match id {
          1L => { ..p, idle_timeout_ms: n, }
          4L => { ..p, max_data: n, }
          5L => { ..p, bidi_local: n, }
          6L => { ..p, bidi_remote: n, }
          7L => { ..p, uni: n, }
          8L => { ..p, streams_bidi: n, }
          9L => { ..p, streams_uni: n, }
          32L => { ..p, max_datagram_frame_size: n, }
          _ => { ..p, max_record_size: n, }
        }
      }
      _ => () // Unknown/greased parameters have opaque, length-delimited values.
    }
  }
  p
}
