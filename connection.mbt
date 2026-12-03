///|
#derive(Eq)
pub(all) enum Role {
  Client
  Server
}

///|
#derive(Eq)
pub(all) enum Direction {
  Bidi
  Uni
}

///|
#derive(Eq)
pub(all) enum Phase {
  Handshake
  Active
  Closing
  Closed
}

///|
#derive(Eq)
pub(all) enum Event {
  Ready(Parameters)
  Data(Int64, Bytes, Bool) // stream ID, payload, FIN
  Reset(Int64, Int64, Int64) // stream ID, application code, final size
  ResetAt(Int64, Int64, Int64, Int64) // stream ID, code, final size, required prefix
  Stopped(Int64, Int64)
  DataBlocked(Int64)
  StreamDataBlocked(Int64, Int64)
  StreamsBlocked(Direction, Int64)
  Credit // retry operations that were limited by the peer
  Datagram(Bytes)
  Pong(Int64)
  PeerClosed(Bool, Int64, Int64, String) // application?, code, frame type, reason
}

///|
priv struct Stream {
  mut sent : Int64
  mut received : Int64
  mut send_limit : Int64
  mut last_blocked : Int64
  mut recv_limit : Int64
  mut send_done : Bool
  mut recv_final : Int64?
  mut reset_info : (Int64, Int64)? // code and minimum reliable size
  mut recv_done : Bool
  mut stop_sent : Bool
}

// Own one connection per transport. All methods must be driven serially.

///|
pub struct Connection {
  priv role : Role
  priv advertised : Parameters
  priv mut peer : Parameters
  priv mut state : Phase
  priv streams : Map[Int64, Stream]
  // Stream count indexed by low two stream ID bits. Higher IDs open lower IDs implicitly.
  priv opened : FixedArray[Int64]
  priv limits : FixedArray[Int64]
  priv blocked_stream_counts : FixedArray[Int64]
  priv mut blocked_data_limit : Int64
  priv mut total_sent : Int64
  priv mut total_recv : Int64
  priv mut send_limit : Int64
  priv mut recv_limit : Int64
  priv mut ping_sent : Int64
  priv mut pong_slot : Int32
  priv mut ping_recv : Int64
  priv mut last_activity : Int64
  priv outgoing : Array[Bytes]
  priv mut initial_queued : Bool
  priv head : @buffer.Buffer
  priv body : @buffer.Buffer
  priv mut wanted : Int32
}

///|
pub fn Connection::new(
  role : Role,
  parameters~ : Parameters = Parameters::default(),
  now_ms~ : Int64 = 0L,
) -> Connection raise QmuxError {
  for pair in parameters.pairs() {
    check_var(pair.1)
  }
  if parameters.max_record_size < DEFAULT_RECORD ||
    parameters.max_record_size > 0x3fffffff ||
    parameters.streams_bidi > MAX_STREAMS ||
    parameters.streams_uni > MAX_STREAMS ||
    now_ms < 0 {
    raise Local("invalid local parameters or timestamp")
  }
  let c : Connection = {
    role,
    advertised: parameters,
    peer: wire_defaults(),
    state: Handshake,
    streams: Map([]),
    opened: FixedArray::make(4, 0L),
    limits: FixedArray::make(4, 0L),
    blocked_stream_counts: FixedArray::make(4, -1L),
    blocked_data_limit: -1,
    total_sent: 0,
    total_recv: 0,
    send_limit: 0,
    recv_limit: parameters.max_data,
    ping_sent: -1,
    ping_recv: -1,
    pong_slot: -1,
    last_activity: now_ms,
    outgoing: [],
    initial_queued: true,
    head: @buffer.Buffer(),
    body: @buffer.Buffer(),
    wanted: 0,
  }
  c.set_limits(false, parameters)
  c.queue(parameters.encode())
  c
}

///|
pub fn Connection::phase(self : Connection) -> Phase {
  self.state
}

///|
fn Connection::index(
  self : Connection,
  ours : Bool,
  direction : Direction,
) -> Int32 {
  let owner = if (self.role == Client) == ours { 0 } else { 1 }
  if direction == Uni {
    owner + 2
  } else {
    owner
  }
}

///|
fn Connection::set_limits(
  self : Connection,
  ours : Bool,
  p : Parameters,
) -> Unit {
  self.limits[self.index(ours, Bidi)] = p.streams_bidi
  self.limits[self.index(ours, Uni)] = p.streams_uni
}

///|
fn Connection::ours(self : Connection, id : Int64) -> Bool {
  ((id & 1) == 0) == (self.role == Client)
}

///|
fn is_uni(id : Int64) -> Bool {
  (id & 2) != 0
}

///|
fn Connection::queue(self : Connection, frame : Bytes) -> Unit {
  self.outgoing.push(record(frame[:]))
}

///|
/// Take complete records, in wire order, for the host to write with backpressure.
/// Call record_sent after each complete record reaches the underlying transport.
pub fn Connection::take_output(self : Connection) -> Array[Bytes] {
  self.initial_queued = false
  self.pong_slot = -1
  let batch = self.outgoing.copy()
  self.outgoing.clear()
  batch
}

///|
pub fn Connection::record_sent(self : Connection, now_ms : Int64) -> Unit {
  self.last_activity = self.last_activity.max(now_ms)
}

///|
fn Connection::active(self : Connection) -> Unit raise QmuxError {
  if self.state != Active {
    raise Local("peer parameters unavailable or connection ended")
  }
}

///|
fn data_limit(p : Parameters, opener_is_advertiser : Bool, uni : Bool) -> Int64 {
  if uni {
    p.uni
  } else if opener_is_advertiser {
    p.bidi_local
  } else {
    p.bidi_remote
  }
}

///|
fn Connection::stream(self : Connection, id : Int64) -> Stream {
  self.streams.get_or_init(id, () => {
    let ours = self.ours(id)
    {
      sent: 0,
      last_blocked: -1,
      received: 0,
      send_limit: data_limit(self.peer, !ours, is_uni(id)),
      recv_limit: data_limit(self.advertised, ours, is_uni(id)),
      send_done: false,
      recv_final: None,
      reset_info: None,
      recv_done: false,
      stop_sent: false,
    }
  })
}

///|
fn Connection::peer_stream(
  self : Connection,
  id : Int64,
  kind : Int64,
  sending_to_us : Bool,
) -> Stream raise QmuxError {
  let ours = self.ours(id)
  if is_uni(id) && ours == sending_to_us {
    raise Transport(5, kind)
  }
  let idx = (id & 3).to_int()
  let count = (id >> 2) + 1
  if count > self.opened[idx] {
    if ours {
      raise Transport(5, kind)
    }
    if count > self.limits[idx] {
      raise Transport(4, kind)
    }
    self.opened[idx] = count
  }
  self.stream(id)
}

///|
fn Connection::app_stream(
  self : Connection,
  id : Int64,
  sending : Bool,
) -> Stream raise QmuxError {
  self.active()
  check_var(id)
  if id >> 2 >= self.opened[(id & 3).to_int()] ||
    (is_uni(id) && self.ours(id) != sending) {
    raise Local("invalid stream or direction")
  }
  self.stream(id)
}

///|
/// None means the peer's stream-count credit is exhausted. Opening is lazy on wire.
pub fn Connection::open_stream(
  self : Connection,
  direction : Direction,
) -> Int64? raise QmuxError {
  self.active()
  let idx = self.index(true, direction)
  let n = self.opened[idx]
  if n >= self.limits[idx] {
    if self.blocked_stream_counts[idx] != n {
      self.queue(fields(if direction == Bidi { 22L } else { 23L }, [n]))
      self.blocked_stream_counts[idx] = n
    }
    return None
  }
  self.opened[idx] = n + 1
  Some(n * 4 + idx.to_int64())
}

///|
/// Returns bytes accepted into one record. Retry the remaining suffix.
/// FIN is queued only when the full supplied suffix fits, including an empty FIN.
pub fn Connection::write(
  self : Connection,
  id : Int64,
  data : BytesView,
  fin~ : Bool = false,
) -> Int32 raise QmuxError {
  let s = self.app_stream(id, true)
  if s.send_done {
    raise Local("sending side is finished")
  }
  let offset = s.sent
  let header = 1 + width(id) + (if offset == 0 { 0 } else { width(offset) })
  let n = data
    .length()
    .to_int64()
    .min(self.peer.max_record_size - header.to_int64())
    .min(self.send_limit - self.total_sent)
    .min(s.send_limit - offset)
    .to_int()
  if n == 0 && data.length() > 0 {
    if self.total_sent == self.send_limit &&
      self.blocked_data_limit != self.send_limit {
      self.queue(fields(20, [self.send_limit]))
      self.blocked_data_limit = self.send_limit
    }
    if offset == s.send_limit && s.last_blocked != s.send_limit {
      self.queue(fields(21, [id, s.send_limit]))
      s.last_blocked = s.send_limit
    }
    return 0
  }
  if n == 0 && !fin {
    return 0
  }
  let finish = fin && n == data.length()
  let kind = 8L +
    (if offset == 0 { 0L } else { 4L }) +
    (if finish { 1L } else { 0L })
  let args = if offset == 0 { [id] } else { [id, offset] }
  self.queue(fields(kind, args[:], tail=data[:n]))
  s.sent += n.to_int64()
  self.total_sent += n.to_int64()
  s.send_done = finish
  n
}

///|
pub fn Connection::reset_stream(
  self : Connection,
  id : Int64,
  code : Int64,
) -> Unit raise QmuxError {
  check_var(code)
  let s = self.app_stream(id, true)
  if !s.send_done {
    self.queue(fields(4, [id, code, s.sent]))
    s.send_done = true
  }
}

///|
pub fn Connection::stop_sending(
  self : Connection,
  id : Int64,
  code : Int64,
) -> Unit raise QmuxError {
  check_var(code)
  let s = self.app_stream(id, false)
  if !s.stop_sent && s.recv_final is None {
    self.queue(fields(5, [id, code]))
    s.stop_sent = true
  }
}

///|
pub fn Connection::grant_data(
  self : Connection,
  maximum : Int64,
) -> Unit raise QmuxError {
  self.active()
  check_var(maximum)
  if maximum > self.recv_limit {
    self.queue(fields(16, [maximum]))
    self.recv_limit = maximum
  }
}

///|
pub fn Connection::grant_stream_data(
  self : Connection,
  id : Int64,
  maximum : Int64,
) -> Unit raise QmuxError {
  check_var(maximum)
  let s = self.app_stream(id, false)
  if maximum > s.recv_limit && s.recv_final is None {
    self.queue(fields(17, [id, maximum]))
    s.recv_limit = maximum
  }
}

///|
pub fn Connection::grant_streams(
  self : Connection,
  direction : Direction,
  maximum : Int64,
) -> Unit raise QmuxError {
  self.active()
  if maximum < 0 || maximum > MAX_STREAMS {
    raise Local("invalid stream count")
  }
  let idx = self.index(false, direction)
  if maximum > self.limits[idx] {
    self.queue(fields(if direction == Bidi { 18L } else { 19L }, [maximum]))
    self.limits[idx] = maximum
  }
}

///|
pub fn Connection::ping(
  self : Connection,
  sequence : Int64,
) -> Unit raise QmuxError {
  self.active()
  check_var(sequence)
  if sequence <= self.ping_sent {
    raise Local("ping sequence must increase")
  }
  self.queue(fields(PING_REQ, [sequence]))
  self.ping_sent = sequence
}

///|
pub fn Connection::send_datagram(
  self : Connection,
  data : BytesView,
) -> Unit raise QmuxError {
  self.active()
  let n = data.length().to_int64() + 1
  if n > self.peer.max_record_size || n > self.peer.max_datagram_frame_size {
    raise Local("datagram unavailable or too large")
  }
  self.queue(fields(48, [], tail=data))
}

///|
pub fn Connection::close(
  self : Connection,
  code : Int64,
  reason~ : String = "",
) -> Unit raise QmuxError {
  check_var(code)
  if self.state == Closed || self.state == Closing {
    return
  }
  let msg = @utf8.encode(reason)
  let f = fields(29, [code, msg.length().to_int64()], tail=msg[:])
  if f.length().to_int64() > self.peer.max_record_size {
    raise Local("close reason exceeds record capacity")
  }
  self.queue(f)
  self.state = Closing
}

///|
/// Host calls this with a monotonic clock, also while writes are blocked.
/// True means gracefully shut down the underlying sending side.
pub fn Connection::tick(self : Connection, now_ms : Int64) -> Bool {
  if self.state == Closing || self.state == Closed {
    return true
  }
  let a = self.advertised.idle_timeout_ms
  let b = self.peer.idle_timeout_ms
  let timeout = if a == 0 { b } else if b == 0 { a } else { a.min(b) }
  if timeout > 0 &&
    now_ms >= self.last_activity &&
    now_ms - self.last_activity >= timeout {
    self.outgoing.clear()
    self.state = Closing
    return true
  }
  false
}

///|
/// Peer gracefully half-closed. Host should gracefully shut its write side.
/// A record interrupted by EOF is surfaced as a framing error.
pub fn Connection::end_input(self : Connection) -> Unit raise QmuxError {
  if (self.state == Active || self.state == Handshake) &&
    (self.head.length() != 0 || self.wanted != 0) {
    self.fail(7, 0)
    raise Transport(7, 0)
  }
  if self.state != Closed {
    if self.state != Closing {
      self.outgoing.clear()
    }
    self.state = Closing
  }
}

///|
/// Host observed a reset/fatal TLS alert, or completed graceful transport shutdown.
pub fn Connection::transport_closed(self : Connection) -> Unit {
  self.outgoing.clear()
  self.state = Closed
}

///|
fn Connection::fail(self : Connection, code : Int64, kind : Int64) -> Unit {
  // If the initial parameters are still queued, they must precede CLOSE.
  let first = if self.initial_queued && self.outgoing.length() > 0 {
    Some(self.outgoing[0])
  } else {
    None
  }
  self.outgoing.clear()
  if first is Some(parameters) {
    self.outgoing.push(parameters)
  }
  self.queue(fields(28, [code, kind, 0]))
  self.state = Closing
}

///|
/// Number of streams opened by the peer in this direction, including implicit opens.
/// Stream IDs in each class differ by four.
pub fn Connection::peer_opened(
  self : Connection,
  direction : Direction,
) -> Int64 {
  self.opened[self.index(false, direction)]
}

///|
/// Guarantee delivery of the prefix before the peer application observes the reset.
/// Ordered transport means this call only needs to queue a control frame.
pub fn Connection::reset_stream_at(
  self : Connection,
  id : Int64,
  code : Int64,
  reliable_size : Int64,
) -> Unit raise QmuxError {
  check_var(code)
  let s = self.app_stream(id, true)
  if !self.peer.reset_stream_at {
    raise Local("peer did not advertise reset_stream_at")
  }
  if s.send_done || reliable_size < 0 || reliable_size > s.sent {
    raise Local("invalid partial reset")
  }
  self.queue(fields(36, [id, code, s.sent, reliable_size]))
  s.send_done = true
}
