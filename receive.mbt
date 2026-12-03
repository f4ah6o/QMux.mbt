// Debit both windows exactly once, including a reset's undelivered final-size delta.

///|
fn Connection::account(
  self : Connection,
  s : Stream,
  end : Int64,
  kind : Int64,
) -> Unit raise QmuxError {
  let accounted = s.recv_final.unwrap_or(s.received)
  let delta = (end - accounted).max(0L)
  if end > s.recv_limit || delta > self.recv_limit - self.total_recv {
    raise Transport(3, kind)
  }
  self.total_recv += delta
}

///|
fn Connection::accept_stream_data(
  self : Connection,
  r : Cursor,
  emit : (Event) -> Unit,
) -> Unit raise QmuxError {
  let kind = r.kind
  let id = r.number()
  let s = self.peer_stream(id, kind, true)
  let offset = if (kind & 4) != 0 { r.number() } else { 0L }
  let n = if (kind & 2) != 0 { r.number() } else { r.remaining().to_int64() }
  let payload = r.take(n)
  let fin = (kind & 1) != 0
  if offset > MAX_VAR - n {
    raise Transport(7, kind)
  }
  let end = offset + n
  if s.recv_final is Some(final_size) &&
    (end > final_size || (fin && end != final_size)) {
    raise Transport(6, kind)
  }
  if offset != s.received {
    raise Transport(10, kind)
  }
  self.account(s, end, kind)
  s.received = end
  if fin {
    s.recv_final = Some(end)
  }
  if s.recv_done {
    return
  }
  if s.reset_info is Some((code, reliable)) {
    let keep = n.min((reliable - offset).max(0L)).to_int()
    if keep > 0 {
      emit(Data(id, payload[:keep].to_owned(), false))
    }
    if end >= reliable {
      s.recv_done = true
      emit(ResetAt(id, code, s.recv_final.unwrap(), reliable))
    }
  } else {
    s.recv_done = fin
    emit(Data(id, payload.to_owned(), fin))
  }
}

///|
fn Connection::frame(
  self : Connection,
  r : Cursor,
  emit : (Event) -> Unit,
) -> Unit raise QmuxError {
  let start = r.pos
  let kind = r.number()
  r.kind = kind
  if r.pos - start != width(kind) {
    raise Transport(10, kind)
  }
  if (self.state == Handshake) != (kind == TP_FRAME) {
    raise Transport(10, kind)
  }
  match kind {
    TP_FRAME => {
      let p = parse_parameters(r.take(r.number()))
      self.peer = p
      self.send_limit = p.max_data
      self.set_limits(true, p)
      self.state = Active
      emit(Ready(p))
    }
    0L => ()
    4L | 36L => {
      if kind == 36 && !self.advertised.reset_stream_at {
        raise Transport(10, kind)
      }
      let id = r.number()
      let code = r.number()
      let final_size = r.number()
      let reliable = if kind == 36 { r.number() } else { 0L }
      if reliable > final_size {
        raise Transport(7, kind)
      }
      let s = self.peer_stream(id, kind, true)
      if final_size < s.received ||
        (s.recv_final is Some(previous) && previous != final_size) {
        raise Transport(6, kind)
      }
      let required = match s.reset_info {
        Some((previous, minimum)) => {
          if previous != code && self.advertised.reset_stream_at {
            raise Transport(5, kind)
          }
          minimum.min(reliable)
        }
        None => reliable
      }
      self.account(s, final_size, kind)
      s.recv_final = Some(final_size)
      s.reset_info = Some((code, required))
      if !s.recv_done && s.received >= required {
        s.recv_done = true
        if kind == 36 {
          emit(ResetAt(id, code, final_size, required))
        } else {
          emit(Reset(id, code, final_size))
        }
      }
    }
    5L => {
      let id = r.number()
      let code = r.number()
      let s = self.peer_stream(id, kind, false)
      if !s.send_done {
        self.queue(fields(4, [id, code, s.sent]))
        s.send_done = true
        emit(Stopped(id, code))
      }
    }
    8L..<=15L => self.accept_stream_data(r, emit)
    16L => {
      let max_data = r.number()
      if max_data > self.send_limit {
        self.send_limit = max_data
        emit(Credit)
      }
    }
    17L => {
      let id = r.number()
      let maximum = r.number()
      let s = self.peer_stream(id, kind, false)
      if maximum > s.send_limit {
        s.send_limit = maximum
        emit(Credit)
      }
    }
    18L | 19L => {
      let n = r.number()
      if n > MAX_STREAMS {
        raise Transport(7, kind)
      }
      let idx = self.index(true, if kind == 18 { Bidi } else { Uni })
      if n > self.limits[idx] {
        self.limits[idx] = n
        emit(Credit)
      }
    }
    20L => emit(DataBlocked(r.number()))
    21L => {
      let id = r.number()
      let maximum = r.number()
      ignore(self.peer_stream(id, kind, true))
      emit(StreamDataBlocked(id, maximum))
    }
    22L | 23L => {
      let n = r.number()
      if n > MAX_STREAMS {
        raise Transport(7, kind)
      }
      emit(StreamsBlocked(if kind == 22 { Bidi } else { Uni }, n))
    }
    28L | 29L => {
      let code = r.number()
      let cause = if kind == 28 { r.number() } else { 0L }
      let text = r.take(r.number())
      let reason = @utf8.decode_lossy(text)
      self.outgoing.clear()
      self.state = Closing
      emit(PeerClosed(kind == 29, code, cause, reason))
    }
    PING_REQ => {
      let n = r.number()
      if n <= self.ping_recv {
        raise Transport(10, kind)
      }
      self.ping_recv = n
      let pong = record(fields(PING_RES, [n])[:])
      if self.pong_slot >= 0 {
        self.outgoing[self.pong_slot] = pong
      } else {
        self.pong_slot = self.outgoing.length()
        self.outgoing.push(pong)
      }
    }
    PING_RES => {
      let n = r.number()
      if n > self.ping_sent {
        raise Transport(10, kind)
      }
      emit(Pong(n))
    }
    48L | 49L => {
      let n = if kind == 49 { r.number() } else { r.remaining().to_int64() }
      let data = r.take(n)
      if (r.pos - start).to_int64() > self.advertised.max_datagram_frame_size {
        raise Transport(10, kind)
      }
      emit(Datagram(data.to_owned()))
    }
    _ => raise Transport(7, kind)
  }
}

///|
fn Connection::frames(
  self : Connection,
  bytes : BytesView,
  emit : (Event) -> Unit,
) -> Unit raise QmuxError {
  let r = Cursor::new(bytes)
  while r.remaining() > 0 && (self.state == Active || self.state == Handshake) {
    self.frame(r, emit)
  }
}

// Bounded incremental decoder. Inspect Size before buffering any record data.

///|
fn Connection::decode(
  self : Connection,
  chunk : BytesView,
  emit : (Event) -> Unit,
  now_ms : Int64,
) -> Unit raise QmuxError {
  let mut pos = 0
  while pos < chunk.length() &&
        (self.state == Handshake || self.state == Active) {
    if self.wanted == 0 {
      self.head.write_byte(chunk[pos])
      pos += 1
      let width = 1 << (self.head.view()[0].to_int() >> 6)
      if self.head.length() < width {
        continue
      }
      let size = Cursor::new(self.head.to_bytes()[:]).number()
      self.head.reset()
      if size == 0 || size > self.advertised.max_record_size {
        raise Transport(7, 0)
      }
      self.wanted = size.to_int()
    }
    let n = (self.wanted - self.body.length()).min(chunk.length() - pos)
    if self.body.is_empty() && n == self.wanted {
      self.wanted = 0
      self.frames(chunk[pos:pos + n], emit)
    } else {
      self.body.write_bytesview(chunk[pos:pos + n])
      if self.body.length() < self.wanted {
        return
      }
      let full = self.body.to_bytes()
      self.body.reset()
      self.wanted = 0
      self.frames(full[:], emit)
    }
    self.last_activity = self.last_activity.max(now_ms)
    pos += n
  }
}

///|
/// Emit events in order, even if a later record fails. Drain input independently
/// of application reads. Deliver events promptly or buffer within advertised credit.
pub fn Connection::receive(
  self : Connection,
  chunk : BytesView,
  emit : (Event) -> Unit,
  now_ms~ : Int64 = 0L,
) -> Unit raise QmuxError {
  self.decode(chunk, emit, now_ms) catch {
    Transport(code, kind) => {
      self.fail(code, kind)
      raise Transport(code, kind)
    }
    other => raise other
  }
}
