///|
fn deliver(a : Connection, b : Connection) -> Array[Event] raise QmuxError {
  let events = []
  for bytes in a.take_output() {
    b.receive(bytes[:], e => events.push(e))
  }
  events
}

///|
fn pair(
  p~ : Parameters = Parameters::default(),
) -> (Connection, Connection) raise QmuxError {
  let a = Connection::new(Client, parameters=p)
  let b = Connection::new(Server, parameters=p)
  ignore(deliver(a, b))
  ignore(deliver(b, a))
  (a, b)
}

///|
fn bad(c : Connection, bytes : Bytes, code : Int64, kind : Int64) -> Bool {
  c.receive(bytes[:], _ => ()) catch {
    Transport(k, t) => return k == code && t == kind && c.phase() == Closing
    _ => return false
  }
  false
}

///|
fn inject(
  c : Connection,
  k : Int64,
  args : ArrayView[Int64],
  tail~ : BytesView = b"",
) -> Array[Event] raise QmuxError {
  let events = []
  c.receive(record(fields(k, args, tail~)[:])[:], e => events.push(e))
  events
}

///|
test "varint RFC 9000 example, transitions, and wide exact values" {
  let samples : Array[Int64] = [
    0,
    63,
    64,
    16383,
    16384,
    1073741823,
    1073741824,
    151288809941952652L,
    9007199254740993L,
    MAX_VAR,
  ]
  for n in samples {
    let b = @buffer.Buffer()
    put(b, n)
    assert_true(b.length() == width(n))
    assert_true(Cursor::new(b.to_bytes()[:]).number() == n)
  }
  let b = @buffer.Buffer()
  put(b, 151288809941952652L)
  assert_true(b.to_bytes() == b"\xc2\x19\x7c\x5e\xff\x14\xe8\x8c")
}

///|
test "draft numeric frame type and empty parameters golden record, every split" {
  let bytes = b"\x09\xffQS0\r\n\r\n\x00"
  assert_true(record(wire_defaults().encode()[:]) == bytes)
  for i = 0; i <= bytes.length(); i = i + 1 {
    let c = Connection::new(Client)
    let ev = []
    c.receive(bytes[:i], e => ev.push(e))
    c.receive(bytes[i:], e => ev.push(e))
    assert_true(ev == [Ready(wire_defaults())])
    assert_true(c.open_stream(Bidi) is None)
  }
}

///|
test "first frame must be parameters; exactly once, preserve first output on failure" {
  let c = Connection::new(Client)
  assert_true(bad(c, b"\x01\x00", 10, 0))
  let out = c.take_output()
  assert_true(out.length() == 2)
  assert_true(out[1] == b"\x04\x1c\x0a\x00\x00")
  let (a, _) = pair()
  assert_true(bad(a, record(wire_defaults().encode()[:]), 10, TP_FRAME))
}

///|
test "transport parameters reject duplicates, forbidden IDs, small record and huge streams; ignore GREASE" {
  let chunks : Array[Bytes] = [
    b"\x01\x01\x00\x01\x01\x00",
    b"\x03\x01\x00",
    fields(RECORD_PARAM, [1, 14]),
    fields(8, [8, MAX_STREAMS + 1]),
    b"\x04\x02\x01\x01",
    b"\x04\x03\x01",
  ]
  for payload in chunks {
    let c = Connection::new(Server)
    assert_true(
      bad(
        c,
        record(
          fields(TP_FRAME, [payload.length().to_int64()], tail=payload[:])[:],
        ),
        8,
        TP_FRAME,
      ),
    )
  }
  let c = Connection::new(Server)
  assert_true(
    inject(c, TP_FRAME, [4], tail=b"\x1b\x02\xab\xcd") ==
    [Ready(wire_defaults())],
  )
}

///|
test "reject empty, oversize before allocation, forbidden, unknown, and cross-record frames" {
  let (a, _) = pair()
  assert_true(bad(a, b"\x00", 7, 0))
  let (b, _) = pair()
  assert_true(bad(b, b"\x7f\xff", 7, 0))
  for k in [1L, 2, 3, 6, 7, 24, 25, 26, 27, 30, 1000] {
    let (c, _) = pair()
    assert_true(bad(c, record(fields(k, [])[:]), 7, k))
  }
  let (c, _) = pair()
  assert_true(bad(c, b"\x02\x0a\x01\x02\x00\x00", 7, 10))
  let (d, _) = pair()
  assert_true(bad(d, b"\x02\x40\x00", 10, 0))
}

///|
test "multiple frames and records; lengthless payload ends at its record boundary" {
  let (_, b) = pair()
  let events = []
  b.receive(b"\x09\x0a\x00\x02hi\x00\x09\x04Z\x06\x0d\x00\x02bye", e => {
    events.push(e)
  })
  assert_true(
    events ==
    [Data(0, b"hi", false), Data(4, b"Z", true), Data(0, b"bye", true)],
  )
}

///|
test "fragment a multi-byte record header and payload byte-by-byte" {
  let (a, b) = pair()
  assert_true(a.open_stream(Bidi) == Some(0L))
  let payload = Bytes::make(333, b'v')
  assert_true(a.write(0, payload[:], fin=true) == 333)
  let out = a.take_output()[0]
  let events = []
  for i = 0; i < out.length(); i = i + 1 {
    b.receive(out[i:i + 1], e => events.push(e))
  }
  assert_true(events == [Data(0, payload, true)])
}

///|
test "bidi windows are directional; stream and connection limits advance independently" {
  let p = {
    ..Parameters::default(),
    max_data: 4,
    bidi_local: 2,
    bidi_remote: 3,
    streams_bidi: 1,
  }
  let (a, b) = pair(p~)
  assert_true(a.open_stream(Bidi) == Some(0L) && a.open_stream(Bidi) is None)
  assert_true(a.write(0, b"abcde", fin=true) == 3)
  assert_true(
    deliver(a, b) == [StreamsBlocked(Bidi, 1), Data(0, b"abc", false)],
  )
  assert_true(b.write(0, b"xyz", fin=true) == 2)
  assert_true(deliver(b, a) == [Data(0, b"xy", false)])
  b.grant_stream_data(0, 9)
  assert_true(deliver(b, a) == [Credit])
  assert_true(a.write(0, b"de", fin=true) == 1)
  assert_true(a.write(0, b"e", fin=true) == 0)
  assert_true(deliver(a, b) == [Data(0, b"d", false), DataBlocked(4)])
  b.grant_data(5)
  b.grant_streams(Bidi, 2)
  assert_true(deliver(b, a) == [Credit, Credit])
  assert_true(a.write(0, b"e", fin=true) == 1)
  assert_true(deliver(a, b) == [Data(0, b"e", true)])
  assert_true(a.open_stream(Bidi) == Some(4L))
}

///|
test "uni IDs both roles; a high peer ID implicitly opens lower streams" {
  let (a, b) = pair()
  assert_true(a.open_stream(Uni) == Some(2L))
  assert_true(b.open_stream(Uni) == Some(3L))
  assert_true(b.open_stream(Bidi) == Some(1L))
  assert_true(b.open_stream(Bidi) == Some(5L))
  assert_true(b.write(5, b"x") == 1)
  assert_true(deliver(b, a) == [Data(5, b"x", false)])
  assert_true(a.write(1, b"a", fin=true) == 1)
  assert_true(deliver(a, b) == [Data(1, b"a", true)])
}

///|
test "stream direction, unopened ID, stream limit, ordering and final-size errors" {
  let cases : Array[(Bytes, Int64, Int64)] = [
    (fields(8, [2]), 5, 8),
    (fields(8, [0]), 5, 8),
    (fields(17, [3, 10]), 5, 17),
    (fields(8, [65]), 4, 8),
    (fields(12, [1, 4]), 10, 12),
    (fields(18, [MAX_STREAMS + 1]), 7, 18),
    (fields(23, [MAX_STREAMS + 1]), 7, 23),
  ]
  for item in cases {
    let (a, _) = pair()
    assert_true(bad(a, record(item.0[:]), item.1, item.2))
  }
  let (a, _) = pair()
  ignore(inject(a, 9, [1], tail=b"x"))
  assert_true(bad(a, record(fields(4, [1, 0, 2])[:]), 6, 4))
  let (b, _) = pair()
  ignore(inject(b, 8, [1], tail=b"x"))
  assert_true(bad(b, record(fields(8, [1], tail=b"x")[:]), 10, 8))
}

///|
test "flow control accounts reset final size and disallows double charging" {
  let p = { ..Parameters::default(), max_data: 5, }
  let (a, _) = pair(p~)
  assert_true(inject(a, 4, [1, 7, 4]) == [Reset(1, 7, 4)])
  assert_true(inject(a, 4, [1, 7, 4]).is_empty())
  assert_true(bad(a, record(fields(8, [5], tail=b"ab")[:]), 3, 8))
  let (b, _) = pair(p~)
  assert_true(bad(b, record(fields(4, [1, 7, 6])[:]), 3, 4))
}

///|
test "STOP_SENDING elicits exactly one reset with bytes sent as final size" {
  let (a, b) = pair()
  ignore(a.open_stream(Bidi))
  ignore(a.write(0, b"abc"))
  ignore(deliver(a, b))
  b.stop_sending(0, 17)
  assert_true(deliver(b, a) == [Stopped(0, 17)])
  assert_true(deliver(a, b) == [Reset(0, 17, 3)])
  assert_true(inject(a, 5, [0, 17]).is_empty() && a.take_output().is_empty())
}

///|
test "ordinary write splits records without losing data or emitting early FIN" {
  let (a, b) = pair()
  ignore(a.open_stream(Bidi))
  let data = Bytes::make(20000, b'z')
  let n = a.write(0, data[:], fin=true)
  assert_true(n == 16380)
  assert_true(deliver(a, b) == [Data(0, data[:n].to_owned(), false)])
  assert_true(a.write(0, data[n:], fin=true) == 20000 - n)
  assert_true(deliver(a, b) == [Data(0, data[n:].to_owned(), true)])
}

///|
test "QX_PING echoes 62-bit numbers; future pong and repeated request are violations" {
  let (a, b) = pair()
  a.ping(9007199254740993L)
  ignore(deliver(a, b))
  assert_true(deliver(b, a) == [Pong(9007199254740993L)])
  assert_true(
    bad(b, record(fields(PING_REQ, [9007199254740993L])[:]), 10, PING_REQ),
  )
  assert_true(bad(a, record(fields(PING_RES, [MAX_VAR])[:]), 10, PING_RES))
}

///|
test "datagram size includes frame headers and consumes no stream credit" {
  let (a, b) = pair(p={
    ..Parameters::default(),
    max_data: 0,
    max_datagram_frame_size: 4,
  })
  a.send_datagram(b"abc")
  assert_true(deliver(a, b) == [Datagram(b"abc")])
  assert_true(inject(a, 49, [2], tail=b"ab") == [Datagram(b"ab")])
  assert_true(bad(a, record(fields(49, [3], tail=b"abc")[:]), 10, 49))
  let (c, _) = pair()
  assert_true(bad(c, record(fields(48, [])[:]), 10, 48))
}

///|
test "forward progress despite unread stream data and partial later failures" {
  let (a, b) = pair()
  ignore(a.open_stream(Bidi))
  ignore(a.write(0, b"held"))
  a.ping(3)
  let saved = deliver(a, b)
  assert_true(deliver(b, a) == [Pong(3)] && saved == [Data(0, b"held", false)])
  let events = []
  let failed = try {
    b.receive(b"\x04\x0a\x04\x00\x01", e => events.push(e))
    false
  } catch {
    _ => true
  }
  assert_true(failed && events == [Data(4, b"", false)])
}

///|
test "idle counts only complete records, complete writes, and drains without a close frame" {
  let (a, b) = pair(p={ ..Parameters::default(), idle_timeout_ms: 10, })
  a.ping(1)
  let msg = a.take_output()[0]
  b.receive(msg[:2], _ => (), now_ms=8)
  assert_true(!b.tick(9) && b.tick(10) && b.take_output().is_empty())
  a.record_sent(7)
  assert_true(!a.tick(16) && a.tick(17))
  let (c, _) = pair(p={ ..Parameters::default(), idle_timeout_ms: 10, })
  c.receive(b"\x01\x00", _ => (), now_ms=6)
  assert_true(!c.tick(15) && c.tick(16))
}

///|
test "application close carries reason; trailing data is discarded; EOF and reset" {
  let (a, b) = pair()
  a.close(42, reason="done")
  assert_true(deliver(a, b) == [PeerClosed(true, 42, 0, "done")])
  b.receive(b"\xff", _ => abort("discard during closing"))
  b.end_input()
  b.transport_closed()
  assert_true(b.phase() == Closed)
  let (c, _) = pair()
  c.receive(b"\x40", _ => ())
  let failed = try {
    c.end_input()
    false
  } catch {
    Transport(7L, 0L) => true
    _ => false
  }
  assert_true(failed && c.phase() == Closing)
  c.transport_closed()
  assert_true(c.take_output().is_empty())
}

///|
test "partial reset negotiated independently, emits prefix then reset" {
  let p = { ..Parameters::default(), reset_stream_at: true, }
  let (a, b) = pair(p~)
  ignore(a.open_stream(Bidi))
  ignore(a.write(0, b"prefix-tail"))
  a.reset_stream_at(0, 42, 6)
  assert_true(
    deliver(a, b) == [Data(0, b"prefix-tail", false), ResetAt(0, 42, 11, 6)],
  )
  let (c, _) = pair()
  assert_true(bad(c, record(fields(36, [1, 0, 4, 0])[:]), 10, 36))
  let (d, _) = pair(p~)
  assert_true(bad(d, record(fields(36, [1, 0, 4, 5])[:]), 7, 36))
}

///|
test "partial reset size accounting, repeated resets and delivery ordering" {
  let (a, _) = pair(p={
    ..Parameters::default(),
    max_data: 6,
    reset_stream_at: true,
  })
  assert_true(inject(a, 36, [1, 9, 6, 5]).is_empty())
  assert_true(inject(a, 36, [1, 9, 6, 3]).is_empty())
  assert_true(inject(a, 36, [1, 9, 6, 4]).is_empty())
  assert_true(
    inject(a, 8, [1], tail=b"abcd") ==
    [Data(1, b"abc", false), ResetAt(1, 9, 6, 3)],
  )
  assert_true(inject(a, 12, [1, 4], tail=b"ef").is_empty())
  assert_true(bad(a, record(fields(4, [1, 10, 6])[:]), 5, 4))
}

///|
test "partial reset parameter must be empty, missing extension cannot be used locally" {
  let c = Connection::new(Server)
  assert_true(
    bad(c, record(fields(TP_FRAME, [3], tail=b"\x1d\x01\x00")[:]), 8, TP_FRAME),
  )
  let (a, _) = pair()
  ignore(a.open_stream(Bidi))
  let rejected = try {
    a.reset_stream_at(0, 0, 0)
    false
  } catch {
    Local(_) => true
    _ => false
  }
  assert_true(rejected && a.phase() == Active && a.take_output().is_empty())
}

///|
test "coalesce ping replies while transport output is blocked" {
  let (a, b) = pair()
  for i = 0; i < 200; i = i + 1 {
    a.ping(i.to_int64())
  }
  ignore(deliver(a, b))
  assert_true(deliver(b, a) == [Pong(199)])
}

///|
test "implicit stream counts require constant space even for large valid IDs" {
  let (a, _) = pair(p={ ..Parameters::default(), streams_bidi: MAX_STREAMS, })
  ignore(inject(a, 17, [MAX_VAR - 2, 1]))
  assert_true(a.peer_opened(Bidi) == MAX_STREAMS && a.streams.length() == 1)
}

///|
test "oversized local datagram and pre-handshake operations leave state usable" {
  let c = Connection::new(Client)
  let refused = try {
    ignore(c.open_stream(Bidi))
    false
  } catch {
    Local(_) => true
    _ => false
  }
  assert_true(refused && c.phase() == Handshake)
  let (a, _) = pair(p={ ..Parameters::default(), max_datagram_frame_size: 1, })
  let too_large = try {
    a.send_datagram(b"x")
    false
  } catch {
    Local(_) => true
    _ => false
  }
  assert_true(too_large && a.phase() == Active)
}

///|
test "blocked notices are per limit and do not repeat on retries" {
  let (a, b) = pair(p={
    ..Parameters::default(),
    max_data: 0,
    bidi_remote: 0,
    streams_uni: 0,
  })
  assert_true(a.open_stream(Uni) is None && a.open_stream(Uni) is None)
  ignore(a.open_stream(Bidi))
  assert_true(a.write(0, b"x") == 0 && a.write(0, b"x") == 0)
  assert_true(
    deliver(a, b) ==
    [StreamsBlocked(Uni, 0), DataBlocked(0), StreamDataBlocked(0, 0)],
  )
  b.grant_data(2)
  b.grant_stream_data(0, 2)
  ignore(deliver(b, a))
  assert_true(
    a.write(0, b"ok", fin=true) == 2 && deliver(a, b) == [Data(0, b"ok", true)],
  )
}

///|
test "explicit record limit above default works with independent datagram size" {
  let p = {
    ..Parameters::default(),
    max_record_size: 17000,
    max_datagram_frame_size: 20000,
  }
  let (a, b) = pair(p~)
  let full = Bytes::make(16999, b'x')
  a.send_datagram(full[:])
  assert_true(deliver(a, b) == [Datagram(full)])
  let rejected = try {
    a.send_datagram(Bytes::make(17000, b'x')[:])
    false
  } catch {
    Local(_) => true
    _ => false
  }
  assert_true(rejected && a.phase() == Active)
}

///|
test "zero-length FIN and duplicate FIN do not repeat end-of-stream delivery" {
  let (a, b) = pair(p={ ..Parameters::default(), max_data: 0, bidi_remote: 0, })
  ignore(a.open_stream(Bidi))
  assert_true(a.write(0, b"", fin=true) == 0)
  assert_true(deliver(a, b) == [Data(0, b"", true)])
  assert_true(inject(b, 9, [0]).is_empty())
}

///|
test "all receive chunk boundaries produce the same interleaved events" {
  let (writer, _) = pair()
  ignore(writer.open_stream(Bidi))
  ignore(writer.open_stream(Uni))
  ignore(writer.write(0, b"first"))
  ignore(writer.write(2, b"second", fin=true))
  ignore(writer.write(0, b"last", fin=true))
  writer.ping(2)
  let wire = @buffer.Buffer()
  for msg in writer.take_output() {
    wire.write_bytesview(msg[:])
  }
  let bytes = wire.to_bytes()
  for step = 1; step <= bytes.length(); step = step + 1 {
    let (_, reader) = pair()
    let out = []
    for pos = 0; pos < bytes.length(); pos = pos + step {
      reader.receive(bytes[pos:(pos + step).min(bytes.length())], e => {
        out.push(e)
      })
    }
    assert_true(
      out ==
      [
        Data(0, b"first", false),
        Data(2, b"second", true),
        Data(0, b"last", true),
      ],
    )
    assert_true(reader.take_output() == [record(fields(PING_RES, [2])[:])])
  }
}
