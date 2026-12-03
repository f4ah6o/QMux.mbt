// Uses only the public API. The two endpoints deliberately share no connection state.

///|
test "public API: client and server exchange a bidirectional stream" {
  let client = @qmux.Connection::new(Client)
  let server = @qmux.Connection::new(Server)
  for record in client.take_output() {
    server.receive(record[:], _ => ())
  }
  for record in server.take_output() {
    client.receive(record[:], _ => ())
  }

  guard client.open_stream(Bidi) is Some(id) else { fail("no credit") }
  assert_true(client.write(id, b"hello", fin=true) == 5)
  let events = []
  for record in client.take_output() {
    server.receive(record[:], ev => events.push(ev))
  }
  assert_true(events == [@qmux.Data(id, b"hello", true)])

  assert_true(server.write(id, b"world", fin=true) == 5)
  events.clear()
  for record in server.take_output() {
    client.receive(record[:], ev => events.push(ev))
  }
  assert_true(events == [@qmux.Data(id, b"world", true)])
}
