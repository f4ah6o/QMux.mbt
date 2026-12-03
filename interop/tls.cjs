// TLS driver for the fixed-size echo application used by the Go interop tests.
const fs = require("node:fs");
const tls = require("node:tls");
const app = require("../_build/js/debug/build/interop/endpoint/endpoint.js");
const [role, port, certFile, keyFile] = process.argv.slice(2);
const alpn = "echo-qmux-02"; // Private identifier for this test application.
const certificate = fs.readFileSync(certFile);
let listener;
const deadline = setTimeout(() => { throw Error("interop timeout"); }, 12000);

function drive(socket) {
  if (socket.alpnProtocol !== alpn) throw Error("application ALPN mismatch");
  const server = role === "server";
  const e = app.new_endpoint(server);
  const start = performance.now();
  const now = () => Math.floor(performance.now() - start);
  const queue = [];
  let waiting = false;

  function flush() {
    app.take_output(e, bytes => queue.push(bytes));
    if (waiting || socket.writableEnded) return;
    while (queue.length) {
      const record = queue.shift();
      const ready = socket.write(record, err => {
        if (err) throw err;
        app.sent_record(e, now());
      });
      if (!ready) {
        waiting = true;
        socket.once("drain", () => { waiting = false; flush(); });
        return;
      }
    }
    if (app.ending(e)) socket.end();
  }

  // Reads remain enabled even when the write side is waiting for drain.
  socket.on("data", chunk => { app.step(e, chunk, now()); flush(); });
  socket.on("end", () => { app.end_input(e); flush(); });
  socket.on("error", err => { throw err; });
  socket.on("close", () => {
    clearTimeout(deadline);
    if (!app.succeeded(e)) throw Error("missing stream or datagram");
    if (listener) listener.close();
    console.log("PASS");
  });
  flush();
}

if (role === "server") {
  listener = tls.createServer({
    key: fs.readFileSync(keyFile), cert: certificate, minVersion: "TLSv1.3",
    ALPNProtocols: [alpn], allowHalfOpen: true,
  }, drive);
  listener.listen(0, "127.0.0.1", () => console.log(listener.address().port));
} else {
  const socket = tls.connect({
    host: "127.0.0.1", port: Number(port), servername: "localhost",
    ca: certificate, minVersion: "TLSv1.3", ALPNProtocols: [alpn], allowHalfOpen: true,
  }, () => drive(socket));
  socket.on("error", err => { throw err; });
}
