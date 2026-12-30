// Fixture peer only. Node's HTTP/2 stack handles settings, HPACK and stream
// interleaving. ws constructs and receives the RFC 6455 frames at both ends.
const http2 = require('node:http2')
const { once } = require('node:events')
const { setTimeout: pause } = require('node:timers/promises')
const { strict: assert } = require('node:assert')
const { Receiver, Sender } = require('ws')

function frame(mask, opcode, data, fin = true) {
  return Buffer.concat(Sender.frame(Buffer.from(data), { mask, opcode, fin, readOnly: true }))
}

function receive(stream, isServer) {
  const receiver = new Receiver({ isServer, maxPayload: 65536 })
  stream.on('data', bytes => receiver.write(bytes))
  return receiver
}

const done = Buffer.from([3, 232])
const port = 38086
const server = http2.createServer({ settings: { enableConnectProtocol: true } })
server.on('stream', (stream, headers) => {
  const path = headers[':path']
  if (headers[':method'] === 'GET') {
    stream.respond({ ':status': 200 })
    stream.end('ordinary HTTP response')
    return
  }
  assert.equal(headers[':method'], 'CONNECT')
  assert.equal(headers[':protocol'], 'websocket')
  assert.equal(headers['sec-websocket-version'], '13')
  assert.equal(headers['sec-websocket-key'], undefined)
  if (path === '/refused') {
    stream.respond({ ':status': 403 })
    stream.end()
    return
  }
  stream.respond({ ':status': 200 })
  const receiver = receive(stream, true)
  receiver.on('ping', bytes => stream.write(frame(false, 10, bytes)))
  receiver.on('message', (bytes, binary) => stream.write(frame(false, binary ? 2 : 1, bytes)))
  receiver.on('conclude', code => {
    assert.equal(code, 1000)
    stream.end(frame(false, 8, done))
  })
})

async function run() {
  server.listen(port, '127.0.0.1')
  await once(server, 'listening')
  const session = http2.connect('http://127.0.0.1:' + port)
  const [settings] = await once(session, 'remoteSettings')
  assert.equal(settings.enableConnectProtocol, true)
  function open(path) {
    return session.request({
      ':method': 'CONNECT', ':protocol': 'websocket', ':path': path,
      ':scheme': 'http', ':authority': '127.0.0.1:' + port,
      'sec-websocket-version': '13', origin: 'http://127.0.0.1:' + port
    }, { endStream: false })
  }
  const first = open('/first')
  const other = open('/second')
  const ordinary = session.request({ ':path': '/' })
  ordinary.resume()
  const rejected = open('/refused')
  const replies = await Promise.all([first, other, ordinary, rejected].map(stream => once(stream, 'response')))
  assert.deepEqual(replies.map(([headers]) => headers[':status']), [200, 200, 200, 403])
  rejected.end()
  rejected.resume()
  const text = receive(first, false)
  const binary = receive(other, false)
  const payload = Buffer.from('hello 🌐')
  const bytes = Buffer.from([0, 17, 255])
  const [echo, second, pong] = [once(text, 'message'), once(binary, 'message'), once(text, 'pong')]
  const opening = frame(true, 1, payload.subarray(0, 8), false)
  // Split a masked header between DATA records. Interleave the other
  // stream and end the text with the rest of a split UTF-8 character.
  first.write(opening.subarray(0, 3))
  await pause(20)
  other.write(frame(true, 2, bytes))
  first.write(Buffer.concat([opening.subarray(3), frame(true, 9, 'ping'), frame(true, 0, payload.subarray(8))]))
  assert.deepEqual(await echo, [payload, false])
  assert.deepEqual(await second, [bytes, true])
  assert.deepEqual(await pong, [Buffer.from('ping')])
  const closed = [once(text, 'conclude'), once(binary, 'conclude')]
  first.end(frame(true, 8, done))
  other.end(frame(true, 8, done))
  for (const [code] of await Promise.all(closed)) assert.equal(code, 1000)
  session.close()
  server.close()
}
run().catch(error => { console.error(error); process.exit(1) })
