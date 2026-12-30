// Independent fixture peer. nghttp2 handles TLS application framing,
// settings and HPACK. ws rejects invalid masking, UTF-8 and fragments.
const { strict: assert } = require('node:assert')
const { once } = require('node:events')
const { readFileSync } = require('node:fs')
const http2 = require('node:http2')
const tls = require('node:tls')
const { Receiver, Sender } = require('ws')

const identity = {key: readFileSync('peer.key'), cert: readFileSync('peer.pem')}
const server = http2.createSecureServer({...identity, settings: {enableConnectProtocol: true}})
const legacy = tls.createServer({...identity, maxVersion: 'TLSv1.2', ALPNProtocols: ['h2']}, () => assert.fail('legacy TLS'))
legacy.on('tlsClientError', () => console.log('legacy refused'))
const disabled = http2.createSecureServer({...identity, settings: {enableConnectProtocol: false}})
const unnegotiated = tls.createServer(identity, socket => {
  assert(!socket.alpnProtocol)
  let received = 0
  socket.on('data', bytes => { received += bytes.length })
  socket.on('error', () => {})
  socket.on('close', () => {
    assert.equal(received, 0)
    console.log('no premature bytes')
  })
})
// With memory BIOs the client can refuse ALPN before flushing Finished.
unnegotiated.on('tlsClientError', () => console.log('no premature bytes'))
disabled.on('stream', () => assert.fail('missing permission'))
for (const service of [server, disabled]) {
  service.on('sessionError', error => {
    // Refused sessions may close without an HTTP/2 GOAWAY.
    if (error.code !== 'ECONNRESET') throw error
  })
}

function frame(opcode, bytes, fin = true) {
  return Buffer.concat(Sender.frame(Buffer.from(bytes), {mask: false, opcode, fin, readOnly: true}))
}
const finish = frame(8, [3, 232])
const pairs = new WeakMap()
function exchange(session, path, stream, bytes) {
  if (path === '/single') {
    stream.write(frame(1, bytes))
    return
  }
  if (!pairs.has(session)) pairs.set(session, {})
  const active = pairs.get(session)
  active[path] = {stream, bytes}
  if (!active['/a'] || !active['/b']) return
  const text = active['/a']
  const binary = active['/b']
  // A UTF-8 scalar straddles a ping and a different stream's reply.
  text.stream.write(frame(1, text.bytes.subarray(0, 5), false))
  binary.stream.end(Buffer.concat([frame(2, binary.bytes), finish]))
  text.stream.write(Buffer.concat([frame(9, 'check'), frame(0, text.bytes.subarray(5))]))
  console.log('multiplexed')
}

server.on('stream', (stream, headers) => {
  const session = stream.session
  assert.equal(session.socket.getProtocol(), 'TLSv1.3')
  assert.equal(session.socket.alpnProtocol, 'h2')
  assert.equal(session.socket.servername, 'echo.fixture.test')
  assert.equal(headers[':authority'], 'echo.fixture.test:38087')
  assert.equal(headers[':method'], 'CONNECT')
  assert.equal(headers[':scheme'], 'https')
  assert.equal(headers[':protocol'], 'websocket')
  assert.equal(headers.origin, 'https://echo.fixture.test:38087')
  assert.equal(headers['sec-websocket-version'], '13')
  for (const name of ['sec-websocket-key','connection','upgrade','cookie','authorization'])
    assert.equal(headers[name], undefined)
  const path = headers[':path']
  assert.equal(stream.id, path === '/b' ? 3 : 1)
  console.log('open', path)
  stream.on('error', error => {
    if (!['ECONNRESET','ERR_HTTP2_STREAM_ERROR'].includes(error.code)) throw error
  })
  if (path === '/refuse') {
    stream.respond({':status': 403})
    return stream.end()
  }
  if (path === '/reset') return stream.close(http2.constants.NGHTTP2_CANCEL)
  if (path === '/silent') return
  stream.respond({':status': 200, 'x-reused': 'dynamic response header'})
  if (path === '/cancel') return
  assert(['/a', '/b', '/single'].includes(path))
  const receiver = new Receiver({isServer: true, maxPayload: 4096})
  stream.on('data', bytes => receiver.write(bytes))
  receiver.on('message', (bytes, binary) => {
    assert.equal(binary, path === '/b')
    assert.deepEqual(bytes, binary ? Buffer.from([0,1,128,255]) : Buffer.from('hi 🌐'))
    exchange(session, path, stream, bytes)
  })
  receiver.on('pong', bytes => {
    assert.equal(path, '/a')
    assert.deepEqual(bytes, Buffer.from('check'))
    console.log('pong')
  })
  receiver.on('conclude', code => {
    assert.equal(code, 1000)
    if (path !== '/b') stream.end(finish)
    console.log('close', path)
  })
  stream.on('end', () => console.log('end', path))
})

async function run() {
  for (const [service, port] of [[server, 38087],[disabled, 38088],[unnegotiated, 38089],[legacy, 38090]]) {
    service.listen(port, '127.0.0.1')
    await once(service, 'listening')
  }
  console.log('ready')
}
run().catch(error => { console.error(error); process.exit(1) })
