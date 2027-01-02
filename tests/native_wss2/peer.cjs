// Independent RFC 8441 Extended CONNECT WebSocket-over-HTTP/2 peer suite.
// Uses Node.js built-in nghttp2 (`node:http2`) + `ws` (`Receiver`/`Sender`) across
// 2-cert ECDSA P-256, ECDSA P-384, and RSA-2048 chains on IPv4 and IPv6 loopback.
const { strict: assert } = require('node:assert')
const { once } = require('node:events')
const { readFileSync } = require('node:fs')
const http2 = require('node:http2')
const tls = require('node:tls')
const { Receiver, Sender } = require('ws')

const idP256 = { key: readFileSync('p256_leaf.key'), cert: readFileSync('p256_chain.pem') }
const idP384 = { key: readFileSync('p384_leaf.key'), cert: readFileSync('p384_chain.pem') }
const idRsa  = { key: readFileSync('rsa_leaf.key'),  cert: readFileSync('rsa_chain.pem') }

function frame(opcode, bytes, fin = true) {
  return Buffer.concat(Sender.frame(Buffer.from(bytes), { mask: false, opcode, fin, readOnly: true }))
}
const finish = frame(8, [3, 232])

function attachH2Handlers(srv, expectedPort, label) {
  const pairs = new WeakMap()
  srv.on('sessionError', error => {
    if (!['ECONNRESET', 'ERR_HTTP2_SESSION_ERROR', 'ERR_HTTP2_ERROR'].includes(error.code)) throw error
  })
  srv.on('tlsClientError', () => {
    // Expected on untrusted-CA / expired-UTC / wrong-SAN client refusals
  })
  srv.on('stream', (stream, headers) => {
    const session = stream.session
    assert.equal(session.socket.getProtocol(), 'TLSv1.3')
    assert.equal(session.socket.alpnProtocol, 'h2')
    assert.equal(session.socket.servername, 'echo.fixture.test')
    assert.equal(headers[':authority'], `echo.fixture.test:${expectedPort}`)
    assert.equal(headers[':method'], 'CONNECT')
    assert.equal(headers[':scheme'], 'https')
    assert.equal(headers[':protocol'], 'websocket')
    assert.equal(headers.origin, `https://echo.fixture.test:${expectedPort}`)
    assert.equal(headers['sec-websocket-version'], '13')
    for (const forbidden of ['sec-websocket-key', 'connection', 'upgrade', 'cookie', 'authorization']) {
      assert.equal(headers[forbidden], undefined)
    }
    const path = headers[':path']
    assert.equal(stream.id, path === '/b' ? 3 : 1)
    console.log('open', label, path)
    stream.on('error', error => {
      if (!['ECONNRESET', 'ERR_HTTP2_STREAM_ERROR'].includes(error.code)) throw error
    })
    if (path === '/refuse') {
      stream.respond({ ':status': 403 })
      return stream.end()
    }
    if (path === '/reset') {
      return stream.close(http2.constants.NGHTTP2_CANCEL)
    }
    if (path === '/silent') {
      return
    }
    if (path === '/wrongproto') {
      stream.respond({ ':status': 200, 'sec-websocket-protocol': 'wrong.v1' })
      return
    }
    const respHeaders = { ':status': 200, 'x-reused': 'dynamic response header' }
    if (path === '/proto') {
      assert.equal(headers['sec-websocket-protocol'], 'chat.v1')
      respHeaders['sec-websocket-protocol'] = 'chat.v1'
    }
    stream.respond(respHeaders)
    if (path === '/cancel') {
      return
    }
    assert(['/a', '/b', '/single', '/proto'].includes(path))
    const receiver = new Receiver({ isServer: true, maxPayload: 4096 })
    stream.on('data', bytes => receiver.write(bytes))
    receiver.on('message', (bytes, binary) => {
      assert.equal(binary, path === '/b')
      assert.deepEqual(bytes, binary ? Buffer.from([0, 1, 128, 255]) : Buffer.from('hi 🌐'))
      if (path === '/single' || path === '/proto') {
        stream.write(frame(1, bytes))
        return
      }
      if (!pairs.has(session)) pairs.set(session, {})
      const active = pairs.get(session)
      active[path] = { stream, bytes }
      if (!active['/a'] || !active['/b']) return
      const text = active['/a']
      const bin = active['/b']
      // Split multibyte UTF-8 scalar 🌐 across a PING and sibling binary stream reply!
      text.stream.write(frame(1, text.bytes.subarray(0, 5), false))
      bin.stream.end(Buffer.concat([frame(2, bin.bytes), finish]))
      text.stream.write(Buffer.concat([frame(9, 'check'), frame(0, text.bytes.subarray(5))]))
      console.log('multiplexed')
    })
    receiver.on('pong', bytes => {
      assert.equal(path, '/a')
      assert.deepEqual(bytes, Buffer.from('check'))
      console.log('pong')
    })
    receiver.on('conclude', code => {
      assert.equal(code, 1000)
      if (path !== '/b') stream.end(finish)
      console.log('close', label, path)
    })
    stream.on('end', () => console.log('end', label, path))
  })
}

const serverP256 = http2.createSecureServer({ ...idP256, settings: { enableConnectProtocol: true } })
attachH2Handlers(serverP256, 38187, 'p256_v4')

const disabled = http2.createSecureServer({ ...idP256, settings: { enableConnectProtocol: false } })
disabled.on('stream', () => assert.fail('missing enableConnectProtocol permission'))
disabled.on('sessionError', error => {
  if (!['ECONNRESET', 'ERR_HTTP2_SESSION_ERROR', 'ERR_HTTP2_ERROR'].includes(error.code)) throw error
})

const unnegotiated = tls.createServer(idP256, socket => {
  assert(!socket.alpnProtocol)
  let received = 0
  socket.on('data', bytes => { received += bytes.length })
  socket.on('error', () => {})
  socket.on('close', () => {
    assert.equal(received, 0)
    console.log('no premature bytes')
  })
})
unnegotiated.on('tlsClientError', () => console.log('no premature bytes'))

const legacy = tls.createServer({ ...idP256, maxVersion: 'TLSv1.2', ALPNProtocols: ['h2'] }, () => assert.fail('legacy TLS'))
legacy.on('tlsClientError', () => console.log('legacy refused'))

const serverP384 = http2.createSecureServer({ ...idP384, settings: { enableConnectProtocol: true } })
attachH2Handlers(serverP384, 38191, 'p384_v4')

const serverRsa = http2.createSecureServer({ ...idRsa, settings: { enableConnectProtocol: true } })
attachH2Handlers(serverRsa, 38192, 'rsa_v4')

const serverV6 = http2.createSecureServer({ ...idP256, settings: { enableConnectProtocol: true } })
attachH2Handlers(serverV6, 38193, 'p256_v6')

async function run() {
  const listeners = [
    [serverP256, 38187, '127.0.0.1'],
    [disabled, 38188, '127.0.0.1'],
    [unnegotiated, 38189, '127.0.0.1'],
    [legacy, 38190, '127.0.0.1'],
    [serverP384, 38191, '127.0.0.1'],
    [serverRsa, 38192, '127.0.0.1'],
    [serverV6, 38193, '::1'],
  ]
  for (const [srv, port, host] of listeners) {
    srv.listen(port, host)
    await once(srv, 'listening')
  }
  console.log('ready')
}

run().catch(err => {
  console.error(err)
  process.exit(1)
})
