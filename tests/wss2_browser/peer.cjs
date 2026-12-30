// Independent HTTPS and RFC 8441 peer on the same verified origin.
const { strict: assert } = require('node:assert')
const { readFileSync } = require('node:fs')
const http2 = require('node:http2')
const { Receiver, Sender } = require('ws')

const server = http2.createSecureServer({
  key: readFileSync('peer.key'),
  cert: readFileSync('peer.pem'),
  allowHTTP1: true,
  settings: {enableConnectProtocol: true, initialWindowSize: 1024}
})
function frame(opcode, bytes) {
  return Buffer.concat(Sender.frame(Buffer.from(bytes), {mask: false, opcode, fin: true, readOnly: true}))
}

server.on('request', (request, response) => {
  assert.equal(request.method, 'GET')
  if (request.url === '/visit') {
    assert.equal(request.headers.cookie, undefined)
    response.setHeader('Strict-Transport-Security', 'max-age=600')
    response.setHeader('Set-Cookie', 'session=kept; Path=/; Secure; HttpOnly')
  } else if (request.url === '/final') {
    assert.equal(request.headers.cookie, 'session=rotated')
  } else {
    assert.equal(request.url, '/check')
    assert.equal(request.headers.cookie, 'session=kept')
  }
  console.log('page', request.url)
  response.end('ok')
})
// Handle CONNECT with the HTTP/2 stream API.
server.on('connect', () => {})
let attempts = 0
server.on('stream', (stream, headers) => {
  if (headers[':method'] === 'GET') return
  assert.equal(stream.session.socket.getProtocol(), 'TLSv1.3')
  assert.equal(stream.session.socket.alpnProtocol, 'h2')
  assert.equal(headers[':method'], 'CONNECT')
  assert.equal(headers[':protocol'], 'websocket')
  assert.equal(headers[':authority'], 'echo.fixture.test:38091')
  const path = headers[':path']
  if (path.startsWith('/choice/')) {
    assert.equal(headers['sec-websocket-protocol'], 'chat.v2')
    assert.equal(headers.cookie, path.endsWith('/anon') ? undefined : 'session=rotated')
    assert.equal(headers.origin, 'https://echo.fixture.test:38091')
    const accepted = path.endsWith('/ok') || path.endsWith('/anon')
    const choice = {':status': 200}
    if (!path.endsWith('/missing')) choice['sec-websocket-protocol'] = path.endsWith('/wrong') ? 'Chat.v2' : 'chat.v2'
    if (path.endsWith('/extension')) choice['sec-websocket-extensions'] = 'permessage-deflate'
    if (!accepted || path.endsWith('/anon')) choice['set-cookie'] = 'session=wrong; Path=/; Secure'
    stream.respond(choice)
    console.log('choice', path)
    if (!accepted) {
      stream.on('data', () => assert.fail('DATA after failed selection'))
      return
    }
    const reader = new Receiver({isServer: true})
    stream.on('data', bytes => reader.write(bytes))
    reader.on('message', (bytes, binary) => {
      assert(!binary)
      assert.deepEqual(bytes, Buffer.from('echo'))
      stream.write(frame(1, bytes))
    })
    reader.on('conclude', code => {
      assert.equal(code, 1000)
      stream.end(frame(8, [3,232]))
    })
    return
  }
  assert.equal(headers['sec-websocket-protocol'], undefined)
  if (path === '/blocked' || path === '/flood') {
    assert.equal(headers.cookie, undefined)
    assert.equal(headers.origin, 'https://echo.fixture.test:38091')
    stream.on('error', error => assert(['ECONNRESET', 'ERR_HTTP2_STREAM_ERROR'].includes(error.code)))
    stream.on('data', () => assert.fail('sent DATA at zero credit'))
    stream.session.settings({initialWindowSize: 0}, () => {
      console.log('stalled', path)
      stream.respond({':status': 200})
      stream.write(frame(1, 'first'))
      if (path === '/flood') stream.write(frame(2, 'second'))
    })
    return
  }
  assert.equal(path, '/socket?data=a')
  assert.equal(headers.origin, 'https://echo.fixture.test:38091')
  attempts++
  assert.equal(headers.cookie, attempts <= 2 ? undefined : 'session=kept')
  assert.equal(headers.authorization, undefined)
  const denied = {'set-cookie': 'session=wrong; Path=/; Secure', 'strict-transport-security': 'max-age=0'}
  if (attempts === 3) {
    stream.respond({...denied, ':status': 307, location: '/never'})
    console.log('redirect')
    return
  }
  if (attempts === 4) {
    stream.respond({...denied, ':status': 200, 'content-type': 'x'.repeat(2049)})
    console.log('oversized')
    return
  }
  if (attempts === 5) {
    stream.respond({':status': 200, 'set-cookie': 'session=rotated; Path=/; Secure; HttpOnly'})
    console.log('private')
  } else {
    stream.respond({':status': 200, ...denied})
    console.log('anonymous')
  }
  const receiver = new Receiver({isServer: true, maxPayload: 4096})
  const sustained = attempts === 5
  let rounds = 0
  let pieces = 0
  let echoed = false
  stream.on('data', bytes => {
    if (sustained && echoed && !pieces++) {
      assert(bytes.length > 0 && bytes.length <= 1024)
      stream.write(frame(1, 'early'))
    }
    receiver.write(bytes)
  })
  receiver.on('message', (bytes, binary) => {
    if (binary) {
      assert(sustained && echoed)
      const expected = Buffer.alloc(4096)
      expected.writeUInt16BE(rounds++)
      expected[4095] = 173
      assert.deepEqual(bytes, expected)
      stream.write(frame(2, bytes))
      return
    }
    assert(!echoed)
    echoed = true
    assert.deepEqual(bytes, Buffer.from('echo'))
    stream.write(frame(1, bytes))
    console.log('echo')
  })
  receiver.on('conclude', code => {
    assert.equal(code, 1000)
    if (sustained) {
      assert.equal(rounds, 512)
      assert(pieces > rounds)
      console.log('verified', rounds * 4096)
    }
    stream.end(frame(8, [3,232]))
    console.log('closed')
  })
})
server.listen(38091, '127.0.0.1', () => console.log('ready'))
