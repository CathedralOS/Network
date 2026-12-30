// Independent HTTPS and RFC 8441 peer on the same verified origin.
const { strict: assert } = require('node:assert')
const { readFileSync } = require('node:fs')
const http2 = require('node:http2')
const { Receiver, Sender } = require('ws')

const server = http2.createSecureServer({
  key: readFileSync('peer.key'),
  cert: readFileSync('peer.pem'),
  allowHTTP1: true,
  settings: {enableConnectProtocol: true}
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
  assert.equal(headers[':path'], '/socket?data=a')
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
  stream.on('data', bytes => receiver.write(bytes))
  receiver.on('message', (bytes, binary) => {
    assert.equal(binary, false)
    assert.deepEqual(bytes, Buffer.from('echo'))
    stream.write(frame(1, bytes))
    console.log('echo')
  })
  receiver.on('conclude', code => {
    assert.equal(code, 1000)
    stream.end(frame(8, [3,232]))
    console.log('closed')
  })
})
server.listen(38091, '127.0.0.1', () => console.log('ready'))
