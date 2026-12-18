// local servers for the tests: HTTP on 20813, HTTPS on 20814 and a UDP echo on 20815. GET gives 300 KB (or ?big:
// 6 MB) of a known pattern, POST answers with the size and a checksum of what it got
import http from 'node:http'
import https from 'node:https'
import dgram from 'node:dgram'
import fs from 'node:fs'
import crypto from 'node:crypto'
const small = Buffer.alloc(300 * 1024, 'NextBox-core interop '), big = Buffer.alloc(6 * 1024 * 1024, 'NextBox-core interop, the long one ')
const handle = (req, res) => {
  if (req.method === 'POST') {
    const h = crypto.createHash('sha256'); let n = 0
    req.on('data', (c) => { h.update(c); n += c.length })
    req.on('end', () => res.end(n + ' ' + h.digest('hex')))
  } else res.end(req.url.includes('big') ? big : small)
}
http.createServer(handle).listen(20813, '127.0.0.1')
https.createServer({ key: fs.readFileSync('key.pem'), cert: fs.readFileSync('cert.pem') }, handle).listen(20814, '127.0.0.1')
const echo = dgram.createSocket('udp4')
echo.on('message', (m, from) => echo.send(m, from.port, from.address))
echo.bind(20815, '127.0.0.1')
