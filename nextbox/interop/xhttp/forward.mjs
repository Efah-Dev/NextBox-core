// a second way to the server for the tests: TCP 20816 is passed on to 20811, and the number of connections that came
// this way is kept in forward.count
import net from 'node:net'
import fs from 'node:fs'
let count = 0
fs.writeFileSync('forward.count', '0')
net.createServer((from) => {
  fs.writeFileSync('forward.count', String(++count))
  const to = net.connect(20811, '127.0.0.1')
  from.pipe(to); to.pipe(from)
  from.on('error', () => to.destroy()); to.on('error', () => from.destroy())
}).listen(20816, '127.0.0.1')
