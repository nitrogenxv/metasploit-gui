require 'net/http'
require 'openssl'
require 'msgpack'

pw = File.read('/tmp/pw.txt').strip
body = MessagePack.pack(['auth.login', 'msf', pw])

uri = URI('https://127.0.0.1:55553/api/')
http = Net::HTTP.new(uri.host, uri.port)
http.use_ssl = true
http.verify_mode = OpenSSL::SSL::VERIFY_NONE

req = Net::HTTP::Post.new(uri.path)
req['Content-Type'] = 'binary/message-pack'
req.body = body

res = http.request(req)
parsed = MessagePack.unpack(res.body)
parsed.delete('error_backtrace')
puts parsed.inspect
