import http.server
import ssl

port = 4443

httpd = http.server.HTTPServer(('0.0.0.0', port), http.server.SimpleHTTPRequestHandler)

# 创建 SSL 上下文
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(certfile="./certs/server.crt", keyfile="./certs/server.key")

# 用 SSL 封装 socket
httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

print(f"Serving HTTPS on 0.0.0.0 port {port} (https://127.0.0.1:{port}/) ...")
httpd.serve_forever()
