#!/usr/bin/env python3
"""Linux local VPN benchmark using a synthetic TLS gateway and UDP traffic.

Run as root, e.g. sudo python3 examples/perf_e2e.py target/release/inode
"""
import argparse
import hashlib
import os
import select
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

LOCAL = '192.0.2.1'
REMOTE = '192.0.2.2'
PORT = 19090
PAYLOAD = bytes(1372)


def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def download_frame():
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 1400, 0, 0, 64, 17, 0,
                         socket.inet_aton(REMOTE), socket.inet_aton(LOCAL))
    header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
    udp = struct.pack('!HHHH', PORT, PORT, len(PAYLOAD) + 8, 0)
    return b'\x01\x00' + struct.pack('!H', 1400) + header + udp + PAYLOAD


def echo_reply(packet):
    packet = bytearray(packet)
    ihl = (packet[0] & 15) * 4
    if packet[9] != 1 or len(packet) < ihl + 8 or packet[ihl] != 8:
        return b''
    packet[12:16], packet[16:20] = packet[16:20], packet[12:16]
    packet[ihl] = 0
    packet[ihl + 2:ihl + 4] = b'\x00\x00'
    packet[ihl + 2:ihl + 4] = struct.pack('!H', checksum(packet[ihl:]))
    packet[10:12] = b'\x00\x00'
    packet[10:12] = struct.pack('!H', checksum(packet[:ihl]))
    return b'\x01\x00' + struct.pack('!H', len(packet)) + packet


def response(conn, body, cookie=''):
    conn.sendall(('HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n%s\r\n' %
                  (len(body), cookie)).encode() + body)


def request(conn):
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = conn.recv(4096)
        if not chunk:
            raise RuntimeError('gateway request closed')
        data += chunk
    header, body = data.split(b'\r\n\r\n', 1)
    length = next((int(line.split(b':', 1)[1]) for line in header.split(b'\r\n')
                   if line.lower().startswith(b'content-length:')), 0)
    while len(body) < length:
        chunk = conn.recv(4096)
        if not chunk:
            raise RuntimeError('gateway request body closed')
        body += chunk
    return header.split(b' ', 2)[:2]


def gateway(listener, context, ready, start, duration, mbps, mode, result):
    try:
        for _ in range(3):
            with context.wrap_socket(listener.accept()[0], server_side=True) as conn:
                conn.settimeout(10)
                method, path = request(conn)
                if path == b'/svpn/index.cgi':
                    response(conn, b'<data><gatewayinfo><auth><supportPassword>true</supportPassword></auth><url><login>/login</login><logout>/logout</logout></url></gatewayinfo></data>')
                elif path == b'/login':
                    response(conn, b'<data><result>Success</result></data>',
                             'Set-Cookie: svpnginfo=benchmark; Path=/; Secure\r\n')
                elif method == b'NET_EXTEND':
                    conn.sendall(b'HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nROUTES: 192.0.2.2/32\r\n\r\n')
                    ready.set()
                    if not start.wait(10):
                        raise RuntimeError('benchmark not started')
                    conn.setblocking(False)
                    frame = download_frame()
                    rate = mbps * 1e6 / (8 * len(PAYLOAD))
                    begin = time.monotonic()
                    buffer = bytearray()
                    pending = b''
                    replies = b''
                    sent = received = 0
                    while time.monotonic() < begin + duration + 0.3:
                        elapsed = time.monotonic() - begin
                        if not pending and replies:
                            pending, replies = replies, b''
                        if mode != 'upload' and not pending and elapsed < duration:
                            count = min(32, max(0, int(elapsed * rate) - sent))
                            if count:
                                pending = frame * count
                                sent += count
                        readable, writable, _ = select.select([conn], [conn] if pending else [], [], 0.001)
                        if writable:
                            try:
                                pending = pending[conn.send(pending):]
                            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                                pass
                        if readable or conn.pending():
                            try:
                                chunk = conn.recv(65536)
                                if not chunk:
                                    break
                                buffer.extend(chunk)
                                offset = 0
                                while len(buffer) - offset >= 4:
                                    size = int.from_bytes(buffer[offset + 2:offset + 4], 'big')
                                    if len(buffer) - offset < size + 4:
                                        break
                                    if size == 1400 and buffer[offset + 13] == 17:
                                        received += 1
                                    elif size >= 28:
                                        replies += echo_reply(buffer[offset + 4:offset + size + 4])
                                    offset += size + 4
                                del buffer[:offset]
                            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                                pass
                    result.update(upload=received, download_sent=sent)
                else:
                    raise RuntimeError('unexpected request')
        # The CLI logs out after the synthetic gateway closes the tunnel.
        with context.wrap_socket(listener.accept()[0], server_side=True) as conn:
            conn.settimeout(10)
            request(conn)
            response(conn, b'<data/>')
    except Exception as exc:
        result['error'] = str(exc)
        ready.set()


def proc_stats(pid):
    with open('/proc/%d/stat' % pid) as f:
        fields = f.read().rsplit(')', 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK'), int(fields[21]) * os.sysconf('SC_PAGE_SIZE')


def benchmark(binary, context, pin, mode, duration, mbps, extra):
    ready, start = threading.Event(), threading.Event()
    result = {}
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(15)
        worker = threading.Thread(target=gateway, args=(listener, context, ready, start, duration, mbps, mode, result), daemon=True)
        worker.start()
        with tempfile.TemporaryFile() as log:
            child = subprocess.Popen([binary, 'connect', 'https://127.0.0.1:%d' % listener.getsockname()[1],
                                      '--user', 'benchmark', '--password-stdin', '--servercert', pin,
                                      '--gateway-routes', '--reconnect-attempts', '0'] + extra,
                                     stdin=subprocess.PIPE, stdout=log, stderr=log)
            try:
                child.stdin.write(b'benchmark-only\n')
                child.stdin.close()
                if not ready.wait(10) or 'error' in result:
                    raise RuntimeError(result.get('error', 'gateway timeout'))
                deadline = time.monotonic() + 10
                while True:
                    route = subprocess.check_output(['ip', 'route', 'get', REMOTE], universal_newlines=True)
                    if 'dev inode%d' % child.pid in route:
                        break
                    if child.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('client route not ready')
                    time.sleep(0.01)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                    udp.bind((LOCAL, PORT))
                    udp.setblocking(False)
                    cpu0, _ = proc_stats(child.pid)
                    begin = time.monotonic()
                    start.set()
                    ping = subprocess.Popen(['ping', '-c', '4', '-i', '0.1', '-W', '1', REMOTE],
                                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    rate = mbps * 1e6 / (8 * len(PAYLOAD))
                    sent = received = 0
                    while time.monotonic() < begin + duration + 0.15:
                        elapsed = time.monotonic() - begin
                        if mode != 'download' and elapsed < duration:
                            for _ in range(min(32, max(0, int(elapsed * rate) - sent))):
                                udp.sendto(PAYLOAD, (REMOTE, PORT))
                                sent += 1
                        for _ in range(128):
                            try:
                                udp.recv(2048)
                                received += 1
                            except BlockingIOError:
                                break
                        time.sleep(0.0005)
                    cpu1, rss = proc_stats(child.pid)
                    ping_stdout = ping.communicate(timeout=5)[0].decode()
                    if ping.returncode != 0:
                        raise RuntimeError('ICMP latency probe failed')
                    latency = ping_stdout.split('min/avg/max/mdev = ')[-1].split(' ')[0].split('/')[1]
                worker.join(15)
                if worker.is_alive() or 'error' in result:
                    raise RuntimeError(result.get('error', 'gateway did not finish'))
                child.wait(timeout=10)
                scale = len(PAYLOAD) * 8 / duration / 1e6
                print('%-9s upload %.2f/%.2f Mbps download %.2f/%.2f Mbps CPU %.1f%% RSS %.1f MiB RTT %s ms' %
                      (mode, result['upload'] * scale, sent * scale, received * scale,
                       result['download_sent'] * scale, (cpu1 - cpu0) / duration * 100, rss / 2**20, latency), flush=True)
            finally:
                start.set()
                if child.poll() is None:
                    child.send_signal(signal.SIGTERM)
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                if 'error' in result:
                    log.seek(0)
                    print(log.read().decode(errors='replace'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--seconds', type=float, default=3)
    parser.add_argument('--mbps', type=float, default=50)
    parser.add_argument('--linux-offload', action='store_true')
    args = parser.parse_args()
    if args.seconds <= 0 or args.mbps <= 0:
        parser.error('seconds and mbps must be positive')
    with tempfile.TemporaryDirectory() as directory:
        cert, key = directory + '/cert.pem', directory + '/key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=localhost', '-keyout', key, '-out', cert], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(cert) as file:
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(file.read())).hexdigest()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        for mode in ('upload', 'download', 'duplex'):
            benchmark(os.path.abspath(args.binary), context, pin, mode, args.seconds, args.mbps,
                      ['--linux-offload'] if args.linux_offload else [])


if __name__ == '__main__':
    main()
