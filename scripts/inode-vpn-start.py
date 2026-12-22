#!/usr/bin/python3
"""Read a root-only VPN configuration and replace this process with inode."""
import os
import shlex
import stat
import sys

CONFIG = '/etc/inode/vpn.conf'
BINARY = '/usr/local/bin/inode'
FIELDS = {'GATEWAY', 'USERNAME', 'SERVERCERT', 'PASSWORD'}


def read_config(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'r', encoding='utf-8') as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError('VPN configuration must be a root-owned private regular file')
        data = file.read(16385)
    if len(data) > 16384:
        raise ValueError('VPN configuration too large')
    fields = {}
    for line in data.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if not sep or key not in FIELDS or key in fields:
            raise ValueError('Unknown, duplicate or malformed VPN configuration field')
        value = value.strip()
        if value.startswith(('"', "'")):
            tokens = shlex.split(value, comments=False, posix=True)
            if len(tokens) != 1:
                raise ValueError('Invalid quoted VPN configuration value')
            value = tokens[0]
        if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError('Invalid VPN configuration value')
        fields[key] = value
    if fields.keys() != FIELDS:
        raise ValueError('Missing VPN configuration field')
    return fields


def main():
    fields = read_config(CONFIG)
    password = fields.pop('PASSWORD').encode('utf-8') + b'\n'
    if len(password) > 4097:
        raise ValueError('VPN password exceeds the client limit')
    read_fd, write_fd = os.pipe()
    try:
        # A nonblocking bounded write cannot hang if the pipe is unusually small.
        os.set_blocking(write_fd, False)
        if os.write(write_fd, password) != len(password):
            raise ValueError('Unable to prepare VPN credential input')
    finally:
        os.close(write_fd)
    if read_fd != 0:
        os.dup2(read_fd, 0)
        os.close(read_fd)
    else:
        os.set_inheritable(0, True)
    for name in ('PASSWORD', 'INODE_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'):
        os.environ.pop(name, None)
    args = [BINARY, 'connect', fields['GATEWAY'], '--user', fields['USERNAME'],
            '--servercert', fields['SERVERCERT'], '--password-stdin', '--gateway-routes']
    os.execv(BINARY, args)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError):
        # Configuration values, including submitted passwords, must never be logged.
        sys.exit('Unable to start VPN: check protected configuration and installed client')
