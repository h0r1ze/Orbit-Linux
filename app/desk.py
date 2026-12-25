"""Ephemeral OpenSSH terminals for the authenticated loopback console."""
import ssh_help
import base64
import errno
import fcntl
import os
import pty
import secrets
import struct
import subprocess
import termios
import threading
import time

groups = {}
lock = threading.RLock()
on_error = None


def resize(fd, cols, rows):
    if type(cols) is not int or type(rows) is not int:
        raise ValueError('Некорректный размер окна')
    dims = struct.pack('HHHH', max(2, min(rows, 400)), max(10, min(cols, 600)), 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, dims)


class Pane:
    def __init__(self, ssh, host):
        self.host = host
        self.fd, slave = pty.openpty()
        self.pending = bytearray()
        self.intro = bytearray()
        self.last_intro = ''
        self.interacted = False
        self.ready = False
        self.diagnostic = ''
        self.hint = ''
        try:
            os.set_blocking(self.fd, False)
            resize(self.fd, 80, 24)
            args = ssh + ['-tt', '-e', 'none', '-oBatchMode=yes', '-oRemoteCommand=none',
                          '-oServerAliveInterval=20', '-oServerAliveCountMax=2', host]
            self.proc = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave,
                                         start_new_session=True, env=dict(os.environ, LC_MESSAGES='C', TERM='xterm-256color'))
        except Exception:
            os.close(self.fd)
            raise
        finally:
            os.close(slave)

    def alive(self):
        return self.fd is not None and self.proc.poll() is None

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
            self.pending.clear()
            self.last_intro = self.intro.decode('utf-8', 'replace').strip()
            self.intro.clear()
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.wait()

    def tick(self, change):
        data = b''
        if self.fd is not None:
            try:
                if 'size' in change:
                    resize(self.fd, *change['size'])
                if self.pending and self.alive():
                    try:
                        del self.pending[:os.write(self.fd, self.pending)]
                    except BlockingIOError:
                        pass
                try:
                    data = os.read(self.fd, 32768)
                    if data:
                        if not self.interacted and len(self.intro) < 2048:
                            self.intro.extend(data[:2048 - len(self.intro)])
                            self.diagnostic = ssh_help.explain(bytes(self.intro))
                        self.ready = True
                    else:
                        self.close()
                except BlockingIOError:
                    pass
            except OSError as exc:
                if exc.errno==errno.EIO:
                    try:
                        self.proc.wait(timeout=0.15)
                    except subprocess.TimeoutExpired:
                        pass
                self.close()
                if exc.errno not in (errno.EIO, errno.EBADF):
                    raise
        state = 'closed' if self.fd is None else ('active' if self.ready and self.alive() else 'waiting')
        if state=='closed' and self.diagnostic is not None:
            hint=self.diagnostic or ssh_help.GENERIC
            if self.proc.returncode==255 or (hint!=ssh_help.GENERIC and self.proc.returncode not in (0,-9)):
                self.hint=hint
                if on_error:
                    try:
                        on_error(self.host,self.hint,f"{self.last_intro} [rc={self.proc.returncode}]".strip())
                    except Exception:
                        pass
            self.diagnostic=None
        return dict(state=state, hint=self.hint, data=base64.b64encode(data).decode('ascii'))


def start(rows, ssh, owner=None):
    with lock:
        panes = {}
        try:
            for row in rows:
                panes[str(row['id'])] = Pane(ssh(row['host']) if callable(ssh) else ssh, row['host'])
        except Exception:
            for pane in panes.values():
                pane.close()
            raise
        sid = secrets.token_hex(24)
        groups[sid] = dict(owner=owner, panes=panes, seen=time.monotonic(), used=time.monotonic())
        return dict(sid=sid)


def close(sid, owner=None):
    with lock:
        if sid not in groups or groups[sid]["owner"] != owner:
            return
        group = groups.pop(sid)
        if group:
            for pane in group['panes'].values():
                pane.close()


def exchange(d, owner=None):
    sid = d.get('sid')
    with lock:
        group = groups.get(sid)
        if not group or group['owner'] != owner:
            raise ValueError('Сеанс завершён. Откройте панели заново.')
        panes = group['panes']
        changes = d.get('changes', {})
        if type(changes) is not dict or not changes.keys() <= panes.keys():
            raise ValueError('Неизвестная панель')
        group['seen'] = time.monotonic()
        inputs = {}
        for key, change in changes.items():
            if change.get('close'):
                panes[key].close()
            text = change.get('input')
            if text:
                inputs[key] = text.encode('utf-8')
        if 'line' in d:
            line, ids = d['line'], d.get('ids')
            if (inputs or type(line) is not str or not line.strip() or not line.isprintable()
                    or len(line.encode('utf8')) > 3500 or type(ids) is not list or not ids
                    or any(type(i) is not str or i not in panes for i in ids)):
                raise ValueError('Нужны адресаты и одна строка до 3500 байт.')
            inputs = {i: (line+'\r').encode('utf-8') for i in ids}
        for key, payload in inputs.items():
            pane = panes[key]
            if not pane.ready or not pane.alive() or len(pane.pending)+len(payload)>65536:
                return dict(rejected=True, panes={k:p.tick(changes.get(k, {})) for k,p in panes.items()})
        if inputs:
            group['used'] = time.monotonic()
        for key, payload in inputs.items():
            panes[key].interacted = True
            panes[key].pending.extend(payload)
        return dict(panes={k:p.tick(changes.get(k, {})) for k,p in panes.items()})


def reap(stop):
    while not stop.wait(10):
        with lock:
            now = time.monotonic()
            for sid, group in list(groups.items()):
                if now-group['seen']>120 or now-group['used']>900:
                    close(sid, group['owner'])


def detach_remote(pc):
    with lock:
        for sid, group in list(groups.items()):
            if group['owner'] is not None and str(pc) in group['panes']:
                close(sid, group['owner'])


def shutdown(owner=None):
    with lock:
        for sid in list(groups):
            close(sid, owner)
