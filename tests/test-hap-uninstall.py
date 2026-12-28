"""Exercise the installed CLI in a pseudo-terminal with disposable files and a fake systemctl."""
import os
import pty
import select
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

CLI = (Path(__file__).resolve().parents[1] / 'agent/hap.js').read_text()
NODE = shutil.which('node')


def check(answer=None, *, flags=(), pipe=False, stop_failure=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        install, state = root / 'opt', root / 'etc'
        unit = root / 'haproxy-panel-agent.service'
        wrapper, calls = root / 'hap', root / 'calls'
        install.mkdir()
        state.mkdir()
        (state / 'agent.json').write_text('{}')
        unit.touch()
        cli = install / 'hap.js'
        # Hard-coded paths and root check are redirected only in this disposable copy.
        source = CLI.replace("'/etc/systemd/system/'", repr(tmp + '/')).replace(
            "'/usr/local/bin/hap'", repr(str(wrapper)))
        assert '/etc/systemd/system/' not in source and '/usr/local/bin/hap' not in source
        cli.write_text(source.replace('process.getuid() === 0', 'true'))
        wrapper.write_text('#!/bin/sh\nexec "' + NODE + '" "' + str(cli) + '" "$@"\n')
        wrapper.chmod(0o755)
        ctl = root / 'systemctl'
        ctl.write_text('#!/bin/sh\necho "$@" >> "' + str(calls) + '"\n' +
                       ('if [ "$1" = stop ]; then exit 1; fi\n' if stop_failure else 'exit 0\n'))
        ctl.chmod(0o755)
        env = dict(PATH=tmp, HAP_INSTALL_DIR=str(install), HAP_STATE_DIR=str(state))
        args = [str(wrapper), 'uninstall', *flags]
        if pipe:
            p = subprocess.run(args, input=b'yes\n', capture_output=True, env=env, timeout=5)
            output = (p.stdout + p.stderr).decode()
        else:
            master, slave = pty.openpty()
            try:
                with subprocess.Popen(args, stdin=slave, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, env=env) as p:
                    try:
                        data = b''
                        deadline = time.monotonic() + 5
                        while '输入 yes 继续'.encode() not in data:
                            assert select.select([p.stdout], [], [], max(0, deadline - time.monotonic()))[0]
                            chunk = os.read(p.stdout.fileno(), 4096)
                            assert chunk, data.decode()
                            data += chunk
                        time.sleep(0.15)
                        assert p.poll() is None, 'exited before input: ' + (data + p.stdout.read()).decode()
                        assert not calls.exists()
                        os.write(master, answer)
                        output = (data + p.communicate(timeout=5)[0]).decode()
                    finally:
                        if p.poll() is None:
                            p.kill()
            finally:
                os.close(slave)
                os.close(master)
        removed = bool(flags or answer == b'yes\n') and not stop_failure
        for f in [unit, cli, state / 'agent.json', wrapper]:
            assert f.exists() != removed, (f, output)
        if removed:
            assert p.returncode == 0 and '卸载完成' in output, output
            assert calls.read_text().splitlines() == [
                'stop haproxy-panel-agent', 'disable haproxy-panel-agent',
                'reset-failed haproxy-panel-agent', 'daemon-reload']
        elif stop_failure:
            assert p.returncode != 0 and '卸载完成' not in output, output
            assert calls.read_text().splitlines() == ['stop haproxy-panel-agent']
        else:
            assert not calls.exists() and '卸载完成' not in output, output
            assert ('非交互' in output and p.returncode != 0) if pipe else '已取消' in output, output
        print('PASS hap uninstall', repr(answer), flags, 'stop failure' if stop_failure else '')


for line in [b'yes\n', b'no\n', b'\n', b'\x04', b'yes please\n']:
    check(line)
check(pipe=True)
check(pipe=True, flags=['--yes'])
check(pipe=True, flags=['-y'])
check(b'yes\n', stop_failure=True)
