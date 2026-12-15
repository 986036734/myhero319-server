"""Exercise real hidden Windows startup on isolated ports and a temporary save."""
from contextlib import closing, redirect_stdout
import io
import json
from pathlib import Path
import socket
import shutil
import sqlite3
import tempfile
import unittest

from server.myhero_accounts import AccountStore
from tools import myhero_service_manager as manager

ROOT = Path(__file__).resolve().parents[1]


def free_ports():
    sockets = []
    try:
        for _ in range(3):
            sock = socket.socket()
            sock.bind(('127.0.0.1', 0))
            sockets.append(sock)
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


class ServiceManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='oneclick_test_', dir=ROOT/'artifacts')
        self.folder = Path(self.temp.name)
        self.path = self.folder/'commands.json'
        self.config = json.loads((ROOT/'artifacts/runtime/myhero_restart_commands.json').read_text(encoding='utf-8-sig'))
        self.database = self.folder/'game.sqlite3'
        AccountStore(self.database).register('launch_fixture', 'Launcher_Test1!')
        login, game, http = free_ports()
        serverlist = self.folder/'ServerList.txt'
        serverlist.write_text(f'[loginserver]\nip=127.0.0.1\nport={login}\n', encoding='utf-8')
        def replace(args, flag, value):
            args[args.index(flag)+1] = str(value)
        gateway = self.config['gateway_args']
        replace(gateway, '--account-db', self.database)
        replace(gateway, '--server-list', serverlist)
        replace(gateway, '--game-port', game)
        replace(gateway, '--game-redirect-target', f'127.0.0.1:{game}')
        gateway.extend(['--port', str(login)])
        replace(self.config['http_args'], '--account-db', self.database)
        replace(self.config['http_args'], '--port', http)
        self.save()
        self.addCleanup(self.temp.cleanup)

    def save(self):
        self.path.write_text(json.dumps(self.config), encoding='utf-8')

    def test_current_features_and_same_save_are_preserved(self):
        loaded = manager.load_config(ROOT, self.path)
        self.assertEqual(loaded['account'], self.database)
        for flag in ('--experimental-battles', '--persistent-player-data', '--experimental-rooms', '--shop-catalog'):
            self.assertIn(flag, loaded['gateway'])
        self.assertEqual(loaded['gateway'], self.config['gateway_args'])

    def test_missing_save_is_not_created(self):
        self.database.unlink()
        with self.assertRaisesRegex(ValueError, '数据库不存在'):
            manager.load_config(ROOT, self.path)
        self.assertFalse(self.database.exists())

    def test_mismatched_save_is_refused(self):
        args = self.config['http_args']
        args[args.index('--account-db')+1] = str(self.folder/'other.sqlite3')
        self.save()
        with self.assertRaisesRegex(ValueError, '存档路径不一致'):
            manager.load_config(ROOT, self.path)

    def test_command_identity_preserves_arguments_with_spaces(self):
        args = ['-B', str(self.folder/'space directory'/'server.py'), '--sample', 'a"b\\']
        command = manager.subprocess.list2cmdline([self.config['python_executable'], *args])
        self.assertTrue(manager.same_command({'CommandLine': command}, self.config['python_executable'], args))
        self.assertFalse(manager.same_command({'CommandLine': command}, self.config['python_executable'], args+['--other']))

    def test_foreign_listener_is_not_adopted_or_stopped(self):
        port = manager.load_config(ROOT, self.path)['services'][1]['ports'][0]
        with closing(socket.socket()) as foreign:
            foreign.bind(('127.0.0.1', port))
            foreign.listen()
            with self.assertRaisesRegex(RuntimeError, '占用'):
                manager.ensure(ROOT, self.path, self.folder/'runtime')
            self.assertEqual(manager.listeners()[port], manager.os.getpid())
            self.assertFalse((self.folder/'runtime/myhero_gateway_state.json').exists())

    def test_real_cold_start_repeat_adoption_and_save_preservation(self):
        # The HTTP probe writes access logs beside the client executable.
        # Isolate these writes as well as the ports, account DB and runtime.
        client = self.folder / "client"
        client.mkdir()
        source = Path(self.config["client_executable"])
        for name in (source.name, "Resource.data", "ServerList.txt", "Data.index.txt"):
            shutil.copyfile(source.parent / name, client / name)
        self.config["client_executable"] = str(client / source.name)
        http = self.config["http_args"]
        http[http.index("--client-dir") + 1] = str(client)
        http[http.index("--data-index") + 1] = str(client / "Data.index.txt")
        self.save()
        captured = io.StringIO()
        with closing(sqlite3.connect(self.database)) as db:
            before = db.execute('SELECT * FROM accounts').fetchall()
        def cleanup():
            config = manager.load_config(ROOT, self.path)
            owners = manager.listeners()
            for spec in config['services']:
                pids = {owners[p] for p in spec['ports'] if p in owners}
                for pid, info in manager.process_commands(pids).items():
                    if manager.same_command(info, config['python'], spec['args']):
                        manager.powershell('$task=([Console]::In.ReadToEnd() | ConvertFrom-Json); Stop-Process -Id $task.pid -ErrorAction SilentlyContinue', {'pid': pid})
            for process in manager._children:
                process.wait(timeout=5)
        self.addCleanup(cleanup)
        with redirect_stdout(captured):
            first = manager.ensure(ROOT, self.path, self.folder/'runtime')
            second = manager.ensure(ROOT, self.path, self.folder/'runtime')
        self.assertTrue(first['ready'] and second['ready'])
        self.assertTrue(all(s['started'] for s in first['services']))
        self.assertFalse(any(s['started'] for s in second['services']))
        self.assertEqual([s['pid'] for s in first['services']], [s['pid'] for s in second['services']])
        for spec in manager.load_config(ROOT, self.path)['services']:
            self.assertTrue(manager.healthy(spec))
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute('SELECT account FROM accounts').fetchall(), [('launch_fixture',)])
            self.assertEqual(db.execute('SELECT * FROM accounts').fetchall(), before)
        self.assertTrue((client / "original_http_requests.jsonl").is_file())
        status = json.loads((self.folder/'runtime/myhero_oneclick.status.json').read_text(encoding='utf-8'))
        self.assertEqual(status['account_db'], str(self.database))
        # Startup can create missing schema, but existing account rows survive.


if __name__ == '__main__':
    unittest.main()
