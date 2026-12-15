"""Exercise both real CLI entry points through login, room and battle load.

Runs the actual gateway in a child process with a temporary database, loopback
ports and no PYTHONPATH. Never launches the native client or touches live saves.
"""
from contextlib import closing
import os
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from server.myhero_accounts import AccountStore
from server.myhero_characters import CharacterStore
from server.myhero_gateway import encode_frame
from server.myhero_postauth_codec import CharListRequest, SelectCharRequest
from tests.test_myhero_gateway import make_login_payload, make_gateway_auth_payload
from tests.test_myhero_room_codec import FRAME_CONN6

ROOT = Path(__file__).resolve().parents[1]


def free_port():
    with closing(socket.socket()) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def receive(sock):
    def exact(n):
        data = b''
        while len(data) < n:
            part = sock.recv(n-len(data))
            if not part:
                raise AssertionError('Gateway dropped the CLI test connection')
            data += part
        return data
    size, = struct.unpack('<I', exact(4))
    if size > 65536:
        raise AssertionError('Unexpected frame size')
    return exact(size)


def exchange(sock, payload):
    marker = b'\x00\x01cli-flow-fence'
    sock.sendall(encode_frame(payload)+encode_frame(marker))
    frames = []
    for _ in range(300):
        raw = receive(sock)
        if raw == marker:
            return frames
        frames.append(raw)
    raise AssertionError('No gateway frame fence')


class GatewayCliTests(unittest.TestCase):
    def run_cli_flow(self, entry, world=False, environment=False, npc_hp=False,gameplay=False,special=False):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            db = folder/'game.sqlite3'
            AccountStore(db).register('cli_hero', 'CliFlow_Test1!')
            role = CharacterStore(db).create_for_account('cli_hero', 1, 'CliHero')
            login, game = free_port(), free_port()
            while game == login:
                game = free_port()
            command = [sys.executable, '-B', *entry, '--port', str(login),
                '--game-port', str(game), '--account-db', str(db),
                '--game-redirect-target', f'127.0.0.1:{game}',
                '--accept-gateway-auth', '--postauth-landing', 'square',
                '--strict-magic', '--strict-login-length', '--push-state-after-login',
                '--experimental-rooms', '--experimental-battles', '--persistent-player-data',
                '--room-spawn-file', str(ROOT/'artifacts/runtime/myhero_prepare_spawn.speed9.pending.json'),
                '--shop-catalog', str(ROOT/'artifacts/runtime/myhero_shop_catalog.v2.json'),
                '--battle-collision-file', str(ROOT/'artifacts/runtime/myhero_battle_map1_collision.json')]
            if gameplay:
                command.extend(['--battle-world-file',str(ROOT/'artifacts/runtime/myhero_battle_world_layout.v1.json'),
                    '--experimental-world-pickups','--experimental-harvest','--experimental-gameplay',
                    '--experimental-rewards','--equipment-catalog',str(ROOT/'artifacts/runtime/myhero_equipment_catalog.v1.json'),
                    '--signin-catalog',str(ROOT/'artifacts/runtime/myhero_signin_catalog.v1.json')])
                if special:command.extend(['--special-modes-file',str(ROOT/'artifacts/runtime/myhero_special_modes_v1/profiles.json')])
            elif world:
                from tests.test_myhero_battle_world import synthetic_world_layout
                world_path=folder/'world.json'
                data=synthetic_world_layout()
                if npc_hp:
                    for obj in data['objects']:obj['initial_hp']=100
                world_path.write_text(json.dumps(data))
                command.extend(['--battle-world-file',str(world_path)])
            if environment:
                from tests.test_myhero_environment import profile
                environment_path=folder/'environment.json'
                environment_path.write_text(json.dumps(profile()),encoding='utf-8')
                command.extend(['--battle-environment-file',str(environment_path)])
            environment = os.environ.copy()
            environment.pop('PYTHONPATH', None)
            with (folder/'stdout.log').open('wb') as stdout, (folder/'stderr.log').open('wb') as stderr:
                process = subprocess.Popen(command, cwd=ROOT, env=environment,
                    stdout=stdout, stderr=stderr,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
                try:
                    deadline = time.monotonic()+8
                    while True:
                        if process.poll() is not None:
                            self.fail((folder/'stderr.log').read_text(encoding='utf-8', errors='replace'))
                        try:
                            probe = socket.create_connection(('127.0.0.1', game), timeout=.2)
                            probe.close()
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(.05)
                    with socket.create_connection(('127.0.0.1', game), timeout=4) as sock:
                        redirect, = exchange(sock, make_login_payload('cli_hero', 'CliFlow_Test1!', command=1))
                        self.assertEqual(redirect[:2], b'\x01\x03')
                        ticket = redirect[20:68].split(b'\0', 1)[0].decode('ascii')
                    with socket.create_connection(('127.0.0.1', game), timeout=4) as sock:
                        self.assertEqual(exchange(sock, make_gateway_auth_payload(ticket))[0][:2], b'\x02\x03')
                        exchange(sock, CharListRequest().encode())
                        exchange(sock, SelectCharRequest(role.char_id).encode())
                        exchange(sock, b'\x04\x1a')
                        if gameplay:
                            from server.myhero_room_list_codec import RoomListResponse
                            hall=exchange(sock,b'\x02\x06')
                            self.assertEqual(hall[0],b'\x02\x07')
                            self.assertTrue(any(p[:2]==b'\x07\x54' for p in hall))
                            rlists=[RoomListResponse.decode(p) for p in hall if p[:2]==b'\x0e\x06']
                            self.assertTrue(rlists)
                            self.assertTrue(all(rl.entries==() for rl in rlists))
                            self.assertTrue(any(p[:2]==b'\x12\x06' for p in exchange(sock,b'\x12\x09')))
                            self.assertTrue(any(p[:2]==b'\x16\x03' for p in exchange(sock,b'\x16\x0c')))
                        room = exchange(sock, FRAME_CONN6)
                        expected_room = (
                            [b'\x0e\x03', b'\x04\x14', b'\x0e\x2a', b'\x0e\x12', b'\x04\x01', b'\x02\x0d']
                            if gameplay else
                            [b'\x0e\x03', b'\x04\x14', b'\x0e\x2a', b'\x04\x01', b'\x02\x0d']
                        )
                        self.assertEqual([r[:2] for r in room if not gameplay or r[:2]!=b'\x04\x24'],
                            expected_room)
                        exchange(sock, b'\x04\x1a')
                        self.assertEqual(exchange(sock, b'\x0e\x17'), [b'\x0e\x31'])
                        frames = exchange(sock, b'\x0e\x37\xf5\x01')
                        if gameplay:
                            self.assertEqual(frames[0][:2],b'\x04\x14')
                            self.assertTrue(any(p[:2]==b'\x04\x31' for p in frames))
                            self.assertTrue(any(p[:2]==b'\x04\x33' for p in frames))
                        else:self.assertEqual([r[:2] for r in frames],
                            [b'\x04\x14', b'\x0e\x29', b'\x04\x01', b'\x04\x01',
                             b'\x07\x0c', b'\x04\x24', b'\x08\x03', b'\x07\x0c', b'\x04\x24']
                             + ([b'\x04\x05',b'\x09\x00'] if npc_hp else [b'\x04\x05'])*(40 if world else 0)
                             + [b'\x02\x0d', b'\x04\x35'])
                        exchange(sock, b'\x04\x1a')
                        if gameplay:
                            from server.myhero_world_pickup_codec import AddNonCharacterCommand,CarryPickupRequestCommand
                            from server.myhero_profession_skill_codec import StartChargeSkillRequest
                            axe=next(AddNonCharacterCommand.decode(p) for p in frames
                                     if p[:2]==b'\x04\x18' and int.from_bytes(p[7:9],'little')==10 and p[2]==0)
                            pickup=exchange(sock,CarryPickupRequestCommand(axe.obj_id).encode())
                            self.assertTrue(any(p[:2]==b'\x04\x1f' for p in pickup))
                            time.sleep(1.15)
                            commit=exchange(sock,b'\x00\x01equip_wait')
                            self.assertTrue(any(p[:2]==b'\x07\x0c' for p in pickup+commit))
                            self.assertEqual(exchange(sock,StartChargeSkillRequest(14).encode())[0][:2],b'\x08\x17')
                            exchange(sock,b'\x08\x1b')
                            self.assertEqual(exchange(sock,b'\x08\x1c'),[])
                            self.assertEqual(exchange(sock,b'\x02\x06')[0],b'\x02\x07')
                            if special:
                                from server.myhero_prepare_room_config_codec import MapConfigPayload
                                exchange(sock,FRAME_CONN6);exchange(sock,b'\x04\x1a')
                                self.assertEqual(exchange(sock,MapConfigPayload(401,5,6,6,0,0).encode_c2s_0e11())[0][:2],b'\x0e\x12')
                                exchange(sock,b'\x0e\x17')
                                zombies=exchange(sock,b'\x0e\x37\x91\x01')
                                self.assertTrue(any(p[:2]==b'\x04\x6f' for p in zombies))
                                self.assertTrue(any(p[:2]==b'\x04\x35' and p[10]==1 for p in zombies))
                                exchange(sock,b'\x04\x1a');exchange(sock,b'\x02\x06')
                                cake=exchange(sock,b'\x0e\x66\0\0\0\0')
                                self.assertEqual(cake[-1],bytes.fromhex('0e332d0101001800000000'))
                                self.assertFalse(any(p[:2]==b'\x04\x01' for p in cake))
                                cake=exchange(sock,b'\x0e\x37\x2d\x01')
                                self.assertTrue(any(p[:2]==b'\x04\x78' for p in cake))
                                self.assertEqual(len([p for p in cake if p[:2]==b'\x04\x01']),1)
                                exchange(sock,b'\x04\x1a')
                                baking=exchange(sock,b'\x04\x72'+(0x56000001).to_bytes(4,'little'))
                                self.assertTrue(any(p[:2]==b'\x04\x73' for p in baking))
                                stopped=exchange(sock,b'\x04\x74')
                                self.assertTrue(any(p[:2]==b'\x04\x75' for p in stopped))
                                self.assertFalse(any(p[:2]==b'\x02\x07' for p in stopped))
                                self.assertEqual(exchange(sock,b'\x02\x04')[0][:2],b'\x02\x05')
                        self.assertIsNone(process.poll())
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            log = (folder/'stderr.log').read_text(encoding='utf-8', errors='replace')
            self.assertNotIn('Traceback', log)
            self.assertIn('battle_actor_initialization', log)

    def test_deployed_script_entry_point(self):
        self.run_cli_flow([str(ROOT/'server/myhero_gateway.py')])

    def test_package_module_entry_point(self):
        self.run_cli_flow(['-m', 'server.myhero_gateway'])

    def test_deployed_script_entry_with_full_batch_world(self):
        self.run_cli_flow([str(ROOT/'server/myhero_gateway.py')],world=True,npc_hp=True)

    def test_deployed_script_entry_with_environment_preflight(self):
        self.run_cli_flow([str(ROOT/'server/myhero_gateway.py')],environment=True)

    def test_deployed_script_entry_with_all_gameplay_flags_and_hall_transition(self):
        self.run_cli_flow([str(ROOT/'server/myhero_gateway.py')],gameplay=True)

    def test_package_entry_with_all_gameplay_flags_and_hall_transition(self):
        self.run_cli_flow(['-m','server.myhero_gateway'],gameplay=True)

    def test_deployed_script_with_zombie_and_cake_scene_entry_and_baking(self):
        self.run_cli_flow([str(ROOT/'server/myhero_gateway.py')],gameplay=True,special=True)

    def test_package_entry_with_zombie_and_cake_scene_entry_and_baking(self):
        self.run_cli_flow(['-m','server.myhero_gateway'],gameplay=True,special=True)


if __name__ == '__main__':
    unittest.main()
