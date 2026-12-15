"""Independent TCP fixtures for the 3.19 local profile. No live account files."""
import asyncio
import hashlib
import http.client
import io
import re
import threading
from urllib.parse import urlencode
from tools.myhero_319_local import local_http, fingerprint, SETTINGS
from server.myhero_accounts import AccountStore
import logging
from pathlib import Path
import struct
import tempfile
import unittest

from server.myhero_319_gateway import Gateway319

TEST_PASSWORD = 'demo319local'
DIGEST = hashlib.md5(TEST_PASSWORD.encode()).hexdigest().encode()


def login(op, user, version=0x77FCE3D5, digest=DIGEST, zone=130):
    return struct.pack('<BBIHH48s32s', 1, op, version, 0, zone, user.encode(), digest)


def rename(name):
    return struct.pack('<BBBI32s', 7, 34, 1, 0, name.encode('utf8'))


class Wire:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def send(self, *packets):
        for packet in packets:
            self.writer.write(struct.pack('<I', len(packet)) + packet)
        await self.writer.drain()

    async def receive(self):
        async def read():
            size, = struct.unpack('<I', await self.reader.readexactly(4))
            if not 2 <= size <= 8192:
                raise AssertionError(size)
            return await self.reader.readexactly(size)
        return await asyncio.wait_for(read(), 3)

    async def ask(self, *packets):
        await self.send(*packets)
        return await self.receive()


class Gateway319Test(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / 'accounts.db'
        self.log = io.StringIO()
        self.logger = logging.Logger('local319', logging.INFO)
        self.logger.addHandler(logging.StreamHandler(self.log))
        asyncio.get_running_loop().slow_callback_duration = 1.0
        await self.start()
        for user in ('alpha319', 'bravo319'):
            self.gateway.account_store.register(user, TEST_PASSWORD)

    async def start(self, *, acceptance=False):
        self.gateway = Gateway319(self.db, 0, 0, self.logger, acceptance=acceptance)
        await self.gateway.start()
        self.addAsyncCleanup(self.gateway.stop)

    async def connect(self, launcher=False):
        port = self.gateway.bound_login_port if launcher else self.gateway.bound_game_port
        reader, writer = await asyncio.open_connection('127.0.0.1', port)
        self.addAsyncCleanup(writer.wait_closed)
        self.addCleanup(writer.close)
        return Wire(reader, writer)

    async def ticket(self, user, digest=DIGEST):
        wire = await self.connect()
        packet = await wire.ask(login(1, user, digest=digest))
        kind, op, port, host, token = struct.unpack('<BBH64s48s', packet)
        self.assertEqual((kind, op, port, host.rstrip(b'\0')),
                         (1, 3, self.gateway.bound_game_port, b'127.0.0.1'))
        wire.writer.close()
        self.assertTrue(token.rstrip(b'\0'))
        return struct.pack('<BBI48s', 2, 1, 0x00C7EAE9, token)

    async def enter(self, user='alpha319', digest=DIGEST):
        auth = await self.ticket(user, digest)
        wire = await self.connect()
        response = await wire.ask(auth)
        self.assertEqual((len(response), response[:2]), (10, b'\x02\x03'))
        return wire

    async def new(self, user='alpha319', digest=DIGEST):
        wire = await self.enter(user, digest)
        self.assertEqual(await wire.ask(b'\x03\x0a'), b'\x03\x01\x00')
        return wire

    async def select(self, wire, name=None, sex=2, money=(0,0,0), expected_level=None):
        row = await wire.ask(b'\x03\x0a')
        self.assertEqual((len(row), row[:3], row[39]), (40, b'\x03\x01\x01', sex))
        role_id = row[3:7]
        if name:
            self.assertEqual(row[7:39].rstrip(b'\0').decode('utf8'), name)
        await wire.send(b'\x03\x06' + role_id)
        packets = [await wire.receive() for _ in range(6)]
        self.assertEqual([(p[:2].hex(), len(p)) for p in packets],
                         [('0701',112), ('0703',38), ('1503',14), ('0205',3), ('0401',39), ('020d',3)])
        self.assertEqual(packets[0][2:39], row[3:])
        self.assertEqual(struct.unpack_from('<I', packets[0], 67)[0], 130)
        self.assertEqual(struct.unpack_from('<III',packets[2],2),money)
        if expected_level is not None:
            self.assertEqual(struct.unpack_from('<HII',packets[0],39),expected_level)
        self.assertEqual(packets[4][2:6], role_id)
        self.assertEqual(packets[5][2], 1)
        await wire.send(b'\x04\x1a')
        return role_id

    async def test_319_saved_level_and_star_balance(self):
        wire = await self.new()
        self.assertEqual(await wire.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        self.gateway.level_store.set_for_account('alpha319',30,max_level=199)
        for _ in range(2):
            self.gateway.wallet319.apply_for_account('alpha319',{'cash':30000,'bind':12,'unbind':4},
                                                      operation_id='fixture319', reason='integration test')
        await self.select(wire,money=(4,12,30000),expected_level=(30,0,7160))
        await self.gateway.stop()
        await self.start()
        await self.select(await self.enter(),money=(4,12,30000),expected_level=(30,0,7160))
        other = await self.new('bravo319')
        self.assertEqual(await other.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        await self.select(other,expected_level=(1,0,1))

    async def test_launcher_and_square_hall_roundtrip(self):
        launcher = await self.connect(True)
        self.assertEqual(await launcher.ask(login(5, 'alpha319', zone=0)), b'\x01\x06\x00')
        state = await launcher.receive()
        self.assertEqual((state[:2], len(state)), (b'\x01\x0a', 7))
        self.assertEqual(await launcher.ask(struct.pack('<BBHH',1,7,0,130)), b'\x01\x08\x00')
        wire = await self.new()
        self.assertEqual(await wire.ask(rename('星河')), b'\x07\x23\x01\x01')
        self.assertIsNone(self.gateway.character_store.get_for_account('alpha319'))
        self.assertEqual(await wire.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        await self.select(wire, '星河')
        self.assertEqual(await wire.ask(b'\x02\x06'), b'\x02\x07\x01')
        self.assertEqual(await wire.receive(), b'\x0e\x06\x02' + bytes(3))
        self.assertEqual(await wire.receive(), b'\x02\x0d\x00')
        self.assertEqual(await wire.ask(b'\x02\x04'), b'\x02\x05\x01')
        self.assertEqual((await wire.receive())[:2], b'\x04\x01')
        self.assertEqual(await wire.receive(), b'\x02\x0d\x01')

    async def test_sex_first_one_time_guide_name_across_restart(self):
        wire = await self.new()
        self.assertEqual(await wire.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        role_id = await self.select(wire)
        wire.writer.close()
        await self.gateway.stop()
        await self.start()
        wire = await self.enter()
        self.assertEqual(await self.select(wire), role_id)
        for name in ('星', '星河' * 4 + '星', '星河' * 5):
            self.assertEqual(await wire.ask(rename(name)), b'\x07\x23\x01\x03')
        for _ in range(2):
            self.assertEqual(await wire.ask(rename('流星')), b'\x07\x23\x01\x01')
            self.assertEqual(await wire.receive(), struct.pack('<BB32s',7,51,'流星'.encode('utf8')))
        self.assertEqual(await wire.ask(rename('晚风')), b'\x07\x23\x01\x02')
        self.assertEqual(await self.select(await self.enter(), '流星'), role_id)

    async def test_competing_names_and_wrong_owner(self):
        first, second = await asyncio.gather(self.new(), self.new('bravo319'))
        for wire in (first, second):
            self.assertEqual(await wire.ask(rename('晚风')), b'\x07\x23\x01\x01')
        results = await asyncio.gather(first.ask(b'\x03\x02\x02'), second.ask(b'\x03\x02\x02'))
        self.assertEqual(sorted(results), [b'\x03\x03\x00', b'\x03\x03\x01'])
        winner, loser = (first, second) if results[0][-1] == 0 else (second, first)
        role_id = await self.select(winner, '晚风')
        self.assertEqual(await loser.ask(rename('晚风')), b'\x07\x23\x01\x02')
        self.assertEqual(await loser.ask(b'\x03\x02\x01'), b'\x03\x03\x00')
        row = await loser.ask(b'\x03\x0a')
        self.assertNotEqual(row[3:7], role_id)
        response = await loser.ask(b'\x03\x06' + role_id, b'\x02\x06', b'\x02\x09')
        self.assertEqual((len(response), response[:2]), (14, b'\x02\x0a'))
        self.assertEqual(await loser.ask(rename('晚风')), b'\x07\x23\x01\x02')
        self.assertEqual(await loser.ask(rename('晨星')), b'\x07\x23\x01\x01')
        await self.select(loser, '晨星', sex=1)

    async def test_bad_version_credentials_ticket_and_log_redaction(self):
        launcher = await self.connect(True)
        self.assertEqual(await launcher.ask(login(5,'alpha319',0x77DE8089)), b'\x01\x06\x02')
        self.assertEqual(await launcher.ask(login(5,'alpha319',digest=b'0'*32)), b'\x01\x06\x04')
        wire = await self.connect()
        self.assertEqual(await wire.ask(b'\x03\x0a',login(1,'alpha319',zone=2)), b'\x01\x02\x04')
        auth = await self.ticket('alpha319')
        self.assertEqual(await wire.ask(b'\x02\x01'+bytes(4)+auth[6:]), b'\x02\x02\x02')
        self.assertEqual((await wire.ask(auth))[:2], b'\x02\x03')
        replay = await self.connect()
        self.assertEqual(await replay.ask(auth), b'\x02\x02\x01')
        for secret in (DIGEST, auth[6:].rstrip(b'\0')):
            self.assertNotIn(secret.decode(), self.log.getvalue())
            self.assertNotIn(secret.hex(), self.log.getvalue())

    async def test_http_registration_through_tcp_login(self):
        listing = b'[ServerList]\r\ncount=1\r\n'
        (self.db.parent / 'ServerList.html').write_bytes(listing)

        def register():
            with local_http(self.db.parent, 0, self.gateway.account_store) as service:
                worker = threading.Thread(target=service.serve_forever, args=(0.05,), daemon=True)
                worker.start()
                try:
                    def request(method, path, code, form=None):
                        conn = http.client.HTTPConnection('127.0.0.1', service.server_port, timeout=3)
                        try:
                            conn.request(method, path, form, {'Content-Type': 'application/x-www-form-urlencoded'})
                            response = conn.getresponse()
                            self.assertEqual(response.status, code)
                            return response.read()
                        finally:
                            conn.close()
                    for path in ('/cp5/ServerList.html', '/ServerList.txt'):
                        self.assertEqual(request('GET',path,200), listing)
                    request('GET','/accounts.db',404)
                    request('POST','/upload.php',404)
                    page = request('GET','/register',200)
                    token = re.search(rb'name="csrf" value="([^"]+)"', page)[1].decode()
                    form = urlencode(dict(account='guest319',password=TEST_PASSWORD,
                                          confirm=TEST_PASSWORD,csrf=token))
                    request('POST','/register',403,form.replace(token,'bad'))
                    request('POST','/register',303,form)
                    request('POST','/register',409,form)
                finally:
                    service.shutdown()
                    worker.join()
        await asyncio.to_thread(register)
        wire = await self.new('guest319', DIGEST[:31]+b'\0')
        self.assertEqual(await wire.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        await self.select(wire)
        self.assertNotIn(TEST_PASSWORD, (self.db.parent / 'original_http_requests.jsonl').read_text())

    async def test_disconnect_discards_unconfirmed_name(self):
        wire = await self.new()
        self.assertEqual(await wire.ask(rename('新月')), b'\x07\x23\x01\x01')
        wire.writer.close()
        await wire.writer.wait_closed()
        wire = await self.new()
        self.assertEqual((await wire.ask(b'\x03\x02\x03', b'\x02\x09'))[:2],
                         b'\x02\x0a')
        self.assertIsNone(self.gateway.character_store.get_for_account('alpha319'))
        self.assertEqual(await wire.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        self.assertNotEqual(self.gateway.character_store.get_for_account('alpha319').char_name, '新月')

    async def hall(self, user, name, level=2):
        wire = await self.new(user)
        self.assertEqual(await wire.ask(rename(name)), b'\x07\x23\x01\x01')
        self.assertEqual(await wire.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        # Test fixture only. New accounts normally start at 1.
        self.gateway.level_store.set_for_account(user, level, max_level=199)
        cid = await self.select(wire, name)
        self.assertEqual(await wire.ask(b'\x02\x06'), b'\x02\x07\x01')
        self.assertEqual((await wire.receive())[:3], b'\x0e\x06\x02')
        self.assertEqual(await wire.receive(), b'\x02\x0d\x00')
        return wire, cid

    async def test_two_player_prepare_password_ready_and_migration(self):
        host, owner = await self.hall('alpha319','星河')
        peer, guest = await self.hall('bravo319','晚风')
        options = struct.pack('<HIIBBHB',503,1200,6,8,0,50,0)
        packet = struct.pack('<BBB32s32s',14,0,2,'新房间'.encode(),b'room319') + options
        async def snapshot(wire, camp, count):
            info, scene, roster, actor, end = [await wire.receive() for _ in range(5)]
            self.assertEqual((info[:2], len(info), info[6:10], info[42]),(b'\x0e\x03',43,owner,1))
            self.assertEqual((scene[:4], len(scene), scene[-1]), (b'\x04\x14\xc9\x00',14,8))
            self.assertEqual(roster[:20], b'\x0e\x2a'+options+bytes([camp,1,count]))
            self.assertEqual(len(roster),20+118*count)
            self.assertEqual(roster[20:24],owner)
            self.assertEqual(roster[29:61].rstrip(b'\0').decode(),'星河')
            self.assertEqual(roster[135:138],b'\x01\x00\x01')
            self.assertEqual((actor[:2], end),(b'\x04\x01',b'\x02\x0d\x01'))
            await wire.send(b'\x04\x1a')
            return info[2:6], roster
        await host.send(packet)
        rid, _ = await snapshot(host,1,1)
        listing = await peer.receive()
        self.assertEqual((listing[:6], len(listing)), (b'\x0e\x06\x02\x00\x01\x00',57))
        self.assertEqual(listing[42:49],struct.pack('<BHBBBB',8,503,1,1,6,1))
        self.assertNotIn(b'room319',listing)
        for password, code in ((b'',3), (b'bad',4)):
            reply = await peer.ask(b'\x0e\x02'+rid+bytes([len(password)])+password)
            self.assertEqual(reply, b'\x0e\x04'+rid+bytes([code]))
        await peer.send(b'\x0e\x02'+rid+b'\x07room319')
        _, roster = await snapshot(peer,2,2)
        self.assertEqual(roster[138:142], guest)
        self.assertEqual(roster[-3:], b'\x02\x00\x01')
        self.assertEqual(await host.receive(), b'\x0e\x29'+roster[138:])
        for command, event in [(27,31),(32,33)]:
            notice = bytes([14,event])+guest
            self.assertEqual(await peer.ask(bytes([14,command])), notice)
            self.assertEqual(await host.receive(), notice)
        host.writer.close()
        self.assertEqual(await peer.receive(), b'\x0e\x2e'+owner)
        self.assertEqual(await peer.receive(), b'\x0e\x2f'+guest)
        self.assertEqual(await peer.ask(b'\x02\x06'), b'\x02\x07\x01')
        self.assertEqual(await peer.receive(), b'\x0e\x06\x02\x00\x00\x00')
        self.assertEqual(self.gateway.rooms319.registry.list_rooms(), ())
        self.assertFalse(self.gateway.rooms319.settings)

    async def prepare319(self, invited=True):
        host, owner = await self.hall('alpha319','星河')
        if invited:
            peer, guest = await self.hall('bravo319','晚风')
        options = struct.pack('<HIIBBHB',503,1200,6,8,0,50,0)
        await host.send(struct.pack('<BBB32s32s',14,0,2,b'local',b'')+options)
        async def snapshot(wire):
            info, scene, roster, actor, end = [await wire.receive() for _ in range(5)]
            self.assertEqual((info[:2],scene[:4],roster[:2],actor[:2],end),
                             (b'\x0e\x03',b'\x04\x14\xc9\x00',b'\x0e\x2a',b'\x04\x01',b'\x02\x0d\x01'))
            self.assertEqual(await wire.ask(b'\x04\x1a',b'\x00\x01'),b'\x00\x01')
            return info[2:6]
        rid = await snapshot(host)
        if not invited:
            return host,owner
        self.assertEqual((await peer.receive())[:2],b'\x0e\x06')
        await peer.send(b'\x0e\x02'+rid+b'\x00')
        self.assertEqual(await snapshot(peer),rid)
        self.assertEqual((await host.receive())[:2],b'\x0e\x29')
        return host,owner,peer,guest

    async def test_319_multiplayer_load_and_move(self):
        from server.myhero_319_scene import coordinate
        host,owner,peer,guest = await self.prepare319()
        ping = b'\x00\x01'
        start = b'\x0e\x17'
        loaded = struct.pack('<BBH',14,0x37,503)
        load = struct.pack('<BBHHHHB',14,0x33,503,2,6,2,0)
        move = b'\x04\x03'+struct.pack('<hB',-2,255)+bytes(15)+b'\x03'+struct.pack('<QB',123,1)
        self.assertEqual(coordinate(move,2), -1.0)
        self.assertAlmostEqual(coordinate(b'\0\0\x80',0),128/255)
        expected = b'\x04\x04'+owner+move[2:-1]
        turn = b'\x04\x47\xff'
        self.assertEqual(await host.ask(turn,ping),ping)
        self.assertEqual(await peer.receive(),b'\x04\x48'+owner+b'\xff')
        self.assertEqual(await host.ask(move),expected)
        self.assertEqual(await peer.receive(),expected)
        self.assertEqual(await host.ask(start),b'\x0e\x1a')
        self.assertEqual(await peer.ask(start,ping),ping)
        self.assertEqual(await peer.ask(b'\x0e\x1b'),b'\x0e\x1f'+guest)
        self.assertEqual(await host.receive(),b'\x0e\x1f'+guest)
        self.assertEqual(await host.ask(start),load)
        self.assertEqual(await peer.receive(),load)
        self.assertEqual(await host.ask(start,turn,move,loaded,loaded,ping),ping)
        self.assertEqual(await peer.ask(loaded[:-1],b'\x0e\x37\x01\x00',ping),ping)
        await peer.send(loaded)
        async def battle(wire,own,other):
            frames = [await wire.receive() for _ in range(7)]
            self.assertEqual([f[:2].hex() for f in frames],
                             ['0414','0401','0401','0470','0435','045b','020d'])
            self.assertEqual([len(f) for f in frames],[14,39,39,6,10,8,3])
            _,_,mid,_,ms,mode = struct.unpack('<BBHBQB',frames[0])
            self.assertEqual((mid,mode),(503,8))
            self.assertEqual((frames[1][2:6],frames[2][2:6]),(own,other))
            self.assertEqual(struct.unpack_from('<I',frames[3],2)[0],ms//1000+20)
            end,ready = struct.unpack_from('<II',frames[4],2)
            self.assertEqual(end-ready,1200)
            self.assertEqual(struct.unpack_from('<HHH',frames[5],2),(50,50,50))
            self.assertEqual(frames[-1],b'\x02\x0d\x01')
            return frames
        a = await battle(host,owner,guest)
        b = await battle(peer,guest,owner)
        self.assertEqual(a,[b[0],b[2],b[1],*b[3:]])
        self.assertNotEqual(a[1][6:18],a[2][6:18])
        self.assertEqual(await peer.ask(turn,move,loaded,ping),ping)
        for wire in (host,peer):
            self.assertEqual(await wire.ask(b'\x04\x1a',ping),ping)
        self.assertEqual(await host.ask(move[:-1],move+b'\0',move),expected)
        self.assertEqual(await peer.receive(),expected)
        current = next(iter(self.gateway.rooms319.settings.values())).current
        cid = int.from_bytes(owner,'little')
        pos = current.positions[cid]
        self.assertEqual(current.yaw_bytes[cid],3)
        self.assertEqual(await host.ask(turn[:-1],turn+b'\0',turn,ping),ping)
        self.assertEqual(await peer.receive(),b'\x04\x48'+owner+b'\xff')
        self.assertEqual(current.positions[cid],pos)
        self.assertEqual(current.yaw_bytes[cid],255)
        jump = b'\x04\x2c'+bytes(30)+b'\x02'
        self.assertEqual(await peer.ask(jump),b'\x04\x2d'+guest+bytes(30))
        self.assertEqual(await host.receive(),b'\x04\x2d'+guest+bytes(30))
        self.assertEqual(await host.ask(b'\x04\x08'+struct.pack('<fffQ',float('nan'),0,0,1),ping),ping)
        host.writer.close()
        self.assertEqual(await peer.receive(),b'\x0e\x2e'+owner)
        self.assertEqual(await peer.receive(),b'\x0e\x2f'+guest)
        self.assertNotIn(cid,current.yaw_bytes)
        self.assertEqual(await peer.ask(b'\x02\x06'),b'\x02\x07\x01')
        self.assertEqual(await peer.receive(), b'\x0e\x06\x02\x00\x00\x00')
        self.assertFalse(self.gateway.rooms319.settings)

    async def test_maya_trial_princess_reentry(self):
        await self.gateway.stop()
        await self.start(acceptance=True)
        host, _ = await self.hall('alpha319','星河',level=30)
        for mid in (3,1,3):
            options = struct.pack('<HIIBBHB',mid,1200,6,1,0,0,0)
            await host.send(struct.pack('<BBB32s32s',14,0,2,b'local',b'')+options)
            self.assertEqual([(await host.receive())[:2].hex() for _ in range(5)],
                             ['0e03','0414','0e2a','0401','020d'])
            self.assertEqual((await host.ask(b'\x04\x1a',b'\x0e\x17'))[:4],
                             struct.pack('<BBH',14,51,mid))
            await host.send(struct.pack('<BBH',14,55,mid))
            self.assertEqual([(await host.receive())[:2].hex() for _ in range(5)],
                             ['0414','0401','0470','0435','020d'])
            await host.send(b'\x04\x1a',b'\x00\x01')
            if mid==3:
                for _ in range(9):
                    self.assertEqual((await host.receive())[:2],b'\x04\x05')
                    self.assertEqual((await host.receive())[:2],b'\x04\x39')
            self.assertEqual(await host.receive(),b'\x00\x01')
            await host.send(b'\x02\x06')
            self.assertEqual([(await host.receive())[:2].hex() for _ in range(3)],
                             ['0207','0e06','020d'])

    async def test_maya_trial_per_player(self):
        from server.myhero_319_maya import preview_frames
        self.assertFalse(self.gateway.rooms319.maya_trial)
        self.assertEqual(preview_frames(501,8),[])
        self.assertEqual(preview_frames(808,10),[])
        self.assertEqual(preview_frames(3,1),preview_frames(503,8))
        await self.gateway.stop()
        await self.start(acceptance=True)
        host,owner,peer,guest = await self.prepare319()
        self.assertEqual(await peer.ask(b'\x0e\x1b'),b'\x0e\x1f'+guest)
        await host.receive()
        self.assertEqual((await host.ask(b'\x0e\x17'))[:2],b'\x0e\x33')
        await peer.receive()
        for wire in (host,peer):
            await wire.send(b'\x0e\x37\xf7\x01')
        batches = []
        for wire in (host,peer):
            self.assertEqual([(await wire.receive())[:2].hex() for _ in range(7)],
                             ['0414','0401','0401','0470','0435','045b','020d'])
            await wire.send(b'\x04\x1a',b'\x04\x1a',b'\x00\x01')
            batch = [await wire.receive() for _ in range(18)]
            self.assertEqual(await wire.receive(),b'\x00\x01')
            batches.append(batch)
        self.assertEqual(*batches)
        ids=set()
        for i,(npc,rot) in enumerate(zip(batches[0][::2],batches[0][1::2])):
            family,op,create,nid,base,camp,x,z,*_ = struct.unpack('<BBBIHBfffIII',npc)
            self.assertEqual((family,op,create),(4,5,0))
            self.assertEqual(base,([11000,11008,11001,14002]*2+[12000])[i])
            self.assertEqual(camp,([1]*4+[2]*4+[0])[i])
            self.assertNotIn(nid,ids)
            ids.add(nid)
            self.assertEqual(rot[:6],struct.pack('<BBI',4,57,nid))
            q=struct.unpack_from('<5H',rot,6)
            self.assertAlmostEqual(sum((v/1000-1)**2 for v in q[:4]),1,places=3)
            self.assertEqual(q[4],2000)
            if i==0:
                self.assertEqual((x,z,q),(-76,-24,(1000,1707,1000,1707,2000)))

    async def test_319_loading_cancel_and_timeout(self):
        host,owner = await self.prepare319(False)
        load = struct.pack('<BBHHHHB',14,0x33,503,1,6,1,0)
        for cancel in (True,False):
            self.assertEqual(await host.ask(b'\x0e\x17'),load)
            if cancel:
                await host.send(b'\x0e\x19')
            else:
                next(iter(self.gateway.rooms319.settings.values())).current.deadline = 0
            frames = [await host.receive() for _ in range(6)]
            self.assertEqual([f[:2].hex() for f in frames],['0e03','0414','0e2a','0401','020d','0e55'])
            self.assertEqual(await host.ask(b'\x04\x1a',b'\x0e\x37\xf7\x01',b'\x00\x01'),b'\x00\x01')
        self.assertEqual(await host.ask(b'\x0e\x17'),load)
        await host.send(b'\x0e\x37\xf7\x01')
        self.assertEqual([f[:2].hex() for f in [await host.receive() for _ in range(6)]],
                         ['0414','0401','0470','0435','045b','020d'])
        self.assertEqual(await host.ask(b'\x04\x1a',b'\x02\x04'), b'\x02\x05\x01')
        self.assertFalse(self.gateway.rooms319.settings)

    async def test_319_tables_and_rejected_room_do_not_leak_state(self):
        catalog = self.gateway.rooms319.catalog
        self.assertEqual((len(catalog.maps),len(catalog.modes),len(catalog.levels)), (52,10,199))
        wire, _ = await self.hall('alpha319','星河', level=1)
        base = struct.pack('<BBB32s32s',14,0,2,b'room',b'')
        options = struct.pack('<HIIBBHB',503,1200,6,8,0,50,0)
        self.assertEqual(await wire.ask(base+options), b'\x0e\x01\x01')
        self.assertEqual(await wire.ask(base+options[:-1]), b'\x0e\x01\x01')
        for bad in [(503,1200,24,8,0,50,0),(503,1200,6,1,0,50,0),(201,1200,6,3,0,50,0)]:
            with self.assertRaises(ValueError):
                catalog.validate_map(struct.pack('<HIIBBHB',*bad), 199)
        self.assertEqual(self.gateway.rooms319.registry.list_rooms(), ())
        self.assertEqual(await wire.ask(b'\x0e\x02\x01\x00\x00\x00\x00'),
                         b'\x0e\x04\x01\x00\x00\x00\x01')

    async def test_acceptance_only_initializes_new_roles(self):
        first = await self.new()
        self.assertEqual(await first.ask(b'\x03\x02\x01'), b'\x03\x03\x00')
        await self.gateway.stop()
        await self.start(acceptance=True)
        second = await self.new('bravo319')
        self.assertEqual(await second.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        row = await second.ask(b'\x03\x0a')
        main = await second.ask(b'\x03\x06'+row[3:7])
        self.assertEqual(struct.unpack_from('<HII', main, 39), (2, 0, 41))
        self.assertEqual(self.gateway.level_store.get_for_account('alpha319').level, 1)

    async def test_native_launcher_field_and_separate_engine_verification(self):
        # MyHeroes!00408DCB calls strncpy_s(dst, 32, hex, _TRUNCATE).
        # Reproduce using the Windows CRT when available, using only this test user.
        import os
        def native_slot(value):
            if os.name != 'nt':
                return value[:31] + b'\0'
            import ctypes
            dest = ctypes.create_string_buffer(32)
            copy = ctypes.CDLL('ucrtbase').strncpy_s
            copy.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
            self.assertEqual(copy(dest, 32, value, ctypes.c_size_t(-1)), 80)
            return dest.raw
        slot = native_slot(DIGEST)
        self.assertEqual(slot, DIGEST[:31] + b'\0')
        launcher = await self.connect(True)
        choose = struct.pack('<BBHH', 1, 7, 0, 130)
        self.assertEqual(await launcher.ask(choose), b'\x01\x08\x01')
        self.assertEqual(await launcher.ask(login(5, 'alpha319', digest=slot, zone=0)),
                         b'\x01\x06\x00')
        self.assertEqual(await launcher.receive(), b'\x01\x0a\x01\x00\x82\x00\x02')
        self.assertIsNone(self.gateway.last_login_session.account)
        self.assertEqual(await launcher.ask(choose[:-2]+b'\x01\x00'), b'\x01\x08\x01')
        self.assertEqual(await launcher.ask(choose), b'\x01\x08\x00')
        self.assertFalse(self.gateway.auth_tickets.pending)
        game = await self.connect()
        wrong = hashlib.md5(b'unrelated-test-password').hexdigest().encode()
        for bad in (wrong[:31]+b'\0', DIGEST[:30]+bytes(2), DIGEST[:31] + (b'0' if DIGEST[-1:] != b'0' else b'1')):
            self.assertEqual(await game.ask(login(1, 'alpha319', digest=bad)), b'\x01\x02\x04')
        for invalid in (login(1,'alpha319',digest=slot,zone=131), login(1,'unknown319',digest=slot)):
            self.assertEqual(await game.ask(invalid), b'\x01\x02\x04')
        self.assertFalse(self.gateway.auth_tickets.pending)
        self.assertIsNone(self.gateway.last_game_session.authenticated_account)
        wire = await self.new(digest=slot)
        self.assertEqual(await wire.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        await self.select(wire)
        self.assertEqual(await wire.ask(b'\x02\x06'), b'\x02\x07\x01')
        self.assertNotIn(slot.hex(), self.log.getvalue())
        self.assertNotIn(slot[:31].decode(), self.log.getvalue())

    async def test_existing_account_enable_requires_original_password(self):
        previous = AccountStore(self.db)
        previous.register('old319', TEST_PASSWORD)
        slot = DIGEST[:31]+b'\0'
        game = await self.connect()
        async def reject():
            self.assertEqual(await game.ask(login(1, 'old319', digest=slot)), b'\x01\x02\x04')
        await reject()
        original = await self.new('old319')
        self.assertEqual(await original.ask(b'\x03\x02\x02'), b'\x03\x03\x00')
        identity = await self.select(original)
        original.writer.close()
        (self.db.parent/'ServerList.html').write_bytes(b'local')
        with local_http(self.db.parent, 0, self.gateway.account_store) as service:
            worker = threading.Thread(target=service.serve_forever, args=(0.04,), daemon=True)
            worker.start()
            def request(status, form=None, origin=None):
                conn = http.client.HTTPConnection('127.0.0.1', service.server_port, timeout=3)
                try:
                    headers = {'Content-Type':'application/x-www-form-urlencoded'}
                    if origin:
                        headers['Origin'] = origin
                    conn.request('POST' if form else 'GET','/enable319',urlencode(form) if form else None,headers)
                    response = conn.getresponse()
                    self.assertEqual(response.status, status)
                    return response.read()
                finally:
                    conn.close()
            try:
                page = await asyncio.to_thread(request,200)
                token = re.search(rb'name="csrf" value="([^"]+)"',page)[1].decode()
                form = dict(csrf=token,account='Old319',password=TEST_PASSWORD)
                await asyncio.to_thread(request,403,dict(form,csrf='bad'))
                await asyncio.to_thread(request,403,form,'https://example.invalid')
                await asyncio.to_thread(request,400,dict(form,password='badpassword'))
                await reject()
                await asyncio.to_thread(request,200,form)
                await asyncio.to_thread(request,200,form)
            finally:
                service.shutdown()
                worker.join()
        self.assertTrue(previous.verify_md5('old319', DIGEST.decode()))
        self.assertFalse(previous.verify_md5('old319', slot.decode()))
        await self.gateway.stop()
        await self.start()
        wire = await self.enter('old319', slot)
        self.assertEqual(await self.select(wire),identity)
        http_log=(self.db.parent/'original_http_requests.jsonl').read_text(encoding='utf8')
        for secret in (TEST_PASSWORD, token, slot[:31].decode()):
            self.assertNotIn(secret,http_log+self.log.getvalue())

    def test_launcher_runtime_flag_only(self):
        for name in SETTINGS:
            (self.db.parent/name).write_bytes(b'[other]\r\ntimereport=0\r\n')
        baseline = fingerprint(self.db.parent)
        config = self.db.parent/'weiduan.ini'
        config.write_bytes(b'[other]\r\ntimereport=1\r\n')
        self.assertEqual(fingerprint(self.db.parent),baseline)
        for changed in (b'timereport=2',b'timereport=1\r\nip=example.invalid'):
            config.write_bytes(b'[other]\r\n'+changed+b'\r\n')
            self.assertNotEqual(fingerprint(self.db.parent),baseline)

    async def test_invalid_native_launcher_forms_revoke_selection(self):
        launcher = await self.connect(True)
        valid = login(5, 'alpha319', digest=DIGEST[:31]+b'\0', zone=0)
        for malformed in (valid[:-2]+b'\0\0', valid[:-1], valid[:58]+b'G'*31+b'\0',
                          login(5, 'a!', digest=DIGEST[:31]+b'\0', zone=0)):
            self.assertEqual(await launcher.ask(valid), b'\x01\x06\x00')
            await launcher.receive()
            self.assertEqual(await launcher.ask(malformed), b'\x01\x06\x04')
            self.assertEqual(await launcher.ask(struct.pack('<BBHH',1,7,0,130)), b'\x01\x08\x01')
        self.assertFalse(self.gateway.auth_tickets.pending)
