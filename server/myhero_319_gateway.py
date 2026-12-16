"""3.19 local protocol profile. The v3 gateway and its default wire format stay untouched."""
from __future__ import annotations

import asyncio
import dataclasses
import hmac
import logging
import re
import sqlite3
import struct
import time
from pathlib import Path

from server import myhero_gateway as gw
from server import myhero_accounts as accounts
from server import myhero_postauth_codec as post
from server import myhero_characters as chars
from server.myhero_319_b2_progression import B2ProgressionService319
from server.myhero_319_b3_social_ladder import B3SocialLadderService319
from server.myhero_319_b4_mechanics import B4MechanicsService319
from server.myhero_319_p2 import P2Service319
from server.myhero_319_p3 import P3Service319
from server.myhero_319_p6_quests import P6QuestActivityService319
from server.myhero_319_protocol import default_protocol319
from server.myhero_319_rooms import Rooms319
from server import myhero_319_scene as scene319
from server.myhero_319_scene import MOVES
from server.myhero_levels import LevelStore
from server.myhero_wallets import WalletStore
from tools.myhero_319_ops import InviteWhitelist319

# Evidence: MyHeroes!00408D4B, EngineCore!10032680 and NetWorkService!1012AA12.
PLATFORM_VERSION = 0x77FCE3D5
GATEWAY_VERSION = 0x00C7EAE9
ZONE_ID = 130
ZONE_NAME = '疯狂勇士'
HOST = '127.0.0.1'
LOGIN_PORT, GAME_PORT, HTTP_PORT = 17319, 17320, 18319
PHASE = post.PostAuthPhase


def local_config(database: Path, login_port=LOGIN_PORT, game_port=GAME_PORT, *,
                 bind_host=HOST, public_host=HOST):
    return gw.GatewayConfig(
        login_host=bind_host, login_port=login_port, game_host=bind_host, game_port=game_port,
        servers=(gw.ServerEntry(ZONE_ID, ZONE_NAME, public_host, game_port, 2),),
        game_redirect_target=(public_host, game_port), account_db=database,
        strict_magic=True, strict_login_length=True, accept_gateway_auth=True,
        enable_multiplayer_rooms=True, push_server_state_on_login=True, postauth_landing='square',
    )


def redirect(host: str, port: int, ticket: str) -> bytes:
    # The 3.19 PDB puts accountName at +68, not +20 as in the 2013 client.
    return struct.pack('<BBH', 1, 3, port) + post.encode_fixed_cstring(
        host, 64, encoding='ascii') + post.encode_fixed_cstring(ticket, 48, encoding='ascii')


def main_character(role, zone: gw.ServerEntry, *, level=1, exp=0, required=1, total_exp=0):
    """S2C_SendMainCharDataCommand. Offsets below are relative to the frame body."""
    data = bytearray(112)
    struct.pack_into('<BBI', data, 0, 7, 1, role.char_id)
    data[6:38] = post.encode_fixed_cstring(role.char_name, 32, encoding='utf8')
    struct.pack_into('<BHIII?II', data, 38, role.sex, level, exp, required, 0,
                     False, 0, total_exp)
    # No GM privilege. CommonEloGroup row 1 starts at 0. No invented battle history.
    struct.pack_into('<?BHBI', data, 62, False, 0, 0, 1, zone.index)
    data[71:103] = post.encode_fixed_cstring(zone.name, 32, encoding='utf8')
    return bytes(data)


class Accounts319(accounts.AccountStore):
    """A distinct, salted verifier for the exact native Relogin wire format."""

    def _initialize_schema(self):
        super()._initialize_schema()
        with self._connect() as db, db:
            db.execute('''CREATE TABLE IF NOT EXISTS native_login_319 (
                owner INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                account_salt BLOB NOT NULL, verifier BLOB NOT NULL)''')

    @staticmethod
    def _derive(slot, salt):
        return accounts._derive_verifier('319/Relogin/' + slot, salt, accounts.PBKDF2_ITERATIONS)

    def _on_registered(self, connection, row_id, password_md5, salt):
        # EngineCore!Relogin 103DB2B6..103DB2C0 calls strncpy_s(...,32,...,_TRUNCATE).
        verifier = self._derive(password_md5[:31] + '\0', salt)
        connection.execute('INSERT INTO native_login_319 VALUES (?,?,?) '
                           'ON CONFLICT(owner) DO UPDATE SET account_salt=excluded.account_salt, '
                           'verifier=excluded.verifier', (row_id, salt, verifier))

    def enable_native(self, account, password):
        """Existing accounts opt in only after full original password verification."""
        digest = accounts._md5_hex(accounts._validated_password(password).encode('ascii'))
        name = accounts._canonical_account(account)
        with self._connect() as db, db:
            row = db.execute('SELECT id,salt,verifier,iterations FROM accounts WHERE account=?',
                             (name,)).fetchone()
            if not row:
                self.verify_md5(name, digest)  # pay the usual dummy verification cost
                return False
            owner, salt, verifier, rounds = row
            if not hmac.compare_digest(accounts._derive_verifier(digest, salt, rounds), verifier):
                return False
            self._on_registered(db, owner, digest, salt)
            return True

    def verify_native(self, account, slot):
        name = accounts._try_canonical_account(account)
        if not name or not re.fullmatch(r'[0-9a-f]{31}\x00', slot):
            return False
        with self._connect() as db:
            row = db.execute('SELECT a.salt,n.verifier FROM accounts a JOIN native_login_319 n '
                             'ON n.owner=a.id AND n.account_salt=a.salt WHERE a.account=?',
                             (name,)).fetchone()
        salt, expected = row or (accounts._DUMMY_SALT, accounts._DUMMY_VERIFIER)
        return hmac.compare_digest(self._derive(slot, salt), expected) and row is not None


def login_account(store, payload, *, zone=None):
    request = gw.parse_login_like_request(payload)
    if (not request.exact_layout or request.magic != PLATFORM_VERSION
            or (zone is not None and request.field_08_u16 != zone)):
        return None
    slot = request.password_md5 or ''
    native = (zone is not None and payload[:2] == b'\x01\x01'
              and request.field_06_u16 == 0 and slot.endswith('\0'))
    verify = store.verify_native if native else store.verify_md5
    if not verify(request.account or '', slot):
        return None
    return request.account.lower()


class Characters319(chars.CharacterStore):
    """Only a role created with a temporary name can use the guide rename once."""

    def __init__(self, database, *, acceptance=False, initial_level: int | None = None, initial_unbind: int = 0):
        self.acceptance = acceptance
        self.initial_level = initial_level
        self.initial_unbind = initial_unbind
        super().__init__(database)

    def _initialize_schema(self):
        super()._initialize_schema()
        with self._connect() as db, self._write_transaction(db):
            db.execute('CREATE TABLE IF NOT EXISTS guide_names_319 ('
                       'char_id INTEGER PRIMARY KEY REFERENCES characters ON DELETE CASCADE)')

    def create_initial(self, account, sex, name):
        with self._connect() as db, self._write_transaction(db):
            owner = chars._account_id_for(db, account)
            if chars._character_for_account_id(db, owner) is not None:
                raise chars.CharacterNameTakenError('character already exists')
            if name is None:
                role = self._insert_default_character(db, owner, sex)
                db.execute('INSERT INTO guide_names_319 VALUES (?)', (role.char_id,))
            else:
                if chars._character_id_for_name(db, name) is not None:
                    raise chars.CharacterNameTakenError('name taken')
                role = chars._insert_character_row(db, owner, sex, name)
            start_level = self.initial_level if self.initial_level is not None else (2 if self.acceptance else None)
            now = chars._utc_now()
            if start_level is not None:
                db.execute(
                    'INSERT INTO character_levels VALUES (?, ?, ?) '
                    'ON CONFLICT(char_id) DO UPDATE SET level=excluded.level, updated_at=excluded.updated_at',
                    (role.char_id, start_level, now),
                )
            if self.initial_unbind > 0:
                db.execute(
                    'INSERT INTO character_wallets(char_id, cash, bind, unbind, updated_at) VALUES (?, 0, 0, ?, ?) '
                    'ON CONFLICT(char_id) DO UPDATE SET unbind=excluded.unbind, updated_at=excluded.updated_at',
                    (role.char_id, self.initial_unbind, now),
                )
                db.execute(
                    'INSERT OR IGNORE INTO wallet_operations VALUES (?, ?, 0, 0, ?, ?, 0, 0, ?, ?)',
                    (role.char_id, 'initial_test_grant', self.initial_unbind, 'initial test diamond grant', self.initial_unbind, now),
                )
            return role

    def delete_owned_character(self, account: str, char_id: int) -> bool:
        with self._connect() as db, self._write_transaction(db):
            owner = chars._account_id_for(db, account)
            role = chars._character_for_account_id(db, owner)
            if role is None or role.char_id != char_id:
                return False
            for tbl, col in (
                ('wallet_operations', 'char_id'),
                ('character_wallets', 'char_id'),
                ('character_levels', 'char_id'),
            ):
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)).fetchone():
                    db.execute(f'DELETE FROM {tbl} WHERE {col}=?', (char_id,))
            db.execute('DELETE FROM characters WHERE char_id=?', (char_id,))
            return True

    def finish_guide_name(self, account, name):
        with self._connect() as db, self._write_transaction(db):
            owner = chars._account_id_for(db, account)
            role = chars._character_for_account_id(db, owner)
            if not role or chars._character_id_for_name(db, name, role.char_id) is not None:
                return False
            changed = db.execute('DELETE FROM guide_names_319 WHERE char_id=?', (role.char_id,))
            if not changed.rowcount:
                return role.char_name == name  # idempotent re-send
            db.execute('UPDATE characters SET char_name=? WHERE char_id=?', (name, role.char_id))
            return True


class Launcher319(gw.LauncherSession):
    # 3.19 MyHeroes!00408DCB truncates a 32-character digest to 31 + NUL.
    # This session can only browse the same public zones as unauthenticated 01/09.
    # SetAutoLoginInfo preserves 32 bytes, but EngineCore!Relogin truncates again.
    # Never authenticate or issue tickets based on this preview packet.
    browsing = False

    def _zone_preview(self, payload):
        if len(payload) != 90 or payload[6:10] != bytes(4):
            return False
        return (re.fullmatch(rb'[A-Za-z0-9_]{3,15}', payload[10:58].split(b'\0', 1)[0])
                is not None and re.fullmatch(rb'[0-9a-f]{31}\0', payload[58:]) is not None)

    def handle_packet(self, header, flags_byte, payload):
        key = payload[:2]
        self._log(logging.INFO, 'launcher_319', command=key.hex(), length=len(payload))
        if key == b'\x01\x05':
            self.browsing = False
            self.selected_server = None
            self.state = gw.ConnectionState.CONNECTED
            self.account = None
            if len(payload) == 90 and gw.parse_login_like_request(payload).magic != PLATFORM_VERSION:
                return [gw.build_login_response(gw.LoginStatus.VERSION_MISMATCH)]
            if self._zone_preview(payload):
                self.browsing = True
                self._log(logging.INFO, 'launcher_319_zone_preview')
                return [gw.build_login_response(0), gw.build_server_state_response(self.config.servers)]
            self.account = login_account(self.account_store, payload)
            if self.account is None:
                return [gw.build_login_response(gw.LoginStatus.INVALID_CREDENTIALS)]
            self.state = gw.ConnectionState.AUTHENTICATED
            return [gw.build_login_response(0), gw.build_server_state_response(self.config.servers)]
        if key == b'\x01\x07' and len(payload) == 6:
            if self.browsing:
                request = gw.parse_select_server_request(payload)
                zone = self.config.server_by_index(request.server_index)
                if request.field_02_u16 != 0 or zone is None:
                    return [gw.build_select_server_response(gw.SelectServerStatus.SERVER_OFFLINE_1)]
                self.browsing = False
                self.selected_server = zone
                self.state = gw.ConnectionState.SERVER_SELECTED
                return [gw.build_select_server_response(gw.SelectServerStatus.SUCCESS)]
            return self._handle_select_server(payload)
        if payload == b'\x01\x09':
            return [gw.build_server_state_response(self.config.servers)]
        if key == b'\x00\x01':
            return [payload]
        return []


class Game319(gw.GameHandshakeSession):
    """Reuse v3's account store, character store, tickets, TCP lifecycle and common codecs."""

    def __init__(self, *args, rooms319, wallet319, p2_service=None, b2_service=None, p3_service=None,
                 b3_service=None, b4_service=None, p6_service=None, invite_whitelist=None, protocol319=None,
                 quiet_movement_logs=False, push_p2_on_login=False, **kwargs):
        super().__init__(*args, **kwargs)
        # Reuse the owner-checked wallet codec without initializing v3 shop/loot systems.
        self.wallet_store = wallet319
        self.rooms319 = rooms319
        self.p2 = p2_service
        self.b2 = b2_service
        self.p3 = p3_service
        self.b3 = b3_service
        self.b4 = b4_service
        self.p6 = p6_service
        self.invite_whitelist = invite_whitelist
        self.protocol319 = protocol319 or default_protocol319()
        self.quiet_movement_logs = quiet_movement_logs
        self.push_p2_on_login = push_p2_on_login
        self._writer = None
        self._loop = None
        self.list_changed = False
        self.pending_name = None
        self._square_pos: tuple[float, float, float] = (0.0, 1.5, 0.0)

    def _square_peers(self):
        if not self.sessions_registry:
            return []
        out = []
        for other in tuple(self.sessions_registry.values()):
            if other is self:
                continue
            ocid = getattr(other, 'selected_character_id', None)
            if ocid is None:
                continue
            if other.postauth_machine.phase != PHASE.SQUARE:
                continue
            if ocid in self.rooms319.members:
                continue
            out.append(other)
        return out

    def _broadcast_leave_square(self, cid: int | None) -> None:
        if not self.push_p2_on_login or cid is None:
            return
        if cid in self.rooms319.members:
            return
        rem = struct.pack('<BBIb', 4, 2, cid, 0)
        for peer in self._square_peers():
            peer.pending_frames.append(rem)

    def _encode_fight_data_0703(self, char_id: int) -> bytes:
        """[原版已验证] 38B 07/03 S2C_SendUserFightDataCommand feeding UserDataManager & 0x4eb Square hover card."""
        if self.b3 is not None and self.push_p2_on_login:
            elo = self.b3.store.get_elo(char_id)
            wins = max(0, int(elo.get('wins', 0)))
            losses = max(0, int(elo.get('losses', 0)))
            draws = max(0, int(elo.get('draws', 0)))
            run_offs = max(0, int(elo.get('run_offs', 0)))
            pvp_all = wins + losses + draws
            return struct.pack(
                '<BB9I', 7, 3,
                wins, losses, draws, pvp_all, run_offs,
                0, 0, wins, losses,
            )
        return struct.pack('<BB9I', 7, 3, *([0] * 9))

    def _square_actor_frames(self, cid: int, pos: tuple[float, float, float], *, include_user_data: bool = False) -> list[bytes]:
        frames: list[bytes] = []
        if include_user_data and self.p3 is not None:
            # 0e/48 S2C_AddRoomRestUserCommand populates SceneObjectDataManager's map (0x102759f0)
            # so 04/01 never logs "ID=X 的玩家，缺失基本数据!", and 07/21 supplies full profile info.
            frames.append(self.p3.encode_room_rest_user_0e48(cid))
            frames.append(self.p3.encode_user_data_0721(cid))
        frames.append(scene319.actor(cid, pos))
        if self.p2 is not None:
            frames.append(self.p2.encode_scene_equips(cid, self.p2.store.list_items(cid)))
        return frames

    def close(self):
        old_cid = self.selected_character_id
        was_square = self.postauth_machine.phase == PHASE.SQUARE
        self.rooms319.leave(self, allow_battle_protect=self.push_p2_on_login)
        if was_square:
            self._broadcast_leave_square(old_cid)
        if self.p3 is not None:
            self.p3.on_disconnect(old_cid)
        super().close()

    def poll(self):
        with self.rooms319.lock:
            self.rooms319.tick(self)
            frames, self.pending_frames = self.pending_frames, []
            if self.list_changed:
                self.list_changed = False
                frames.append(self.rooms319.listing())
            return frames

    def handle_packet(self, header, flags_byte, payload):
        machine = self.postauth_machine
        insp = self.protocol319.inspect_frame(payload, expected_direction='C2S')
        cmd_hex = payload[:2].hex()
        is_noisy = self.quiet_movement_logs and cmd_hex in (
            '0001', '0209', '0403', '0405', '0406', '0407', '0408', '0409', '042c', '0447', '0450', '0451',
        )
        self._log(logging.DEBUG if is_noisy else logging.INFO, 'game_319',
                  command=cmd_hex, length=len(payload),
                  phase=machine.phase.name, command_name=insp.name,
                  expected_size=insp.base_size, size_ok=insp.size_ok, known=insp.known)
        if insp.blocked_reason:
            self._log(logging.WARNING, 'blocked_real_money_319', command=payload[:2].hex(),
                      command_name=insp.name, reason=insp.blocked_reason)
            return []
        try:
            frames = self._dispatch(payload)
        except (post.ProtocolError, UnicodeError, struct.error, ValueError):
            self._log(logging.WARNING, 'invalid_319_message', command=payload[:2].hex(),
                      command_name=insp.name)
            return []
        except sqlite3.Error as exc:
            self._log(logging.ERROR, 'storage_319_error', error_type=type(exc).__name__)
            return []
        safe_frames = []
        for frame in frames:
            tx_insp = self.protocol319.inspect_frame(frame, expected_direction='S2C')
            if tx_insp.blocked_reason:
                self._log(logging.WARNING, 'blocked_tx_real_money_319', command=frame[:2].hex(),
                          command_name=tx_insp.name, reason=tx_insp.blocked_reason)
                continue
            if not tx_insp.known or not tx_insp.size_ok or not tx_insp.direction_ok:
                self._log(logging.WARNING, 'tx_319_protocol_violation', command=frame[:2].hex(),
                          command_name=tx_insp.name, length=len(frame),
                          expected_size=tx_insp.base_size, direction=tx_insp.direction)
            safe_frames.append(frame)
        return safe_frames

    def _dispatch(self, payload):
        machine = self.postauth_machine
        zone = self.config.servers[0]
        key = payload[:2]
        if key == b'\x00\x01':
            return [payload]
        if machine.phase == PHASE.AWAITING_GATEWAY_LOGIN:
            if key == b'\x01\x01':
                if len(payload) == 90 and gw.parse_login_like_request(payload).magic != PLATFORM_VERSION:
                    return [b'\x01\x02\x01']
                account = login_account(self.account_store, payload, zone=zone.index)
                if account and self.invite_whitelist is not None and not self.invite_whitelist.is_allowed(account):
                    self._log(logging.WARNING, 'invite_only_rejected_319', account=account)
                    return [b'\x01\x02\x04']
                if not account:
                    self._log(logging.INFO, 'game_319_login_rejected',
                              layout_ok=len(payload) == 90,
                              zone_ok=payload[8:10] == struct.pack('<H', zone.index),
                              digest_format_ok=bool(re.fullmatch(rb'[0-9a-fA-F]{32}|[0-9a-f]{31}\0', payload[58:])),
                              native_slot=bool(re.fullmatch(rb'[0-9a-f]{31}\0', payload[58:])))
                    return [b'\x01\x02\x04']
                ticket = self.auth_tickets.issue(account, self.peer)
                return [redirect(*self.config.game_redirect_target, ticket)]
            if key == b'\x02\x01':
                auth = gw.parse_gateway_auth_request(payload)
                if auth.exact_layout and auth.magic != GATEWAY_VERSION:
                    return [b'\x02\x02\x02']
                if auth.exact_layout:
                    self.authenticated_account = self.auth_tickets.consume(
                        auth.account_or_token or '', self.peer)
                if not self.authenticated_account:
                    return [b'\x02\x02\x01']
                machine.phase = PHASE.AWAITING_CHAR_LIST
                return [post.GatewayLoginSuccessResponse(time.time_ns() // 1_000_000).encode()]
            return []
        if not self.authenticated_account or machine.phase == PHASE.DISCONNECTED:
            return []
        if payload == b'\x02\x09':
            return [post.ServerTimeSyncCommand(time.time_ns() // 1_000_000).encode()]
        if payload == b'\x02\x08':
            old_cid = self.selected_character_id
            was_square = machine.phase == PHASE.SQUARE
            self.rooms319.leave(self)
            if was_square:
                self._broadcast_leave_square(old_cid)
            self.pending_name = None
            self.selected_character_id = None
            self.authenticated_account = None
            machine.phase = PHASE.DISCONNECTED
            if self.p3 is not None:
                self.p3.on_disconnect(old_cid)
            return []
        if payload == b'\x03\x0a' and machine.phase in (
                PHASE.AWAITING_CHAR_LIST, PHASE.CHAR_CREATE, PHASE.CHAR_SELECT):
            self._load_owned_character()
            role = machine.character
            if role is None:
                machine.phase = PHASE.CHAR_CREATE
                return [b'\x03\x01\x00']
            machine.phase = PHASE.CHAR_SELECT
            self.pending_name = None
            return [struct.pack('<BBBI32sB', 3, 1, 1, role.char_id,
                                role.char_name.encode('utf8'), role.sex)]
        if key == b'\x07\x22' and machine.phase in (
                PHASE.CHAR_CREATE, PHASE.AWAITING_CHAR_LIST, PHASE.CHAR_SELECT,
                PHASE.SQUARE, PHASE.HALL):
            self.pending_name = None
            if len(payload) != 39 or payload[2:7] != b'\x01' + bytes(4):
                return []
            try:
                raw = payload[7:].split(b'\0', 1)[0]
                name = chars._validated_character_name(raw.decode('utf8'))
                self.rooms319.catalog.validate_name(name)
                # Lua_CreateRole limits both the UTF-8 payload and local display length.
                if len(raw) > 24 or not 4 <= len(name.encode('gbk')) <= 18:
                    raise ValueError('name length')
            except ValueError:
                return [post.SetRoleNameResponse(1, 3).encode()]
            if machine.phase == PHASE.CHAR_CREATE:
                accepted = self.character_store._name_owner(name) is None
                if accepted:
                    self.pending_name = name
            else:
                accepted = self.character_store.finish_guide_name(self.authenticated_account, name)
                if accepted:
                    self._load_owned_character()
            result = post.SetRoleNameResponse(1, 1 if accepted else 2).encode()
            # GameProcedure 100615ec reads 32 bytes at +2. 07/23 only reports status.
            if accepted and machine.phase in (PHASE.SQUARE, PHASE.HALL):
                return [result, b'\x07\x33' + post.encode_fixed_cstring(name, 32, encoding='utf8')]
            return [result]
        if machine.phase == PHASE.CHAR_CREATE and key == b'\x03\x02':
            create = post.CreateCharRequest.decode(payload)
            try:
                self.character_store.create_initial(
                    self.authenticated_account, create.sex, self.pending_name)
            except chars.CharacterNameTakenError:
                return [post.CreateCharResponse(post.CreateCharStatus.NAME_ERR_22).encode()]
            finally:
                self.pending_name = None
            machine.phase = PHASE.AWAITING_CHAR_LIST
            return [post.CreateCharResponse(post.CreateCharStatus.OK).encode()]
        if key == b'\x03\x04' and machine.phase == PHASE.CHAR_SELECT and len(payload) == 6:
            req_cid, = struct.unpack_from('<I', payload, 2)
            if self.character_store.delete_owned_character(self.authenticated_account, req_cid):
                machine.character = None
                machine.phase = PHASE.CHAR_CREATE
                return [b'\x03\x01\x00']
            return [b'\x03\x05\x01']
        if key == b'\x03\x06' and machine.phase == PHASE.CHAR_SELECT:
            select = post.SelectCharRequest.decode(payload)
            self._load_owned_character()
            role = machine.character
            if role is None or role.char_id != select.char_id:
                return []
            self._evict_stale_sessions(self.authenticated_account, role.char_id)
            self.selected_character_id = role.char_id
            cur_exp = 0
            if self.level_store is not None and self.authenticated_account and hasattr(self.level_store, "get_exp_for_account"):
                try:
                    cur_exp = self.level_store.get_exp_for_account(self.authenticated_account)
                except Exception:
                    cur_exp = 0
            need = self.rooms319.catalog.levels.get(role.level, {}).get("expNeeded", 0)
            total = sum(row['expNeeded'] for level, row in self.rooms319.catalog.levels.items()
                        if 1 <= level < role.level) + cur_exp
            head = [main_character(role, zone, level=role.level, exp=cur_exp, required=need, total_exp=total),
                    self._encode_fight_data_0703(role.char_id), self._wallet_snapshot()]
            if self.p3 is not None:
                self.p3.notify_presence(role.char_id, True)
            reconn = self.rooms319.try_reconnect_battle(self)
            if reconn is not None:
                return [*head, *reconn]
            sq = self._square()
            if self.push_p2_on_login and self.p2 is not None:
                p2_frames = self.p2.login_bootstrap_frames(role.char_id)
                b2_frames = self.b2.login_bootstrap_frames(role.char_id, char_level=role.level) if self.b2 is not None else []
                b4_frames = self.b4.login_bootstrap_frames(role.char_id) if self.b4 is not None else []
                p6_frames = self.p6.login_bootstrap_frames(role.char_id) if self.p6 is not None else []
                lv_frame = struct.pack('<BBIH', 7, 5, role.char_id, role.level & 0xFFFF)
                # [原版已验证] 07/54 S2C_SendGameChannelListCommand: unlocks Newer(2)/Primer(3)/Monster(4) tabs in RoomList.lua
                channels = [2]
                if role.level >= 10:
                    channels.append(3)
                if role.level >= 19:
                    channels.append(4)
                ch_frame = struct.pack('<BBB', 7, 0x54, len(channels)) + bytes(channels)
                # [原版已验证] 07/06 S2C_SendCompletedGuideModeListCommand: marks unlocked GameMode guide stages complete
                gm_rows = (
                    self.b2.catalog.tables.get('GameMode', {}).get('rows', ())
                    if self.b2 is not None else ()
                )
                done_modes = [
                    int(r['ID']) for r in gm_rows
                    if int(r.get('ID', 0)) > 0 and role.level >= int(r.get('UnlockLevel', 1))
                ]
                guide_frame = struct.pack('<BBB', 7, 0x06, len(done_modes)) + bytes(m & 0xFF for m in done_modes)
                # [原版已验证] 07/42 S2C_SendCreamNumCommand: syncs Cake Room cream counter for News/CakeRoom UI
                cream_left = self.rooms319.rest_room.cream_left_of(role.char_id)
                cream_frame = struct.pack('<BBI', 7, 0x42, cream_left)
                return [
                    *head, lv_frame, ch_frame, guide_frame, cream_frame,
                    *sq[:-1], *p2_frames, *b2_frames, *b4_frames, *p6_frames, sq[-1],
                ]
            return [*head, *sq]
        if self.selected_character_id is None:
            return []
        if payload == b'\x04\x1a' and machine.phase in (PHASE.SQUARE, PHASE.PREPARE_ROOM, PHASE.BATTLE):
            frames = self.rooms319.acknowledge_scene(self)
            self._log(logging.INFO, 'scene_319_ack', phase=machine.phase.name,
                      maya_trial_frames=len(frames))
            return frames
        if payload == b'\x02\x0e':  # C2S_NotifyClientTickTimeoutCommand (MainLogicService.cpp:5914-5998) -> 02/0a time resync
            return [struct.pack('<BBQI', 2, 0x0A, int(time.time() * 1000), 0)]
        if key == b'\x02\x13' and len(payload) == 3:  # C2S_NotifyOutGuideStepCommand (MainLogicService.cpp:6855-6856) -> 07/68
            stage = payload[2]
            if self.p2 is not None:
                self.p2.store.add_func_used(self.selected_character_id, 97, stage)
            return [struct.pack('<BBBH', 7, 0x68, stage, 0)]
        if payload == b'\x0e\x10':  # C2S_RequestIntoGuidePKRoomCommand (MainLogicService.cpp:6852-6854)
            if machine.phase == PHASE.SQUARE:
                self._broadcast_leave_square(self.selected_character_id)
            return self.rooms319.enter_guide_pk_room(self)
        if payload == b'\x02\x06' and machine.phase in (PHASE.SQUARE, PHASE.PREPARE_ROOM, PHASE.HALL, PHASE.BATTLE_LOADING, PHASE.BATTLE):
            if machine.phase == PHASE.SQUARE:
                self._broadcast_leave_square(self.selected_character_id)
            return self.rooms319.hall(self)
        if payload == b'\x02\x04' and machine.phase in (PHASE.SQUARE, PHASE.HALL, PHASE.PREPARE_ROOM, PHASE.BATTLE_LOADING, PHASE.BATTLE):
            self.rooms319.leave(self)
            return self._square()
        if key in MOVES and self.rooms319.rest_room.contains(self.selected_character_id):
            with self.rooms319.lock:
                return self.rooms319.rest_room.handle_move(self, payload)
        if key in MOVES and machine.phase == PHASE.SQUARE and self.selected_character_id not in self.rooms319.members:
            if self.push_p2_on_login:
                try:
                    _start, dest, _stamp, relayed = scene319.movement(payload, self.selected_character_id)
                except (ValueError, struct.error):
                    return []
                if dest is not None:
                    self._square_pos = (dest[0], dest[1] + 1.5, dest[2])
                for peer in self._square_peers():
                    peer.pending_frames.append(relayed)
            return []
        if key in MOVES or key in (b'\x0e\x00', b'\x0e\x02', b'\x0e\x11', b'\x0e\x1b', b'\x0e\x20',
                                   b'\x0e\x26', b'\x0e\x27', b'\x0e\x17', b'\x0e\x19', b'\x0e\x37'):
            if key in (b'\x0e\x00', b'\x0e\x02') and machine.phase == PHASE.SQUARE:
                self._broadcast_leave_square(self.selected_character_id)
            return self.rooms319.handle(self, payload)
        if key in (b'\x08\x01', b'\x08\x05', b'\x08\x16', b'\x08\x18', b'\x08\x1b', b'\x08\x1c',
                   b'\x08\x1d', b'\x08\x1e', b'\x08\x24', b'\x08\x26', b'\x08\x27', b'\x08\x29', b'\x08\x2a', b'\x0e\x77'):
            return self.rooms319.handle_combat(self, payload)
        if key in (b'\x04\x10', b'\x04\x11', b'\x04\x13', b'\x04\x1d', b'\x04\x2b',
                   b'\x04\x3d', b'\x04\x3e', b'\x04\x41', b'\x04\x50', b'\x04\x51',
                   b'\x04\x64', b'\x04\x72', b'\x04\x74', b'\x04\x85', b'\x04\xab',
                   b'\x0e\x0f', b'\x0e\x13', b'\x0e\x15', b'\x0e\x1c', b'\x0e\x1e',
                   b'\x0e\x3f', b'\x0e\x43', b'\x0e\x47', b'\x0e\x4f', b'\x0e\x66', b'\x0e\x6d',
                   b'\x0e\x71', b'\x0e\x73'):
            if key in (b'\x0e\x47', b'\x0e\x6d', b'\x0e\x73') and machine.phase == PHASE.SQUARE:
                self._broadcast_leave_square(self.selected_character_id)
            return self.rooms319.handle_world(self, payload)
        if self.p2 is not None and self.p2.handles(key):
            return self.p2.handle(self, payload)
        if self.b2 is not None and self.b2.handles(key):
            return self.b2.handle(self, payload)
        if self.p3 is not None and self.p3.handles(key):
            return self.p3.handle(self, payload)
        if self.b3 is not None and self.b3.handles(key):
            return self.b3.handle(self, payload)
        if self.b4 is not None and self.b4.handles(key):
            return self.b4.handle(self, payload)
        if self.p6 is not None and self.p6.handles(key):
            return self.p6.handle(self, payload)
        insp = self.protocol319.inspect_frame(payload, expected_direction='C2S')
        self._log(logging.INFO, 'unmapped_319', command=key.hex(), length=len(payload),
                  command_name=insp.name, expected_size=insp.base_size, size_ok=insp.size_ok)
        return []

    def _evict_stale_sessions(self, account: str, char_id: int) -> None:
        """Stability policy (reconstructed): evict stale half-open sessions so reconnect leaves no ghost member."""
        if not self.sessions_registry:
            return
        for other in tuple(self.sessions_registry.values()):
            if other is self:
                continue
            if getattr(other, 'authenticated_account', None) == account or getattr(other, 'selected_character_id', None) == char_id:
                other.pending_frames.append(struct.pack('<BBB', 2, 0x0F, 1))  # family_02_login.cpp:329 S2C_NotifyUserLogoutCommand
                self.rooms319.leave(other)
                other.pending_name = None
                other.selected_character_id = None
                other.authenticated_account = None
                other.postauth_machine.phase = PHASE.DISCONNECTED
                other.postauth_machine.scene_sync_acked = False
                writer = getattr(other, '_writer', None)
                loop = getattr(other, '_loop', None)
                if writer is not None and not writer.is_closing():
                    if loop is not None and not loop.is_closed():
                        loop.call_soon_threadsafe(writer.close)
                    else:
                        writer.close()
                self._log(logging.INFO, 'evicted_stale_session_319', evicted_conn_id=other.conn_id, char_id=char_id)

    def _square(self):
        self.postauth_machine.phase = PHASE.SQUARE
        self.postauth_machine.scene_sync_acked = False
        # Retain the previous square origin provisionally. No official spawn table recovered.
        if not self.push_p2_on_login:
            actor = post.ScenePlayerPosCommand(
                char_id=self.selected_character_id, f32_at_12=18.0, f32_at_1a=3.0,
                u32_at_1f=100, u32_at_23=100)
            return [post.EnterSquareCommand(1).encode(), actor.encode(),
                    post.SceneSyncFinishCommand(1).encode()]
        peers = self._square_peers()
        # [原版已验证] myhero.ini:193-197 SquareNPC origin (-24, -3, -46); verified square.osm floor y=-2.603
        square_slots = (
            (-24.0, -1.10, -46.0),
            (-22.0, -1.10, -46.0),
            (-26.0, -1.10, -46.0),
            (-24.0, -1.10, -50.0),
            (-22.0, -1.10, -50.0),
            (-26.0, -1.10, -50.0),
            (-20.0, -1.10, -46.0),
            (-28.0, -1.10, -46.0),
        )
        self._square_pos = square_slots[len(peers) % len(square_slots)]
        self_frames = self._square_actor_frames(self.selected_character_id, self._square_pos, include_user_data=False)
        self_peer_frames = self._square_actor_frames(self.selected_character_id, self._square_pos, include_user_data=True)
        frames = [post.EnterSquareCommand(1).encode(), *self_frames]
        for peer in peers:
            ppos = getattr(peer, '_square_pos', square_slots[0])
            frames.extend(self._square_actor_frames(peer.selected_character_id, ppos, include_user_data=True))
            peer.pending_frames.extend(self_peer_frames)
        frames.append(post.SceneSyncFinishCommand(1).encode())
        return frames


class Gateway319(gw.MyHeroGateway):
    def __init__(self, database: Path, login_port=LOGIN_PORT, game_port=GAME_PORT, logger=None,
                 *, acceptance=False, bind_host=HOST, public_host=HOST,
                 initial_level: int | None = None, initial_unbind: int = 0,
                 quiet_movement_logs: bool = False, push_p2_on_login: bool = False,
                 invite_only: bool = False):
        super().__init__(
            local_config(database, login_port, game_port, bind_host=bind_host, public_host=public_host),
            logger,
        )
        self.public_host = public_host
        self.quiet_movement_logs = quiet_movement_logs
        self.push_p2_on_login = push_p2_on_login
        self.invite_whitelist = InviteWhitelist319(database) if invite_only else None
        self.account_store = Accounts319(database)
        self.character_store = Characters319(
            database, acceptance=acceptance,
            initial_level=initial_level, initial_unbind=initial_unbind,
        )
        self.level_store = LevelStore(database)
        self.wallet319 = WalletStore(database)
        self.protocol319 = default_protocol319()
        self.p2 = P2Service319(database, self.wallet319, online_lookup=self._session_by_char_id)
        self.b2 = B2ProgressionService319(database, self.wallet319, self.p2)
        self.p2.b2 = self.b2
        self.p6 = P6QuestActivityService319(
            database, self.wallet319, self.p2, session_by_char=self._session_by_char_id,
        )
        self.rooms319 = Rooms319(
            maya_trial=acceptance,
            p2_service=self.p2,
            b2_service=self.b2,
            full_p5_world=push_p2_on_login,
            level_store=self.level_store,
            wallet_store=self.wallet319,
            on_match_settled=self._on_match_settled,
        )
        self.p3 = P3Service319(
            database, self.rooms319,
            sessions_provider=lambda: list(self._sessions.values()),
            session_by_char=self._session_by_char_id,
        )
        self.b3 = B3SocialLadderService319(database, self.p2, self.p3)
        self.b4 = B4MechanicsService319(
            database, self.rooms319,
            sessions_provider=lambda: list(self._sessions.values()),
        )
        self.p2.b3 = self.b3
        self.p3.b2 = self.b2
        self.p3.b3 = self.b3
        self.rooms319.p3 = self.p3

    def _on_match_settled(self, room, world, win_camp: int) -> None:
        self.p6.on_match_settled(room, world, win_camp)
        self.b3.on_match_settled(room, world, win_camp)
        # Push refreshed 07/03 UserFightData so SquareDataManager hover tooltip (0x4eb) updates immediately
        for cid in world.combat.combatants:
            sess = self._session_by_char_id(cid)
            if sess is not None:
                sess.pending_frames.append(sess._encode_fight_data_0703(cid))

    def _session_by_char_id(self, char_id: int):
        for sess in tuple(self._sessions.values()):
            if getattr(sess, 'selected_character_id', None) == char_id:
                return sess
        return None

    async def start(self):
        try:
            await super().start()
        except BaseException:
            await self.stop()
            raise
        # Tests can request port 0 to avoid collisions.
        if not self.config.game_port:
            port = self.bound_game_port
            zone = dataclasses.replace(self.config.servers[0], port=port)
            self.config = dataclasses.replace(self.config, game_redirect_target=(self.public_host, port),
                                              servers=(zone,))

    async def _handle_login_client(self, reader, writer):
        session = Launcher319(self._alloc_conn_id(), writer.get_extra_info('peername'),
                              self.config, self.logger, self.account_store)
        self.last_login_session = session
        await self._run_session_loop('login', session, reader, writer)

    async def _handle_game_client(self, reader, writer):
        session = Game319(self._alloc_conn_id(), writer.get_extra_info('peername'),
                          self.config, self.logger, account_store=self.account_store,
                          auth_tickets=self.auth_tickets, character_store=self.character_store,
                          level_store=self.level_store, rooms319=self.rooms319, wallet319=self.wallet319,
                          p2_service=self.p2, b2_service=self.b2, p3_service=self.p3, b3_service=self.b3, b4_service=self.b4, p6_service=self.p6,
                          invite_whitelist=self.invite_whitelist, protocol319=self.protocol319,
                          sessions_registry=self._sessions,
                          quiet_movement_logs=self.quiet_movement_logs,
                          push_p2_on_login=self.push_p2_on_login)
        session._writer = writer
        session._loop = asyncio.get_running_loop()
        self.last_game_session = session
        await self._run_session_loop('game', session, reader, writer)
