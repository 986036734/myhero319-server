"""In-memory 3.19 custom rooms. See EngineCore.pdb command::room and GamePro_PrepareRoom."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import logging
from pathlib import Path
import secrets
import struct
import threading
import time

from server import myhero_postauth_codec as post
from server import myhero_319_scene as scene319
from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_map_editor import AdminMapEditor319, MapLayoutStore319
from server.myhero_319_maya import preview_frames
from server.myhero_319_p2 import encode_system_message
from server.myhero_319_p4_combat import BattleCombat319, ENTITY_NPC, OFFLINE_PROTECT_SECONDS
from server.myhero_319_p5_world import (
    BattleWorld319,
    RestRoomService319,
    SettlementService319,
    TOWER_CAPTURE_SECONDS,
    WEAPON_PICKUP_ANIM_SECONDS,
)
from server.myhero_319_world_index import default_water_world_index319
from server.myhero_battle_codec import BattleDirectLoadCommand, BattleMapLoadedAck
from server.myhero_rooms import RoomParticipant, RoomRegistry, RoomStateError, RoomFullError
from server.myhero_room_list_codec import RoomListEntry, RoomListResponse
from tools.recover_myhero_level_cap import parse_tblx_rows

TABLES = Path(__file__).resolve().parents[1] / 'artifacts/myhero_319_baseline/resource/table'
MAP = struct.Struct('<HIIBBHB')
CREATE = struct.Struct('<BBB32s32s15s')
CHANNEL = 2  # eGameChannelType_Newer. A single channel for the local profile.
PHASE = post.PostAuthPhase


def choices(value):
    return tuple(int(part) for part in str(value).split(';') if part)


class Catalog319:
    def __init__(self, directory=TABLES):
        if Path(directory).resolve() == TABLES.resolve():
            self.full = default_catalog319()
        else:
            self.full = TableCatalog319(Path(directory), verify_archive_hash=False)
        self.maps = self.full.by_id('GameMap')
        self.modes = self.full.by_id('GameMode')
        self.levels = self.full.by_id('CharacterLevel')
        self.blocked = {r['KeyWord'].casefold() for r in self.full.by_id('KeyCharacter').values()
                        if r['KeyWord']}
        self.random_room_names = tuple(
            str(r['strName']).strip()
            for r in self.full.tables.get('RoomRandomName', {}).get('rows', [])
            if str(r.get('strName', '')).strip()
        ) or ('战吧，少年!',)

    def pick_random_room_name(self) -> str:
        return secrets.choice(self.random_room_names)

    def validate_name(self, name):
        if any(word in name.casefold() for word in self.blocked):
            raise ValueError('reserved name')

    def validate_map(self, raw, level, *, allow_extended: bool = False):
        map_id, seconds, capacity, mode_id, bouts, lives, difficulty = MAP.unpack(raw)
        row = self.maps.get(map_id)
        mode = self.modes.get(mode_id)
        if not row or not mode or row['ModeType'] != mode_id:
            raise ValueError('map unavailable')
        if allow_extended:
            # Unlock 3.19 extended modes: random maps (9000..9002), zombie (401..403), expedition (206, 2000..2003)
            allowed_ext = (
                mode_id in (1, 2, 6, 7, 8, 14, 15, 16)
                and (
                    map_id in choices(mode['MapIDList'])
                    or map_id in (401, 402, 403, 206, 2000, 2001, 2002, 2003, 9000, 9001, 9002)
                )
            )
            if not allowed_ext or level < max(row['unlockLevel'], mode['UnlockLevel']):
                raise ValueError('map unavailable')
            if row['RandMap']:
                return dict(game_mode=mode_id, map_id=map_id, capacity=max(2, capacity or 6))
        else:
            if (not mode['CreateRoomIndex'] or row['RandMap']
                    or map_id not in choices(mode['MapIDList'])
                    or level < max(row['unlockLevel'], mode['UnlockLevel'])):
                raise ValueError('map unavailable')
        if (capacity not in choices(row['userNumMaxLimitList'])
                or seconds not in (choices(row['timeLimitList']) or (0,))
                or bouts not in (choices(row['BoutTimesList']) or (0,))
                or lives not in (choices(row['TeamLifeList']) or (0,))
                or difficulty != row['difficulty']):
            raise ValueError('map parameters not offered by this client')
        return dict(game_mode=mode_id, map_id=map_id, capacity=capacity)


@dataclass
class Settings:
    raw: bytes
    password: bytes
    camps: dict[int, int]
    levels: dict[int, int]
    current: scene319.Round319 | None = None


def player_data(player, settings):
    # RoomUserData (115) + campType, isPrepare, eloGroup. No synthetic VIP or club.
    data = bytearray(118)
    cid = player.char_id
    struct.pack_into('<IBHH32s', data, 0, cid, player.sex, settings.levels[cid],
                     0, player.char_name.encode('utf8'))
    data[111] = 1
    struct.pack_into('<B?B', data, 115, settings.camps[cid], player.ready, 1)
    return bytes(data)


class Rooms319:
    """Serialise membership, connection ownership and outgoing notifications together."""
    def __init__(
        self,
        *,
        maya_trial=False,
        p2_service=None,
        b2_service=None,
        offline_protect_sec: float = OFFLINE_PROTECT_SECONDS,
        full_p5_world: bool = False,
        layout_store: MapLayoutStore319 | None = None,
        level_store=None,
        wallet_store=None,
        admin_accounts=None,
        pickup_delay_sec: float = WEAPON_PICKUP_ANIM_SECONDS,
        tower_capture_sec: float = TOWER_CAPTURE_SECONDS,
        on_match_settled=None,
    ):
        self.maya_trial = maya_trial
        self.p2 = p2_service
        self.b2 = b2_service
        self.p3 = None
        self.offline_protect_sec = offline_protect_sec
        self.full_p5_world = full_p5_world
        self.layout_store = layout_store or MapLayoutStore319()
        self.level_store = level_store
        self.wallet_store = wallet_store
        self.pickup_delay_sec = pickup_delay_sec
        self.tower_capture_sec = tower_capture_sec
        self.on_match_settled = on_match_settled
        self.settlement = SettlementService319()
        self.rest_room = RestRoomService319()
        self.map_editor = AdminMapEditor319(self.layout_store, admin_accounts=admin_accounts)
        self.lock = threading.RLock()
        self.catalog = Catalog319()
        self.registry = RoomRegistry()
        self.settings = {}
        self.members = {}
        self.lobby = set()
        self.starts = scene319.read_starts()

    def listing(self):
        entries = []
        for room in self.registry.list_rooms():
            settings = self.settings[room.room_id]
            bouts = MAP.unpack(settings.raw)[4]
            seconds = self.catalog.maps[room.map_id]['TimeOfOneBoutInSec']
            # 3.19 Lua constants 10145675..10145743 (v3 uses 1,2,3).
            state = 1 if settings.current is None else (4 if settings.current.started_ms else 3)
            entries.append(RoomListEntry(
                room.room_id, room.room_name, room.map_id, bool(settings.password),
                len(room.players), room.capacity, state, unread_u8_at_24=room.game_mode,
                unread_bytes_at_2b=struct.pack('<BBHB', 0, bouts, seconds, 0)))
        return RoomListResponse(CHANNEL, tuple(entries)).encode()

    def listing_filtered(self, *, pk_mode: int = 0, map_id: int = 0) -> bytes:
        entries = []
        for room in self.registry.list_rooms():
            if pk_mode and room.game_mode != pk_mode:
                continue
            if map_id and room.map_id != map_id:
                continue
            settings = self.settings[room.room_id]
            bouts = MAP.unpack(settings.raw)[4]
            seconds = self.catalog.maps[room.map_id]['TimeOfOneBoutInSec']
            state = 1 if settings.current is None else (4 if settings.current.started_ms else 3)
            entries.append(RoomListEntry(
                room.room_id, room.room_name, room.map_id, bool(settings.password),
                len(room.players), room.capacity, state, unread_u8_at_24=room.game_mode,
                unread_bytes_at_2b=struct.pack('<BBHB', 0, bouts, seconds, 0)))
        return RoomListResponse(CHANNEL, tuple(entries)).encode()

    def refresh(self):
        for viewer in self.lobby:
            viewer.list_changed = True

    def hall(self, session):
        with self.lock:
            self.leave(session)
            self.lobby.add(session)
            session.postauth_machine.phase = PHASE.HALL
            session.postauth_machine.scene_sync_acked = False
            session.list_changed = False
            if self.full_p5_world and self.p3 is not None and session.selected_character_id is not None:
                self.p3.broadcast_hall_user_enter(session.selected_character_id)
            return [b'\x02\x07\x01', self.listing(), b'\x02\x0d\x00']

    def enter_guide_pk_room(self, session) -> list[bytes]:
        """[原版已验证] Handle C2S 0e/10 C2S_RequestIntoGuidePKRoomCommand (MainLogicService.cpp:6852-6854).

        Creates a solo Guide PK room (Mode 10, map 809 or 3) and immediately boots the player with
        in-battle guide prompts (18/01 move, 18/04 kill, 18/05 carry).
        """
        with self.lock:
            cid = session.selected_character_id
            if cid is None:
                return []
            self.leave(session)
            self.lobby.add(session)
            session.postauth_machine.phase = PHASE.HALL
            guide_mid = 3
            row = self.catalog.maps.get(guide_mid, {})
            secs = int(str(row.get('timeLimitList') or '1200').split(';')[0] or 1200)
            cap = int(str(row.get('userNumMaxLimitList') or '6').split(';')[0] or 6)
            mode = int(row.get('ModeType') or 1)
            opts = MAP.pack(guide_mid, secs, cap, mode, 0, 0, int(row.get('difficulty') or 0))
            frames = self.handle(session, struct.pack('<BBB32s32s', 14, 0, 2, '新手引导房'.encode('utf-8'), b'') + opts)
            frames.append(BattleWorld319.encode_guide_move_pos(0.0, 0.0, 6.0))
            frames.append(BattleWorld319.encode_guide_kill_npc(9501))
            frames.append(BattleWorld319.encode_guide_carry_npc(9502))
            return frames

    def leave(self, session, *, allow_battle_protect: bool = False):
        with self.lock:
            was_in_lobby = session in self.lobby
            self.lobby.discard(session)
            if was_in_lobby and self.full_p5_world and self.p3 is not None and session.selected_character_id is not None:
                self.p3.broadcast_hall_user_leave(session.selected_character_id)
            self.rest_room.leave(session.selected_character_id)
            session.list_changed = False
            session.pending_frames.clear()
            cid = session.selected_character_id
            if self.members.get(cid) is not session:
                return
            room = self.registry.room_for_character(cid)
            settings = self.settings.get(room.room_id) if room else None
            # Battle offline protection (EV-0041 / FLT-04): preserve seat & combat state for reconnect
            if (allow_battle_protect and self.offline_protect_sec > 0 and room is not None
                    and settings is not None and settings.current is not None
                    and settings.current.started_ms
                    and session.postauth_machine.phase == PHASE.BATTLE):
                other_online = [
                    p.char_id for p in room.players
                    if p.char_id != cid and p.char_id in self.members
                ]
                if other_online:
                    del self.members[cid]
                    settings.current.offline_protected[cid] = time.monotonic() + self.offline_protect_sec
                    notice = struct.pack('<BBI', 14, 0x39, cid)
                    for oid in other_online:
                        self.members[oid].pending_frames.append(notice)
                    return
            del self.members[cid]
            departure = self.registry.leave_room(cid, migrate_host=True)
            rid = departure.before.room_id
            if departure.after:
                settings = self.settings[rid]
                del settings.camps[cid], settings.levels[cid]
                if settings.current:
                    settings.current.positions.pop(cid, None)
                    settings.current.yaw_bytes.pop(cid, None)
                    settings.current.loaded.discard(cid)
                    settings.current.offline_protected.pop(cid, None)
                packets = [struct.pack('<BBI', 14, 46, cid)]
                if self.full_p5_world:
                    packets.append(struct.pack('<BBIB', 4, 2, cid, 0))
                if departure.new_host_char_id:
                    packets.append(struct.pack('<BBI', 14, 47, departure.new_host_char_id))
                for peer in departure.after.players:
                    if peer.char_id in self.members:
                        self.members[peer.char_id].pending_frames.extend(packets)
                if settings.current and not settings.current.started_ms:
                    self._finish_loading(departure.after, settings)
            else:
                old_settings = self.settings.pop(rid, None)
                if old_settings is not None and old_settings.current is not None and old_settings.current.world is not None:
                    self.map_editor.cleanup_world(old_settings.current.world)
            self.refresh()

    def try_reconnect_battle(self, session) -> list[bytes] | None:
        """Reconnect a battle-protected player via 02/14 -> 0e/3a -> 0e/33 (EV-0041 / FLT-04)."""
        with self.lock:
            cid = session.selected_character_id
            if cid is None:
                return None
            room = self.registry.room_for_character(cid)
            if room is None:
                return None
            settings = self.settings.get(room.room_id)
            if settings is None or settings.current is None or not settings.current.started_ms:
                return None
            exp = settings.current.offline_protected.get(cid)
            if exp is None or time.monotonic() > exp:
                return None
            settings.current.offline_protected.pop(cid, None)
            self.members[cid] = session
            self.lobby.discard(session)
            session.postauth_machine.phase = PHASE.BATTLE_LOADING
            session.postauth_machine.scene_sync_acked = False
            online_notice = struct.pack('<BBI', 14, 0x3A, cid)
            for p in room.players:
                if p.char_id != cid and p.char_id in self.members:
                    self.members[p.char_id].pending_frames.append(online_notice)
            count = len(room.players)
            load = BattleDirectLoadCommand(room.map_id, count, room.capacity, count, 0).encode()
            return [struct.pack('<BB?', 2, 0x14, True), online_notice, load]

    def _prepare_actor(self, cid: int, slot_idx: int) -> bytes:
        if not self.full_p5_world or slot_idx == 0:
            x, y, z = 7.0, 16.819878, 20.0
        else:
            x = 7.0 + ((slot_idx % 6) - 2) * 2.2
            y = 16.819878
            z = 20.0 + (slot_idx // 6) * 2.4
        return post.ScenePlayerPosCommand(
            char_id=cid, pos_x=x, pos_y=y, pos_z=z,
            f32_at_12=18.0, f32_at_1a=3.0, u32_at_1f=100, u32_at_23=100,
        ).encode()

    def _equip_frame(self, cid: int) -> bytes | None:
        if self.p2 is None:
            return None
        return self.p2.encode_scene_equips(cid, self.p2.store.list_items(cid))

    def _enter(self, session, room, settings):
        cid = session.selected_character_id
        was_in_lobby = session in self.lobby
        self.members[cid] = session
        self.lobby.discard(session)
        if was_in_lobby and self.full_p5_world and self.p3 is not None:
            self.p3.broadcast_hall_user_leave(cid)
        session.list_changed = False
        session.postauth_machine.phase = PHASE.PREPARE_ROOM
        session.postauth_machine.scene_sync_acked = False
        settings.levels[cid] = session.postauth_machine.character.level
        if room.game_mode in (15, 16):
            # Co-op Expedition (Pirate/Elemental): all players share player camp 1 against camp 2 monsters
            camp = 1
        else:
            counts = Counter(settings.camps.values())
            # [原版已验证] PrepareRoomPlayerList.lua only renders campType==1 (Blue) and campType==2 (Red).
            # Always assign balanced camp 1 or 2 so every player appears in the prepare room UI across all modes.
            camp = 1 if counts[1] <= counts[2] else 2
        settings.camps[cid] = camp
        encoded = {p.char_id: player_data(p, settings) for p in room.players}
        slot_idx = max(0, len(room.players) - 1)
        join_frames = [b'\x0e\x29' + encoded[cid]]
        if self.full_p5_world:
            join_frames.append(self._prepare_actor(cid, slot_idx))
            eq = self._equip_frame(cid)
            if eq is not None:
                join_frames.append(eq)
        for other in room.players:
            if other.char_id != cid:
                self.members[other.char_id].pending_frames.extend(join_frames)
        self.refresh()
        return self._prepare_frames(room, settings, cid, encoded)

    def _prepare_frames(self, room, settings, cid, encoded):
        info = struct.pack('<BBII32sB', 14, 3, room.room_id, room.host_char_id,
                           room.room_name.encode('utf8'), 1)
        # 201 is ready_leyuan.osm in GameMap and the bundled session before map 503.
        scene = scene319.into_scene(201, room.game_mode, time.time_ns() // 1_000_000)
        camp = settings.camps[cid]
        roster = (b'\x0e\x2a' + settings.raw + bytes([camp, bool(settings.password), len(encoded)])
                  + b''.join(encoded.values()))
        if not self.full_p5_world:
            actor = self._prepare_actor(cid, 0)
            return [info, scene, roster, actor, b'\x02\x0d\x01']
        # Full 3.19 multiplayer visibility: emit 04/01 model + 04/24 outfit for self AND all peers!
        frames = [info, scene, roster]
        slot_by_cid = {p.char_id: idx for idx, p in enumerate(room.players)}
        ordered = [cid, *(p.char_id for p in room.players if p.char_id != cid)]
        for pid in ordered:
            frames.append(self._prepare_actor(pid, slot_by_cid.get(pid, 0)))
            eq = self._equip_frame(pid)
            if eq is not None:
                frames.append(eq)
        frames.append(b'\x02\x0d\x01')
        return frames

    def _start(self, session, room, settings):
        if session.selected_character_id != room.host_char_id or settings.current:
            return []
        for player in room.players:
            machine = self.members[player.char_id].postauth_machine
            if (machine.phase != PHASE.PREPARE_ROOM or not machine.scene_sync_acked
                    or (player.char_id != room.host_char_id and not player.ready)):
                if self.full_p5_world:
                    return [encode_system_message("请等待房间内所有玩家准备就绪后再开始游戏")]
                return [b'\x0e\x1a']
        # Resolve random map IDs (9000/9001/9002) to concrete maps on battle start
        eff_map_id = {9000: 3, 9001: 101, 9002: 503}.get(room.map_id, room.map_id)
        map_row = self.catalog.maps[eff_map_id]
        filename = map_row['strFileName']
        positions = scene319.start_positions(self.starts, filename, room, settings.camps)
        suite_buffs_by_char: dict[int, set[int]] = {}
        equip_hp_bonus_by_char: dict[int, dict[int, int]] = {}
        if self.p2 is not None:
            for p in room.players:
                bset, hp_map = self.p2.equip_combat_bonuses(p.char_id)
                if bset:
                    suite_buffs_by_char[p.char_id] = bset
                if hp_map:
                    equip_hp_bonus_by_char[p.char_id] = hp_map
        _mid_opt, _sec_opt, _cap_opt, _mode_opt, _bouts_opt, opt_lives, _diff_opt = MAP.unpack(settings.raw)
        init_lives = opt_lives if opt_lives > 0 else 50
        combat = BattleCombat319(
            eff_map_id, filename, settings.camps, positions,
            mode_type=room.game_mode,
            world_index=default_water_world_index319() if self.full_p5_world else None,
            suite_buffs_by_char=suite_buffs_by_char,
            equip_hp_bonus_by_char=equip_hp_bonus_by_char,
            camp_lives={1: init_lives, 2: init_lives},
        )
        world = None
        if self.full_p5_world:
            world = BattleWorld319(
                eff_map_id,
                str(map_row.get('strName', '')),
                filename,
                room.game_mode,
                combat,
                layout_store=self.layout_store,
                pickup_delay_sec=self.pickup_delay_sec,
                tower_capture_sec=self.tower_capture_sec,
            )
        settings.current = scene319.Round319(positions, time.monotonic()+90, combat=combat, world=world)
        count = len(room.players)
        # 10063574 and 100639ED log Reverse:0 and Reverse:1 within ONE handler.
        load = BattleDirectLoadCommand(room.map_id, count, room.capacity, count, 0).encode()
        for player in room.players:
            peer = self.members[player.char_id]
            peer.postauth_machine.phase = PHASE.BATTLE_LOADING
            peer.postauth_machine.scene_sync_acked = False
            peer.pending_frames.append(load)
        self.refresh()
        return []

    def _finish_loading(self, room, settings):
        current = settings.current
        if current.started_ms or current.loaded != set(current.positions):
            return
        now_ms = time.time_ns() // 1_000_000
        mid, seconds, _, mode, bouts, lives, _ = MAP.unpack(settings.raw)
        bout_seconds = self.catalog.maps[mid]['TimeOfOneBoutInSec']
        scene = scene319.into_scene(mid, mode, now_ms)
        clocks = scene319.clock_frames(mode, seconds, bouts, lives, bout_seconds, now_ms//1000)
        current.started_ms = now_ms
        current.deadline = time.monotonic() + 5 + (seconds or bout_seconds)
        actors = {cid:scene319.actor(cid, pos) for cid,pos in current.positions.items()}
        for cid in current.positions:
            peer = self.members[cid]
            peer.postauth_machine.phase = PHASE.BATTLE
            peer.postauth_machine.scene_sync_acked = False
            peer.pending_frames.extend([scene, actors[cid]])
            peer.pending_frames.extend(packet for other,packet in actors.items() if other != cid)
            if self.full_p5_world and current.combat is not None:
                # Fix real-client `ProfessionData is null! ID:0,Level:0` & `MainPlayerReleaseSkill size()==0`
                for pid, comb in current.combat.combatants.items():
                    peer.pending_frames.append(struct.pack('<BBIBB', 7, 0x0C, pid, comb.prof_id, comb.prof_level))
                    peer.pending_frames.append(current.combat.encode_hp(comb))
                    eq = self._equip_frame(pid)
                    if eq is not None:
                        peer.pending_frames.append(eq)
                self_comb = current.combat.combatants.get(cid)
                if self_comb is not None:
                    skills = current.combat.catalog.skills_for_profession(self_comb.prof_id, self_comb.prof_level)
                    peer.pending_frames.append(current.combat.encode_skills(skills))
                peer.pending_frames.extend(current.combat.initial_suite_status_frames())
            peer.pending_frames.extend(clocks)
            peer.pending_frames.append(post.SceneSyncFinishCommand(1).encode())
        self.refresh()

    def _return(self, room, settings):
        if settings.current is not None and settings.current.world is not None:
            self.map_editor.cleanup_world(settings.current.world)
        settings.current = None
        for player in room.players:
            if player.ready:
                room = self.registry.set_ready(player.char_id, False)
        encoded = {p.char_id:player_data(p,settings) for p in room.players}
        for cid in encoded:
            peer = self.members[cid]
            peer.postauth_machine.phase = PHASE.PREPARE_ROOM
            peer.postauth_machine.scene_sync_acked = False
            peer.pending_frames.clear()
            peer.pending_frames.extend(self._prepare_frames(room,settings,cid,encoded))
            peer.pending_frames.append(b'\x0e\x55')
        self.refresh()

    def _finish_reconnect_loading(self, session, room, settings):
        """Restore a single reconnecting player into an already-running battle with exact HP/positions."""
        current = settings.current
        cid = session.selected_character_id
        now_ms = time.time_ns() // 1_000_000
        mid, seconds, _, mode, bouts, lives, _ = MAP.unpack(settings.raw)
        bout_seconds = self.catalog.maps[mid]['TimeOfOneBoutInSec']
        scene = scene319.into_scene(mid, mode, now_ms)
        clocks = scene319.clock_frames(mode, seconds, bouts, lives, bout_seconds, now_ms // 1000)
        actors = {pid: scene319.actor(pid, pos) for pid, pos in current.positions.items()}
        session.postauth_machine.phase = PHASE.BATTLE
        session.postauth_machine.scene_sync_acked = False
        frames = [scene]
        if cid in actors:
            frames.append(actors[cid])
        frames.extend(pkt for pid, pkt in actors.items() if pid != cid)
        if current.combat is not None:
            for c in current.combat.combatants.values():
                frames.append(struct.pack('<BBIBB', 7, 0x0C, c.char_id, c.prof_id, c.prof_level))
                frames.append(current.combat.encode_hp(c))
                eq = self._equip_frame(c.char_id)
                if eq is not None:
                    frames.append(eq)
            self_c = current.combat.combatants.get(cid)
            if self_c is not None:
                skills = current.combat.catalog.skills_for_profession(self_c.prof_id, self_c.prof_level)
                frames.append(current.combat.encode_skills(skills))
        frames.extend(clocks)
        frames.append(post.SceneSyncFinishCommand(1).encode())
        session.pending_frames.extend(frames)

    def _live_level(self, session) -> int:
        acct = getattr(session, 'authenticated_account', None)
        if acct and self.level_store is not None:
            try:
                return int(self.level_store.get_for_account(acct).level)
            except Exception:
                pass
        role = getattr(session.postauth_machine, 'character', None)
        return int(role.level) if role is not None else 1

    def tick(self, session):
        cid = session.selected_character_id
        now = time.monotonic()
        if self.rest_room.contains(cid):
            self.rest_room.tick(now, level_store=self.level_store, level_table=self.catalog.levels)
        if self.members.get(cid) is not session:
            return
        room = self.registry.room_for_character(cid)
        settings = self.settings[room.room_id]
        if settings.current:
            w = settings.current.world
            # Priority 1: If already settled, honor the full post-match box/settlement window before returning!
            if self.full_p5_world and w is not None and w.finished:
                if w.return_prepare_at and now >= w.return_prepare_at:
                    self._broadcast_battle(room, [struct.pack('<BBI', 14, 0x3E, int(time.time()))], {})
                    self._return(room, settings)
                return
            if now >= settings.current.deadline:
                if self.full_p5_world and w is not None and settings.current.started_ms:
                    if w.mode_type in (15, 16):
                        # Expedition timeout without clearing all waves = co-op defeat (monster camp 2 wins)
                        win_camp = 2
                    else:
                        win_camp = 1 if w.camp_scores.get(1, 0) >= w.camp_scores.get(2, 0) else 2
                    self._trigger_settlement(room, settings, win_camp, now)
                else:
                    self._return(room, settings)
                return
            if settings.current.started_ms and now - settings.current.last_tick_mono >= 0.25:
                dt = now - settings.current.last_tick_mono if settings.current.last_tick_mono > 0 else 0.25
                settings.current.last_tick_mono = now
                if settings.current.combat is not None:
                    bc, priv = settings.current.combat.tick(now, positions=settings.current.positions)
                    self._broadcast_battle(room, bc, priv)
                    self._process_recent_deaths(room, settings)
                if settings.current.world is not None:
                    w = settings.current.world
                    w_bc, w_priv = w.tick(dt, settings.current.positions, now)
                    self._broadcast_battle(room, w_bc, w_priv)
                    self._process_recent_deaths(room, settings)
                # Expire overdue offline-protected seats
                for ocid, exp in list(settings.current.offline_protected.items()):
                    if now >= exp:
                        settings.current.offline_protected.pop(ocid, None)
                        dep = self.registry.leave_room(ocid, migrate_host=True)
                        if dep.after:
                            settings.camps.pop(ocid, None)
                            settings.levels.pop(ocid, None)
                            settings.current.positions.pop(ocid, None)
                            pkts = [struct.pack('<BBI', 14, 46, ocid)]
                            if dep.new_host_char_id:
                                pkts.append(struct.pack('<BBI', 14, 47, dep.new_host_char_id))
                            for p in dep.after.players:
                                if p.char_id in self.members:
                                    self.members[p.char_id].pending_frames.extend(pkts)
                            self.refresh()

    def _broadcast_battle(self, room, broadcast: list[bytes], private: dict[int, list[bytes]], *, exclude: int | None = None) -> list[bytes]:
        sender_out: list[bytes] = []
        if not broadcast and not private:
            return sender_out
        for p in room.players:
            peer = self.members.get(p.char_id)
            if peer is None or peer.postauth_machine.phase != PHASE.BATTLE:
                continue
            pkts = [*broadcast, *private.get(p.char_id, ())]
            if p.char_id == exclude:
                sender_out.extend(pkts)
            else:
                peer.pending_frames.extend(pkts)
        return sender_out

    def _process_recent_deaths(self, room, settings, *, exclude: int | None = None) -> list[bytes]:
        if settings.current is None or settings.current.combat is None or settings.current.world is None:
            return []
        deaths = settings.current.combat.pop_recent_deaths()
        if not deaths:
            return []
        out: list[bytes] = []
        world = settings.current.world
        for victim_id, killer_id in deaths:
            d_bc, d_priv, won = world.on_player_death(victim_id, killer_id, settings.current.positions)
            out.extend(self._broadcast_battle(room, d_bc, d_priv, exclude=exclude))
            if won:
                out.extend(self._trigger_settlement(room, settings, world.win_camp, exclude=exclude))
                break
        return out

    def handle_combat(self, session, payload: bytes) -> list[bytes]:
        """Dispatch 3.19 P4 battle combat opcodes (08/*, 0e/77)."""
        with self.lock:
            cid = session.selected_character_id
            if self.members.get(cid) is not session or session.postauth_machine.phase != PHASE.BATTLE:
                return []
            room = self.registry.room_for_character(cid)
            settings = self.settings.get(room.room_id) if room else None
            if settings is None or settings.current is None or settings.current.combat is None:
                return []
            combat = settings.current.combat
            key = payload[:2]
            if key == b'\x08\x01':
                yaw = settings.current.yaw_bytes.get(cid, 0)
                bc, priv = combat.handle_skill_cast(cid, payload, settings.current.positions, yaw_byte=yaw)
                npc_won = False
                # Process NPC hits (trees, multi-stage ores, friendly repair, enemy buildings, PVE monsters/boss, gold/boxes)
                if settings.current.world is not None and len(payload) >= 18:
                    attacker = combat.combatants.get(cid)
                    skill_id = struct.unpack_from('<H', payload, 2)[0]
                    def_num = payload[17]
                    off = 18
                    hit_npcs: set[int] = set()
                    for _ in range(def_num):
                        if off + 6 > len(payload):
                            break
                        did, dtype, _ = struct.unpack_from('<IB?', payload, off)
                        off += 6
                        if dtype == ENTITY_NPC and attacker is not None:
                            hit_npcs.add(did)
                            n_frames, won = settings.current.world.handle_npc_hit(cid, did, attacker.attack, skill_id=skill_id)
                            bc.extend(n_frames)
                            npc_won = npc_won or won
                    # Proximity fallback for melee swings near trees/ores/monsters/gold/boxes if client sent def_num==0
                    if not hit_npcs and attacker is not None and attacker.alive:
                        dx, dz = struct.unpack_from('<ff', payload, 5)
                        for nid, npc in list(settings.current.world.npcs.items()):
                            if npc.cur_hp > 0 and npc.kind in ('tree', 'ore', 'monster', 'gold', 'box'):
                                if ((npc.x - dx) ** 2 + (npc.z - dz) ** 2) <= 16.0:
                                    n_frames, won = settings.current.world.handle_npc_hit(cid, nid, attacker.attack, skill_id=skill_id)
                                    bc.extend(n_frames)
                                    npc_won = npc_won or won
                                    break
                out = self._broadcast_battle(room, bc, priv, exclude=cid)
                out.extend(self._process_recent_deaths(room, settings, exclude=cid))
                if npc_won and settings.current.world is not None:
                    out.extend(self._trigger_settlement(room, settings, settings.current.world.win_camp, exclude=cid))
                return out
            if key == b'\x08\x05':
                frames, pos = combat.handle_relive(cid)
                priv_relive = {}
                if pos is not None:
                    settings.current.positions[cid] = pos
                    c_obj = combat.combatants.get(cid)
                    if c_obj is not None:
                        sk = combat.catalog.skills_for_profession(c_obj.prof_id, c_obj.prof_level)
                        priv_relive[cid] = [combat.encode_skills(sk)]
                return self._broadcast_battle(room, frames, priv_relive, exclude=cid)
            if key == b'\x08\x1d':
                bc = combat.handle_rest(cid, True)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x08\x1e':
                bc = combat.handle_rest(cid, False)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x08\x16' and len(payload) == 4:
                skill_id, = struct.unpack_from('<H', payload, 2)
                bc = [struct.pack('<BBIBHB', 8, 0x17, cid, 1, skill_id, 1)]
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x08\x18':
                bc, priv = combat.handle_fly_effect(cid, payload, settings.current.positions)
                out = self._broadcast_battle(room, bc, priv, exclude=cid)
                out.extend(self._process_recent_deaths(room, settings, exclude=cid))
                return out
            if key == b'\x08\x1b':  # C2S_EndLockSkillCommand (MainPlayer.cpp:3788,3815,6353-6546) -> 04/0c + 04/0f + cleanup
                bc = combat.handle_end_lock_skill(cid)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x08\x1c':
                bc, priv_self = combat.handle_change_profession_level(cid)
                return self._broadcast_battle(room, bc, {cid: priv_self}, exclude=cid)
            if key in (b'\x08\x24', b'\x0e\x77'):
                bc, priv = combat.handle_suicide(cid, allow_during_invincible=(key == b'\x0e\x77'))
                out = self._broadcast_battle(room, bc, priv, exclude=cid)
                out.extend(self._process_recent_deaths(room, settings, exclude=cid))
                return out
            if key == b'\x08\x26':
                bc = combat.handle_tree_form(cid, True)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x08\x27':
                bc = combat.handle_tree_form(cid, False)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x08\x29':
                bc = combat.handle_shield(cid, True)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x08\x2a':
                bc = combat.handle_shield(cid, False)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            return []

    def acknowledge_scene(self, session):
        """Emit once per player after scene sync (battle OR cake rest room!)."""
        with self.lock:
            machine = session.postauth_machine
            if machine.scene_sync_acked:
                return []
            machine.scene_sync_acked = True
            cid = session.selected_character_id
            # Cake Rest Room (Map 301 rest_cake.osm): spawn Cake NPC 11021 + Masters + 04/77/78 AFTER client loads OSM!
            if self.rest_room.contains(cid):
                return self.rest_room.on_scene_ready(session, p2_service=self.p2, p3_service=self.p3)
            if machine.phase != PHASE.BATTLE or self.members.get(cid) is not session:
                return []
            room = self.registry.room_for_character(cid)
            settings = self.settings[room.room_id]
            current = settings.current
            if current is None or not current.started_ms or cid not in current.loaded:
                return []
            if self.full_p5_world and current.world is not None:
                return current.world.initial_scene_frames(cid, settings.camps.get(cid, 1), int(time.time()))
            if not self.maya_trial:
                return []
            return preview_frames(room.map_id, room.game_mode)

    def _trigger_settlement(self, room, settings, win_camp: int, now: float | None = None, *, exclude: int | None = None) -> list[bytes]:
        t = time.monotonic() if now is None else now
        world = settings.current.world if settings.current else None
        if world is None:
            return []
        bc, priv = self.settlement.settle_match(
            world, win_camp, self.members, self.level_store, self.wallet_store, self.p2,
        )
        if self.b2 is not None and settings.current is not None:
            elapsed = max(1.0, (time.time_ns() // 1_000_000 - settings.current.started_ms) / 1000.0)
            for cid, cstate in world.combat.combatants.items():
                won = (win_camp == cstate.camp)
                tf = self.b2.evaluate_warrior_target(cid, room.game_mode, elapsed, won)
                if tf is not None:
                    priv.setdefault(cid, []).append(tf)
        world.return_prepare_at = t + 12.0
        if self.on_match_settled is not None:
            try:
                self.on_match_settled(room, world, win_camp)
            except Exception:
                pass
        return self._broadcast_battle(room, bc, priv, exclude=exclude)

    def complete_settlement_return(self, room_id: int) -> None:
        """Immediately finalize box window (0e/3e) and return room cleanly to PREPARE_ROOM."""
        with self.lock:
            room = next((r for r in self.registry.list_rooms() if r.room_id == room_id), None)
            settings = self.settings.get(room_id)
            if room is None or settings is None or settings.current is None:
                return
            self._broadcast_battle(room, [struct.pack('<BBI', 14, 0x3E, int(time.time()))], {})
            self._return(room, settings)

    def handle_world(self, session, payload: bytes) -> list[bytes]:
        """Dispatch 3.19 P5 world interaction opcodes (carry/putdown/throw/tower/portal/box/cake/room options)."""
        with self.lock:
            cid = session.selected_character_id
            key = payload[:2]
            # Cake Rest Room (0e/47 enter, 0e/66 change rest room, 0e/6d friend rest room, 04/72 construct cake, 04/74 end)
            if key in (b'\x0e\x47', b'\x0e\x66', b'\x0e\x6d'):
                req_ch: int | None = None
                cycle = False
                if key == b'\x0e\x66' and len(payload) == 6:
                    rid_val, = struct.unpack_from('<I', payload, 2)
                    req_ch = rid_val if rid_val > 0 else None
                    cycle = (rid_val == 0)
                elif key == b'\x0e\x6d' and len(payload) == 6:
                    target_val, = struct.unpack_from('<I', payload, 2)
                    fch = self.rest_room.channel_of(target_val)
                    req_ch = fch.room_id if fch is not None else (target_val if target_val > 0 else None)
                self.leave(session)
                session.postauth_machine.phase = PHASE.SQUARE
                session.postauth_machine.scene_sync_acked = False
                return self.rest_room.enter(
                    session,
                    self._live_level(session),
                    channel_id=req_ch,
                    cycle_if_zero=cycle,
                    p2_service=self.p2,
                    p3_service=self.p3,
                )
            if key == b'\x0e\x0f' and len(payload) == 7:  # C2S_RequestSpecificRoomUserCommand -> filtered 0e/04
                pk_mode, req_map, _state, _maxp = struct.unpack_from('<BHBB', payload, 2)
                return [self.listing_filtered(pk_mode=pk_mode, map_id=req_map)]
            if key == b'\x0e\x71' and len(payload) == 6:  # C2S_RequestBroadcastMonsterMissionCooperation
                req_map, = struct.unpack_from('<I', payload, 2)
                role = session.postauth_machine.character
                cname = role.char_name if role else f'Hero_{cid}'
                tip = encode_system_message(f'{cname} 正在招募队友挑战副本 (地图 #{req_map})！')
                for peer in tuple(self.lobby):
                    if peer is not session:
                        peer.pending_frames.append(tip)
                return [tip]
            if key == b'\x0e\x73' and len(payload) == 3:  # C2S_RequestFastSelectMonsterRoomUserCommand
                # Allow Expedition quick-join directly from Square (client opens Expedition UI from Square NPC)
                if session not in self.lobby and cid not in self.members:
                    self.rest_room.leave(cid)
                    self.lobby.add(session)
                    session.postauth_machine.phase = PHASE.HALL
                pk_mode = payload[2] or 16
                for r in self.registry.list_rooms():
                    st = self.settings.get(r.room_id)
                    if st is not None and st.current is None and len(r.players) < r.capacity and r.game_mode == pk_mode:
                        return self.handle(session, struct.pack('<BBIB', 14, 2, r.room_id, 0))
                # Pick first valid GameMap matching pk_mode and read its exact native limits from GameMap.tbl32
                cand_mid = next((mid for mid, row in self.catalog.maps.items() if int(row.get('ModeType', 0)) == pk_mode), 2003)
                cand_row = self.catalog.maps.get(cand_mid, {})
                cand_mode = int(cand_row.get('ModeType', pk_mode))
                cand_secs = int(str(cand_row.get('timeLimitList') or '1200').split(';')[0] or 1200)
                cand_cap = int(str(cand_row.get('userNumMaxLimitList') or '5').split(';')[0] or 5)
                cand_diff = int(cand_row.get('difficulty') or 0)
                opts = MAP.pack(cand_mid, cand_secs, cand_cap, cand_mode, 0, 0, cand_diff)
                rand_name = self.catalog.pick_random_room_name().encode('utf-8')[:31]
                return self.handle(session, struct.pack('<BBB32s32s', 14, 0, 2, rand_name, b'') + opts)
            if key == b'\x04\x72' and len(payload) == 6:
                cake_npc_id, = struct.unpack_from('<I', payload, 2)
                return self.rest_room.start_construct_cake(
                    cid, cake_npc_id, scene_ready=bool(session.postauth_machine.scene_sync_acked)
                )
            if key == b'\x04\x74':
                return self.rest_room.end_construct_cake(cid)

            if self.members.get(cid) is not session:
                return []
            room = self.registry.room_for_character(cid)
            settings = self.settings.get(room.room_id) if room else None
            if settings is None:
                return []

            # Prepare-room option tuning (0e/13 maxPlayers, 0e/15 campLife, 0e/1c timeLimit, 0e/4f boutTimes), 0e/1e item setup & 0e/43 download progress
            if key == b'\x0e\x1e':  # C2S_RequestSetItemCommand in prepare room
                return [struct.pack('<BBI', 14, 0x1F, cid)]
            if key == b'\x0e\x43' and len(payload) == 3:  # C2S_SyncDownloadProgessCommand (lua_callbacks_GamePro_PrepareRoom.cpp:1449-1477) -> 0e/44
                pct = min(100, payload[2])
                notice = struct.pack('<BBIB', 14, 0x44, cid, pct)
                for peer in room.players:
                    if peer.char_id != cid and peer.char_id in self.members:
                        self.members[peer.char_id].pending_frames.append(notice)
                return [notice]
            if settings.current is None and cid == room.host_char_id and session.postauth_machine.phase == PHASE.PREPARE_ROOM:
                mid, secs, cap, mode, bouts, lives, diff = MAP.unpack(settings.raw)
                changed = False
                if key == b'\x0e\x13' and len(payload) == 3:
                    cap = max(2, min(24, payload[2]))
                    changed = True
                elif key == b'\x0e\x15' and len(payload) == 4:
                    lives, = struct.unpack_from('<H', payload, 2)
                    changed = True
                elif key == b'\x0e\x1c' and len(payload) == 6:
                    secs, = struct.unpack_from('<I', payload, 2)
                    changed = True
                elif key == b'\x0e\x4f' and len(payload) == 3:
                    bouts = max(1, payload[2])
                    changed = True
                if changed:
                    settings.raw = MAP.pack(mid, secs, cap, mode, bouts, lives, diff)
                    notice = b'\x0e\x12' + settings.raw
                    for peer in room.players:
                        if peer.char_id != cid:
                            self.members[peer.char_id].pending_frames.append(notice)
                    self.refresh()
                    return [notice]
                return []

            if key == b'\x0e\x3f':  # C2S_CancelLoadRoomCommand -> safely return to prepare room
                if settings.current is not None and session.postauth_machine.phase in (PHASE.BATTLE_LOADING, PHASE.BATTLE):
                    self._return(room, settings)
                return []
            if session.postauth_machine.phase != PHASE.BATTLE or settings.current is None or settings.current.world is None:
                return []
            world = settings.current.world
            if key == b'\x04\x85':  # C2S_RequestStartChallengeCommand (ArsenalBattleManager.cpp:364-384)
                bc = world.handle_start_challenge(cid)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x04\x51' and len(payload) == 54:  # C2S_RequestSceneItemPosCommand (SceneObject.cpp:4280-4295) -> 04/23
                item_id, px, pz = struct.unpack_from('<Iff', payload, 2)
                bc = world.handle_scene_item_pos(item_id, px, pz, raw_payload=payload)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x04\x50' and len(payload) == 54:  # C2S_RequestNpcPosCommand (SceneObject.cpp:4263-4277) -> 04/22
                npc_id, px, pz = struct.unpack_from('<Iff', payload, 2)
                bc = world.handle_npc_pos(npc_id, px, pz, raw_payload=payload)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x04\x64' and len(payload) == 11:  # C2S_RequestObjTriggerNpcCommand
                obj_id, obj_type, npc_id = struct.unpack_from('<IBI', payload, 2)
                bc = world.handle_trigger_npc(cid, obj_id, obj_type, npc_id, settings.current.positions)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x04\xab' and len(payload) == 23:  # C2S_EndFlyObjProxyCommand
                op_id, cx, cy, cz, ctype, cid_hit = struct.unpack_from('<IfffBI', payload, 2)
                bc, priv = world.handle_end_fly_obj(cid, op_id, cx, cy, cz, ctype, cid_hit, settings.current.positions)
                return self._broadcast_battle(room, bc, priv, exclude=cid)
            if key == b'\x04\x10' and len(payload) == 7:
                tid, ttype = struct.unpack_from('<IB', payload, 2)
                bc, priv_self = world.handle_carry_request(cid, tid, ttype)
                return self._broadcast_battle(room, bc, {cid: priv_self} if priv_self else {}, exclude=cid)
            if key == b'\x04\x11' and len(payload) == 22:
                bc = world.handle_throw_start(cid, payload)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x04\x13' and len(payload) == 20:
                bc, won = world.handle_throw_end(cid, payload, actor_pos=settings.current.positions.get(cid))
                out = self._broadcast_battle(room, bc, {}, exclude=cid)
                if won:
                    out.extend(self._trigger_settlement(room, settings, world.win_camp, exclude=cid))
                return out
            if key == b'\x04\x3d' and len(payload) == 10:
                dx, dz = struct.unpack_from('<ff', payload, 2)
                bc = [struct.pack('<BBIff', 4, 0x3F, cid, dx, dz)]
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key == b'\x04\x3e' and len(payload) == 19:
                _otype, _oid, dx, dz, dest_npc = struct.unpack_from('<BIffI', payload, 2)
                bc, won = world.handle_putdown_end(
                    cid, dx, dz, dest_npc, actor_pos=settings.current.positions.get(cid)
                )
                out = self._broadcast_battle(room, bc, {}, exclude=cid)
                if won:
                    out.extend(self._trigger_settlement(room, settings, world.win_camp, exclude=cid))
                return out
            if key == b'\x04\x1d' and len(payload) == 6:
                nid, = struct.unpack_from('<I', payload, 2)
                bc = world.handle_into_tower(cid, nid, settings.current.positions)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            if key in (b'\x04\x2b', b'\x04\x41') and len(payload) == 6:
                nid, = struct.unpack_from('<I', payload, 2)
                if world.finished:
                    bc = self.settlement.open_war_end_box(world, cid, self.p2)
                    return self._broadcast_battle(room, bc, {}, exclude=cid)
                bc = world.handle_into_tower(cid, nid, settings.current.positions)
                return self._broadcast_battle(room, bc, {}, exclude=cid)
            return []

    def handle_editor_chat(self, session, text: str) -> str:
        """Execute admin `/ed` live map editor command and broadcast live NPC updates to battle room."""
        text = str(text or "").replace("\x00", "").strip()
        with self.lock:
            cid = session.selected_character_id
            account = getattr(session, 'authenticated_account', None)
            room = self.registry.room_for_character(cid) if cid in self.members else None
            settings = self.settings.get(room.room_id) if room else None
            world = settings.current.world if (settings and settings.current) else None
            pos = settings.current.positions.get(cid) if (settings and settings.current) else None
            reply, bc = self.map_editor.handle_command(account, cid, text, world, pos)
            parts = text.strip().split()
            sub_tok = parts[1].lower() if len(parts) >= 2 else ""
            room_notice: str | None = None
            if (
                settings is not None
                and settings.current is not None
                and world is not None
                and not getattr(world, "finished", False)
                and sub_tok in ("extend", "延时", "加时")
                and self.map_editor.is_admin(account)
            ):
                now_m = time.monotonic()
                base_dl = max(settings.current.deadline, now_m)
                new_dl = min(now_m + 14400.0, base_dl + 3600.0)
                added_min = max(0, int(round((new_dl - base_dl) / 60.0)))
                settings.current.deadline = new_dl
                rem_min = max(1, int(round((new_dl - now_m) / 60.0)))
                if added_min > 0:
                    reply = f"[地图编辑器] 本房编辑时间已延长 +{added_min} 分钟（当前剩余 {rem_min} 分钟，上限 240 分钟）。"
                    room_notice = f"延长了本房编辑时间 +{added_min} 分钟（剩余 {rem_min} 分钟）"
                else:
                    reply = f"[地图编辑器] 本房编辑时间已达上限（当前剩余 {rem_min} 分钟）。"
            elif (
                settings is not None
                and settings.current is not None
                and world is not None
                and sub_tok in ("tp", "找", "集合")
                and self.map_editor.is_admin(account)
                and room is not None
            ):
                target_query = parts[2].strip().casefold() if len(parts) >= 3 else ""
                others = [p for p in room.players if p.char_id != cid and p.char_id in settings.current.positions]
                target_p = None
                if target_query:
                    for p in others:
                        if target_query in p.char_name.casefold():
                            target_p = p
                            break
                elif others:
                    target_p = others[0]
                if target_p is None:
                    reply = "[地图编辑器] 当前房间没有可传送的队友（或未找到该角色名）。"
                else:
                    tx, ty, tz = settings.current.positions[target_p.char_id]
                    nx = max(-495.0, min(495.0, tx + 2.0))
                    ny = world._resolve_server_y(nx, tz, ty)
                    settings.current.positions[cid] = (nx, ny, tz)
                    bc = [
                        struct.pack("<BBIfff", 4, 0x28, cid, 8.0, nx, tz),
                        world.encode_fresh_user_pos(cid, nx, tz),
                    ]
                    reply = f"[地图编辑器] 已传送到队友 {target_p.char_name} 身边 ({nx:.1f}, {tz:.1f})。"
            if room is not None:
                if bc:
                    self._broadcast_battle(room, bc, {})
                # Broadcast real-time co-building feed to OTHER teammates in the same room
                if room_notice is None and (
                    bc or sub_tok in ("savecollab", "提交", "共享保存", "提交共享", "peace", "和平", "和平模式", "publish", "发布")
                ) and not any(tok in reply for tok in ("失败", "权限不足", "无效", "越界", "参数", "拒绝", "被拒", "冲突")):
                    room_notice = reply.replace("[地图编辑器] ", "", 1)
                if room_notice and len(room.players) > 1:
                    role = getattr(session.postauth_machine, "character", None)
                    actor_name = getattr(role, "name", None) or str(account or cid)
                    peer_frame = encode_system_message(f"[共建] {actor_name}: {room_notice}")
                    priv_peers = {p.char_id: [peer_frame] for p in room.players if p.char_id != cid}
                    if priv_peers:
                        self._broadcast_battle(room, [], priv_peers)
            return reply

    def active_room_for_account(self, account: str) -> dict[str, Any] | None:
        """Return the room/map snapshot that `account` is currently inside (PREPARE_ROOM or BATTLE), for Web Editor auto-follow."""
        acct_cf = str(account or "").casefold()
        if not acct_cf:
            return None
        with self.lock:
            for room in self.registry.list_rooms():
                has_member = any(
                    getattr(self.members.get(p.char_id), "authenticated_account", "").casefold() == acct_cf
                    for p in room.players
                )
                if not has_member:
                    continue
                st = self.settings.get(room.room_id)
                in_battle = bool(
                    st is not None
                    and st.current is not None
                    and st.current.world is not None
                    and not getattr(st.current.world, "finished", False)
                )
                return {
                    "room_id": room.room_id,
                    "room_name": room.room_name,
                    "map_id": room.map_id,
                    "in_battle": in_battle,
                    "phase": "BATTLE" if in_battle else "PREPARE_ROOM",
                    "players": len(room.players),
                }
            return None

    def live_players_on_map(self, map_id: int) -> list[dict[str, Any]]:
        """Read-only snapshot of live character positions in active battle rooms running `map_id` (for Web Editor overlay)."""
        import math as _math
        with self.lock:
            out: list[dict[str, Any]] = []
            for room in self.registry.list_rooms():
                if room.map_id != map_id:
                    continue
                st = self.settings.get(room.room_id)
                if st is None or st.current is None or st.current.world is None:
                    continue
                for p in room.players:
                    pos = st.current.positions.get(p.char_id)
                    if pos is None:
                        continue
                    yb = int(st.current.yaw_bytes.get(p.char_id, 0)) & 0xFF
                    rad = (yb / 256.0) * _math.tau
                    sess = self.members.get(p.char_id)
                    acct = getattr(sess, "authenticated_account", "") if sess is not None else ""
                    out.append({
                        "room_id": room.room_id,
                        "char_id": p.char_id,
                        "account": acct,
                        "name": p.char_name,
                        "camp": int(st.camps.get(p.char_id, 0)),
                        "x": round(float(pos[0]), 2),
                        "y": round(float(pos[1]), 2),
                        "z": round(float(pos[2]), 2),
                        "yaw_deg": round(_math.degrees(rad), 1),
                        "fx": round(_math.sin(rad), 3),
                        "fz": round(_math.cos(rad), 3),
                    })
            return out

    def account_player_pose(self, account: str, map_id: int) -> dict[str, Any] | None:
        """Return the live 3D pose & room editor flags of `account` if inside an active battle on `map_id`."""
        import math as _math
        acct_cf = str(account or "").casefold()
        if not acct_cf:
            return None
        with self.lock:
            for room in self.registry.list_rooms():
                if room.map_id != map_id:
                    continue
                st = self.settings.get(room.room_id)
                if st is None or st.current is None or st.current.world is None:
                    continue
                world = st.current.world
                if getattr(world, "finished", False):
                    continue
                for p in room.players:
                    sess = self.members.get(p.char_id)
                    if sess is None or getattr(sess, "authenticated_account", "").casefold() != acct_cf:
                        continue
                    pos = st.current.positions.get(p.char_id) or (0.0, 10.0, 0.0)
                    yb = int(st.current.yaw_bytes.get(p.char_id, 0)) & 0xFF
                    rad = (yb / 256.0) * _math.tau
                    return {
                        "room_id": room.room_id,
                        "char_id": p.char_id,
                        "name": p.char_name,
                        "camp": int(st.camps.get(p.char_id, 0)),
                        "x": round(float(pos[0]), 2),
                        "y": round(float(pos[1]), 2),
                        "z": round(float(pos[2]), 2),
                        "yaw_deg": round(_math.degrees(rad), 1),
                        "fx": round(_math.sin(rad), 3),
                        "fz": round(_math.cos(rad), 3),
                        "peace_mode": bool(getattr(world, "editor_peace_mode", False)),
                    }
            return None

    def teleport_account_in_room(self, account: str, map_id: int, x: float, z: float) -> tuple[bool, str]:
        """Teleport `account`'s live character inside their active battle room on `map_id`."""
        acct_cf = str(account or "").casefold()
        with self.lock:
            for room in self.registry.list_rooms():
                if room.map_id != map_id:
                    continue
                st = self.settings.get(room.room_id)
                if st is None or st.current is None or st.current.world is None:
                    continue
                world = st.current.world
                if getattr(world, "finished", False):
                    continue
                for p in room.players:
                    sess = self.members.get(p.char_id)
                    if sess is None or getattr(sess, "authenticated_account", "").casefold() != acct_cf:
                        continue
                    cur = st.current.positions.get(p.char_id, (0.0, 10.0, 0.0))
                    ny = self.map_editor._snap_y(world, x, z, float(cur[1]))
                    st.current.positions[p.char_id] = (float(x), float(ny), float(z))
                    frames = [
                        struct.pack("<BBIfff", 4, 0x28, p.char_id, 8.0, float(x), float(z)),
                        world.encode_fresh_user_pos(p.char_id, float(x), float(z)),
                    ]
                    self._broadcast_battle(room, frames, {})
                    return True, f"已传送到 ({x:.1f}, {z:.1f})"
        return False, "你当前不在该地图的战局中，请先进入战局后再传送。"

    def toggle_peace_for_account(self, account: str, map_id: int, enabled: bool | None = None) -> tuple[bool, str, bool]:
        """Toggle Peace Mode for `account`'s active battle room on `map_id`."""
        acct_cf = str(account or "").casefold()
        with self.lock:
            for room in self.registry.list_rooms():
                if room.map_id != map_id:
                    continue
                st = self.settings.get(room.room_id)
                if st is None or st.current is None or st.current.world is None:
                    continue
                world = st.current.world
                if getattr(world, "finished", False):
                    continue
                has_member = any(
                    getattr(self.members.get(p.char_id), "authenticated_account", "").casefold() == acct_cf
                    for p in room.players
                )
                if not has_member:
                    continue
                nxt = (not bool(getattr(world, "editor_peace_mode", False))) if enabled is None else bool(enabled)
                if hasattr(world, "editor_set_peace_mode"):
                    world.editor_set_peace_mode(nxt)
                if st.current.combat is not None:
                    st.current.combat.peace_mode = nxt
                msg = f"[共建] {account} 已{'开启' if nxt else '关闭'}全房和平模式"
                self._broadcast_battle(room, [encode_system_message(msg)], {})
                return True, f"和平模式已{'开启' if nxt else '关闭'}", nxt
        return False, "你当前不在该地图的战局中。", False

    def extend_timer_for_account(self, account: str, map_id: int) -> tuple[bool, str]:
        """Extend battle timer by +60 min (capped at 240 min remaining) for `account`'s active room."""
        acct_cf = str(account or "").casefold()
        with self.lock:
            for room in self.registry.list_rooms():
                if room.map_id != map_id:
                    continue
                st = self.settings.get(room.room_id)
                if st is None or st.current is None or st.current.world is None:
                    continue
                world = st.current.world
                if getattr(world, "finished", False):
                    continue
                has_member = any(
                    getattr(self.members.get(p.char_id), "authenticated_account", "").casefold() == acct_cf
                    for p in room.players
                )
                if not has_member:
                    continue
                now = time.monotonic()
                rem_before = max(0.0, float(st.current.deadline) - now)
                new_rem = min(240.0 * 60.0, rem_before + 3600.0)
                st.current.deadline = now + new_rem
                rem_min = int(round(new_rem / 60.0))
                self._broadcast_battle(
                    room,
                    [encode_system_message(f"[共建] {account} 延长了本房编辑时间（剩余约 {rem_min} 分钟）")],
                    {},
                )
                return True, f"已延长本房时间（当前剩余约 {rem_min} 分钟）"
        return False, "你当前不在该地图的战局中。"

    def sync_collab_to_account_room(
        self,
        account: str,
        map_id: int,
        validated_entities: list[dict[str, Any]],
        *,
        collab_revision: int = 0,
    ) -> int:
        """Push a validated layout from the Web Editor strictly into active battle rooms on `map_id` where `account` is a member."""
        acct_cf = str(account or "").casefold()
        synced_rooms = 0
        with self.lock:
            for room in self.registry.list_rooms():
                if room.map_id != map_id:
                    continue
                st = self.settings.get(room.room_id)
                if st is None or st.current is None or st.current.world is None:
                    continue
                has_member = any(
                    getattr(self.members.get(p.char_id), "authenticated_account", "").casefold() == acct_cf
                    for p in room.players
                )
                if not has_member:
                    continue
                world = st.current.world
                if getattr(world, "finished", False):
                    continue
                frames = world.editor_restore_snapshot(validated_entities)
                world.collab_revision = int(collab_revision)
                world._editor_mutation_seq = int(getattr(world, "_editor_mutation_seq", 0)) + 1
                self.map_editor._clear_room_undo(world, keep_account=None)
                notice = encode_system_message(f"[共建] {account} 从网页编辑器同步了最新建筑布局（当前实体={len(world.npcs)}）")
                self._broadcast_battle(room, [*frames, notice], {})
                synced_rooms += 1
        return synced_rooms

    def _move(self, session, room, settings, payload):
        machine = session.postauth_machine
        if machine.phase not in (PHASE.PREPARE_ROOM,PHASE.BATTLE) or not machine.scene_sync_acked:
            return []
        cid = session.selected_character_id
        start, dest, stamp, frame = scene319.movement(payload,cid)
        turn = payload[:2] == scene319.TURN
        if machine.phase == PHASE.BATTLE and not turn:
            chk = dest if dest is not None else start
            if abs(chk[0]) > 600.0 or abs(chk[2]) > 600.0:
                cur = settings.current.positions.get(cid, (0.0, 10.0, 0.0))
                return [BattleWorld319.encode_move_fail(cur[0], cur[2])]
        if machine.phase == PHASE.BATTLE:
            if turn:
                settings.current.yaw_bytes[cid] = payload[2]
            else:
                settings.current.positions[cid] = start
                if payload[:2] in (b'\x04\x03', b'\x04\x2c'):
                    settings.current.yaw_bytes[cid] = payload[-10]
        end_jump = (
            [BattleWorld319.encode_end_user_jump(cid, start[0], start[2], stamp)]
            if (machine.phase == PHASE.BATTLE and payload[:2] == b'\x04\x08' and self.full_p5_world)
            else []
        )
        for player in room.players:
            peer = self.members.get(player.char_id)
            if (peer is not None and peer is not session and peer.postauth_machine.phase == machine.phase
                    and peer.postauth_machine.scene_sync_acked):
                peer.pending_frames.append(frame)
                if end_jump:
                    peer.pending_frames.extend(end_jump)
        if machine.phase == PHASE.BATTLE and not turn and settings.current and settings.current.combat is not None:
            extra_frames = []
            c_obj = settings.current.combat.combatants.get(cid)
            if c_obj is not None and c_obj.resting:
                extra_frames.extend(settings.current.combat.handle_rest(cid, False))
            water_frames = settings.current.combat.check_water_hazard(cid, start[0], start[1], start[2])
            if water_frames:
                extra_frames.extend(water_frames)
            if extra_frames:
                self._broadcast_battle(room, extra_frames, {}, exclude=cid)
                return [frame, *end_jump, *extra_frames]
        return [] if turn else [frame, *end_jump]

    def _set_map(self, session, room, settings, payload):
        """Handle C2S 0e/11 (17B C2S_RequestSetMapCommand) -> broadcast S2C 0e/12 (17B S2C_NotifySetMapCommand)."""
        cid = session.selected_character_id
        if (cid != room.host_char_id or settings.current is not None or len(payload) != 17
                or session.postauth_machine.phase != PHASE.PREPARE_ROOM):
            return []
        raw = payload[2:]
        prev_mode = room.game_mode
        try:
            live_lv = self._live_level(session)
            settings.levels[cid] = live_lv
            options = self.catalog.validate_map(raw, live_lv, allow_extended=self.full_p5_world)
            updated = self.registry.configure(
                cid,
                map_id=options['map_id'],
                capacity=options['capacity'],
                game_mode=options['game_mode'],
            )
        except (ValueError, RoomStateError, struct.error) as exc:
            session._log(logging.INFO, 'set_map_319_rejected', raw_hex=raw.hex(), reason=str(exc))
            return []
        settings.raw = raw
        notices = [b'\x0e\x12' + raw]
        # Clear non-host ready flags when map/mode changes so guests re-confirm on the new map.
        # In Expedition co-op (15, 16) unify all players to camp 1; when switching FROM co-op back to PvP,
        # rebalance players evenly across Blue(1)/Red(2) so PvP never stays all-Blue.
        was_coop_pve = prev_mode in (15, 16)
        is_coop_pve = updated.game_mode in (15, 16)
        if was_coop_pve and not is_coop_pve:
            for idx, player in enumerate(updated.players):
                new_camp = 1 if (idx % 2 == 0) else 2
                if settings.camps.get(player.char_id) != new_camp:
                    settings.camps[player.char_id] = new_camp
                    notices.append(struct.pack('<BBIB', 14, 0x28, player.char_id, new_camp))
        counts = Counter(c for c in settings.camps.values() if c in (1, 2))
        for player in updated.players:
            if is_coop_pve:
                if settings.camps.get(player.char_id) != 1:
                    settings.camps[player.char_id] = 1
                    notices.append(struct.pack('<BBIB', 14, 0x28, player.char_id, 1))
            elif settings.camps.get(player.char_id) not in (1, 2):
                new_camp = 1 if counts[1] <= counts[2] else 2
                settings.camps[player.char_id] = new_camp
                counts[new_camp] += 1
                notices.append(struct.pack('<BBIB', 14, 0x28, player.char_id, new_camp))
            if player.char_id != cid and player.ready:
                updated = self.registry.set_ready(player.char_id, False)
                notices.append(struct.pack('<BBI', 14, 33, player.char_id))
        for peer in updated.players:
            if peer.char_id != cid:
                self.members[peer.char_id].pending_frames.extend(notices)
        self.refresh()
        return notices

    def _set_camp(self, session, room, settings, payload):
        """Handle C2S 0e/27 (3B C2S_RequestSetCampCommand) -> broadcast S2C 0e/28 (7B S2C_NotifySetCampCommand)."""
        cid = session.selected_character_id
        if (settings.current is not None or len(payload) != 3
                or session.postauth_machine.phase != PHASE.PREPARE_ROOM):
            return []
        if room.game_mode in (15, 16):
            return []
        camp = payload[2]
        if camp not in (1, 2):
            return []
        if settings.camps.get(cid) == camp:
            return []
        settings.camps[cid] = camp
        notices = [struct.pack('<BBIB', 14, 0x28, cid, camp)]
        if any(p.char_id == cid and p.ready for p in room.players):
            self.registry.set_ready(cid, False)
            notices.append(struct.pack('<BBI', 14, 33, cid))
        for peer in room.players:
            if peer.char_id != cid:
                self.members[peer.char_id].pending_frames.extend(notices)
        return notices

    def _kick(self, session, room, settings, payload):
        """Handle C2S 0e/26 (6B C2S_RequestKickUserCommand): host removes target and returns them to Hall."""
        cid = session.selected_character_id
        if (cid != room.host_char_id or settings.current is not None or len(payload) != 6
                or session.postauth_machine.phase != PHASE.PREPARE_ROOM):
            return []
        target_id, = struct.unpack_from('<I', payload, 2)
        if target_id == cid or target_id not in self.members:
            return []
        if not any(p.char_id == target_id for p in room.players):
            return []
        target_session = self.members[target_id]
        # Remove from room (broadcasts 0e/2e to remaining members including host) and return kicked player to Hall.
        self.leave(target_session)
        target_session.pending_frames.extend(self.hall(target_session))
        return []

    def handle(self, session, payload):
        with self.lock:
            cid = session.selected_character_id
            if self.members.get(cid) is session:
                room = self.registry.room_for_character(cid)
                settings = self.settings[room.room_id]
                if payload[:2] in scene319.MOVES:
                    return self._move(session,room,settings,payload)
                if payload == b'\x0e\x17':
                    return self._start(session,room,settings)
                if settings.current:
                    if session.postauth_machine.phase != PHASE.BATTLE_LOADING:
                        return []
                    if payload == b'\x0e\x19' and cid == room.host_char_id:
                        self._return(room,settings)
                    elif payload[:2] == b'\x0e\x37' and len(payload) == 4:
                        if BattleMapLoadedAck.decode(payload).map_id == room.map_id:
                            settings.current.loaded.add(cid)
                            if settings.current.started_ms:
                                self._finish_reconnect_loading(session, room, settings)
                            else:
                                self._finish_loading(room, settings)
                    return []
                if payload[:2] == b'\x0e\x11':
                    return self._set_map(session, room, settings, payload)
                if payload[:2] == b'\x0e\x27':
                    return self._set_camp(session, room, settings, payload)
                if payload[:2] == b'\x0e\x26':
                    return self._kick(session, room, settings, payload)
                if payload not in (b'\x0e\x1b', b'\x0e\x20'):
                    return []
                ready = payload[1] == 27
                if any(p.char_id == cid and p.ready == ready for p in room.players):
                    return []
                updated = self.registry.set_ready(cid, ready)
                notice = struct.pack('<BBI', 14, 31 if ready else 33, cid)
                for peer in updated.players:
                    if peer.char_id != cid:
                        self.members[peer.char_id].pending_frames.append(notice)
                return [notice]
            # Allow creating/joining a room directly from Square (e.g., Expedition UI opened from Square airship NPC)
            if (session not in self.lobby and cid not in self.members
                    and payload[:2] in (b'\x0e\x00', b'\x0e\x02')
                    and session.postauth_machine.phase == PHASE.SQUARE):
                self.rest_room.leave(cid)
                self.lobby.add(session)
                session.postauth_machine.phase = PHASE.HALL
            if session not in self.lobby or cid in self.members:
                return []
            role = session.postauth_machine.character
            live_lv = self._live_level(session)
            player = RoomParticipant(cid, role.char_name, role.sex)
            if payload[:2] == b'\x0e\x00':
                try:
                    _, _, channel, name, password, raw = CREATE.unpack(payload)
                    valid_channels = (1, 2, 3, 4, 5) if self.full_p5_world else (CHANNEL,)
                    if channel not in valid_channels or b'\0' not in name or b'\0' not in password:
                        raise ValueError('invalid header')
                    name = name.split(b'\0', 1)[0].decode('utf8').strip()
                    if not name:
                        name = self.catalog.pick_random_room_name()
                    self.catalog.validate_name(name)
                    options = self.catalog.validate_map(raw, live_lv, allow_extended=self.full_p5_world)
                    room = self.registry.create_room(player, name, **options)
                except (ValueError, struct.error):
                    return [post.CreateRoomErrorResponse(1).encode()]
                self.settings[room.room_id] = Settings(raw, password.split(b'\0', 1)[0], {}, {})
                return self._enter(session, room, self.settings[room.room_id])
            if payload[:2] == b'\x0e\x02':
                request = post.EnterRoomRequest.decode(payload)
                rid = request.room_id
                settings = self.settings.get(rid)
                def reject(code):
                    return [post.EnterRoomErrorResponse(rid, code).encode()]
                if not settings:
                    return reject(1)
                if settings.current:
                    return reject(5)
                if settings.password and not secrets.compare_digest(settings.password, request.password):
                    return reject(4 if request.password else 3)
                try:
                    self.catalog.validate_map(settings.raw, live_lv, allow_extended=self.full_p5_world)
                    room = self.registry.join_room(rid, player)
                except RoomFullError:
                    return reject(2)
                except (RoomStateError, ValueError):
                    return reject(1)
                return self._enter(session, room, settings)
            return []
