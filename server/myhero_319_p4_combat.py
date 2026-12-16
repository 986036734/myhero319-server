"""3.19 P4 Subsystem: Authoritative Battle Combat, Profession Skills/Buffs, Shield/Tree/Bomb/Burn/Drain & Battle Reconnect.

Evidence & policy boundaries:
- Wire formats for 08/01 (18B+ with userPosY), 08/02 (20B+), 08/03, 08/05, 08/09, 08/0c, 08/12 (18B),
  08/16->08/17, 08/18->08/19, 08/1c, 08/24, 08/26..27, 08/29..2c, 07/02 (14B), 04/15 (8B), 04/4d (15B),
  0e/39, 0e/3a, 0e/77, 02/14 are [原版已验证] directly from `myhero_319_protocol_spec.json`.
- Skill IDs (`2` hammer stun `346`, `5/6/7` fire burn `303/305/306`, `23/25/39` dark priest drain `345+505`,
  `28/29` bomb throw) and Status IDs (`2` dead, `3` deep water, `345/505` drain, `346` farmer stun,
  `378/379/380` shield wall, `538` shield up) are [原版已验证] from 3.19 `SkillBase.tbl32`, `StatusBase.tbl32`,
  and `ProfessionLevel.tbl32`.
- Exact damage/shield-reduction multipliers, per-profession base HP/speed/attack tables, burn DOT tick
  damage, and 60s battle offline-protection window are [重构版自定] (original server combat formulas unavailable).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from pathlib import Path
import random
import struct
import time
from typing import Any

from server import myhero_postauth_codec as post
from server import myhero_319_scene as scene319
from server.myhero_319_catalog import TableCatalog319, default_catalog319
from server.myhero_319_map_geometry import MapGeometry319, default_map_geometry319
from server.myhero_319_world_index import WorldIndex319

PHASE = post.PostAuthPhase

ENTITY_USER = 1
ENTITY_NPC = 2

STATUS_DEAD = 2
STATUS_WATER = 3
STATUS_STUN_GENERIC = 6
STATUS_REVIVE_INVINCIBLE = 8
STATUS_REST = 11
STATUS_BURN_BASE = 303
STATUS_DRAIN_A = 345
STATUS_FARMER_STUN = 346
STATUS_SHIELD_WALL_1 = 378
STATUS_DRAIN_B = 505
STATUS_SHIELD_UP = 538
STATUS_ZOMBIE_RAGE = 540          # [原版已验证] StatusBase 540: 暴怒僵尸（无视伤害+加速）
STATUS_SUITE_REVIVE_BOOST = 3030  # [原版已验证] 美国队长/SWAT/铁头套装: 复活额外无敌+加速
STATUS_SUITE_REVIVE_HASTE = 3031  # [原版已验证] StatusBase.json:4736 复活移动加速表现
STATUS_SUITE_PORTAL_BUFF = 3040   # [原版已验证] 橄榄球员/洛克人套装: 传送机关随机增益
STATUS_SUITE_FAST_RESPAWN = 3050  # [原版已验证] 佣兵邪眼套装: 减少复活时间
STATUS_SUITE_WATER_IMMUNE = 3060  # [原版已验证] 喵里奥/艾斯套装: 忽略水域/熔岩影响
STATUS_TREE_FORM = 3080           # [原版已验证] 阿呆套装/StatusBase 3080: 站立变成大树


def encode_defencer_result(
    defencer_id: int,
    defencer_type: int,
    defend_by_shield: bool,
    hurt: int,
    attack_ret: int = 1,
) -> bytes:
    """[原版已验证] 12B DefencerResult (SkillManager.cpp:894-910, spec:13930-13971): <IB?IH."""
    return struct.pack(
        "<IB?IH",
        defencer_id & 0xFFFFFFFF,
        defencer_type & 0xFF,
        bool(defend_by_shield),
        max(0, int(hurt)) & 0xFFFFFFFF,
        attack_ret & 0xFFFF,
    )


def encode_attack_skill_down(
    attacker_id: int,
    attacker_type: int,
    skill_id: int,
    skill_lv: int,
    dest_x: float,
    dest_z: float,
    yaw_byte: int,
    def_results: list[bytes],
) -> bytes:
    """[原版已验证] (20 + 12*N)B 08/02 S2C_AttackSkillDownUserCommand."""
    return (
        struct.pack(
            "<BBIBHBffBB",
            8, 2,
            attacker_id & 0xFFFFFFFF,
            attacker_type & 0xFF,
            skill_id & 0xFFFF,
            skill_lv & 0xFF,
            float(dest_x),
            float(dest_z),
            yaw_byte & 0xFF,
            len(def_results) & 0xFF,
        )
        + b"".join(def_results)
    )

# [重构版自定] Base profession stat table (max_hp, base_atk, base_def, move_speed)
PROFESSION_STATS: dict[tuple[int, int], tuple[int, int, int, float]] = {
    (1, 1): (100, 15, 5, 1.15),   # 村民 (小木槌, 高移速)
    (2, 1): (120, 18, 8, 1.00),   # 建筑专家
    (2, 2): (120, 28, 7, 1.00),   # 爆破专家 (炸弹)
    (3, 1): (180, 24, 15, 0.95),  # 巨剑近卫 (盾墙)
    (3, 2): (170, 26, 13, 1.08),  # 长枪近卫 (冲锋)
    (4, 1): (110, 22, 6, 1.05),   # 弓箭手
    (4, 2): (110, 26, 6, 1.02),   # 火枪手
    (5, 1): (100, 25, 5, 1.00),   # 烈焰法师 (燃烧)
    (5, 2): (105, 22, 6, 1.00),   # 寒霜法师
    (6, 1): (125, 16, 8, 1.00),   # 光明祭司 (治疗)
    (6, 2): (120, 22, 7, 1.00),   # 黑暗祭司 (吸血 345+505)
    (51, 1): (260, 28, 10, 1.18),  # [原版ID=51] 僵尸1级
    (51, 2): (320, 32, 12, 1.20),  # [原版ID=51] 僵尸2级
    (51, 3): (380, 36, 14, 1.22),  # [原版ID=51] 僵尸3级
    (51, 4): (440, 40, 16, 1.24),  # [原版ID=51] 僵尸4级
    (51, 5): (520, 46, 18, 1.26),  # [原版ID=51] 僵尸5级 (暴怒)
    (101, 1): (160, 24, 10, 1.12), # [原版ID=101] 变身药水
}

SHIELD_DAMAGE_REDUCTION = 0.60  # [重构版自定] 60% damage reduction while shielding
OFFLINE_PROTECT_SECONDS = 60.0  # [重构版自定] 60s battle reconnect seat reservation
BURN_DOT_DAMAGE = 6             # [重构版自定] burn damage per 1s tick
WATER_DOT_DAMAGE = 4            # [重构版自定] deep water damage per 1s tick

FIRE_SKILLS = frozenset({5, 6, 7})
BOMB_SKILLS = frozenset({28, 29, 30, 31})
HEAL_SKILLS = frozenset({8, 9, 10, 38})
REPAIR_SKILLS = frozenset({15})
DRAIN_SKILLS = frozenset({23, 24, 25, 39})
# [原版已验证] MainPlayer.cpp:3788,3815,6358-6369 continuous lock/channel skills (Priest 0x26=38, 0x27=39, Drain 23..25)
LOCK_SKILLS = frozenset({23, 24, 25, 38, 39})


def _parse_status_list(raw: str) -> list[tuple[int, int]]:
    """Parse 3.19 SkillBase.statusList ('346-7000;...') -> [(status_id, prob_per_10000)]."""
    out: list[tuple[int, int]] = []
    for chunk in str(raw or "").split(";"):
        chunk = chunk.strip()
        if not chunk or "-" not in chunk:
            continue
        a, b = chunk.split("-", 1)
        if a.strip().isdigit() and b.strip().isdigit():
            out.append((int(a), int(b)))
    return out


class CombatCatalog319:
    """Read-only 3.19 SkillBase / SkillTarget / StatusBase / ProfessionLevel index."""

    def __init__(self, catalog: TableCatalog319 | None = None):
        cat = catalog or default_catalog319()
        self.skills: dict[int, dict[str, Any]] = {}
        for r in cat.tables["SkillBase"]["rows"]:
            sid = int(r["ID"])
            if sid not in self.skills:
                self.skills[sid] = r
        self.skill_targets: dict[int, dict[str, Any]] = {
            int(r["baseID"]): r for r in cat.tables["SkillTarget"]["rows"]
        }
        self.statuses: dict[int, dict[str, Any]] = {
            int(r["ID"]): r for r in cat.tables["StatusBase"]["rows"]
        }
        self.professions: dict[tuple[int, int], dict[str, Any]] = {
            (int(r["id"]), int(r["level"])): r for r in cat.tables["ProfessionLevel"]["rows"]
        }

    def skills_for_profession(self, prof_id: int, prof_level: int) -> list[int]:
        row = self.professions.get((prof_id, prof_level))
        if not row:
            return [2]
        ids = []
        for col in (
            "skillCommonNoLock", "skillLockUser", "skillChargeNoLock",
            "skillChargeLockBuilding", "skillRepairBuilding", "SpecialSkillID",
        ):
            val = int(row.get(col, 0) or 0)
            if val > 0 and val not in ids:
                ids.append(val)
        return ids or [2]

    def target_rule_for_skill(self, skill_id: int) -> dict[str, Any] | None:
        sk = self.skills.get(skill_id)
        if not sk:
            return None
        tid = int(sk.get("targetID") or sk.get("skillTargetID") or 0)
        return self.skill_targets.get(tid)


@dataclass
class Combatant319:
    char_id: int
    camp: int
    prof_id: int = 1
    prof_level: int = 1
    max_hp: int = 100
    cur_hp: int = 100
    attack: int = 15
    defence: int = 5
    base_move_speed: float = 1.15
    carry_speed_factor: float = 1.0
    move_speed: float = 1.15
    alive: bool = True
    shielding: bool = False
    tree_form: bool = False
    resting: bool = False
    in_water: bool = False
    water_immune: bool = False
    suite_buffs: set[int] = field(default_factory=set)
    equip_hp_by_prof: dict[int, int] = field(default_factory=dict)
    dead_until: float = 0.0
    offline_until: float = 0.0
    kills: int = 0
    deaths: int = 0
    score: int = 0
    # status_id -> (attacker_id, expire_mono, next_dot_mono)
    statuses: dict[int, tuple[int, float, float]] = field(default_factory=dict)
    # Continuous lock-skill state (MainPlayer.cpp:3788, 3815, 6353-6546 -> C2S 08/1b)
    active_lock_skill_id: int = 0
    lock_target_id: int = 0
    lock_target_type: int = 0
    skill_cooldowns: dict[int, float] = field(default_factory=dict)
    last_prof_switch_ts: float = 0.0

    def recompute_move_speed(self) -> float:
        """Recompute move_speed from base profession speed × timed statuses × carry slowdown (never compounds/leaks)."""
        haste = 1.25 if STATUS_SUITE_REVIVE_HASTE in self.statuses else 1.0
        self.move_speed = round(self.base_move_speed * haste * self.carry_speed_factor, 3)
        return self.move_speed

    def apply_profession(self, prof_id: int, prof_level: int, *, keep_ratio: bool = True) -> None:
        old_max = max(1, self.max_hp)
        ratio = self.cur_hp / old_max
        hp, atk, dfn, spd = PROFESSION_STATS.get((prof_id, prof_level), (100, 15, 5, 1.0))
        # Apply equipped EquipBase.tbl32 `addHPValue` when populated (global prof 0 + active profession bonus).
        # Note: in installed 3.19 EquipBase.json all 354 rows currently have empty addHPValue; kept for table fidelity.
        bonus_hp = int(self.equip_hp_by_prof.get(0, 0)) + int(self.equip_hp_by_prof.get(prof_id, 0))
        hp = hp + max(0, bonus_hp)
        # [原版已验证] StatusBase.json:4721-4856: 3030 grants timed post-revive invuln + 3031 haste (not permanent atk),
        # 3050 reduces respawn wait time (not permanent speed).
        self.prof_id = prof_id
        self.prof_level = prof_level
        self.max_hp = hp
        self.attack = atk
        self.defence = dfn
        self.base_move_speed = spd
        self.recompute_move_speed()
        if self.alive:
            self.cur_hp = max(1, min(hp, int(round(hp * ratio)))) if keep_ratio else hp


class BattleCombat319:
    """Authoritative per-match 3.19 combat & status engine."""

    def __init__(
        self,
        map_id: int,
        map_filename: str,
        camps: dict[int, int],
        spawns: dict[int, tuple[float, float, float]],
        *,
        mode_type: int = 1,
        catalog: CombatCatalog319 | None = None,
        world_index: WorldIndex319 | None = None,
        map_geometry: MapGeometry319 | None = None,
        water_immune_chars: set[int] | None = None,
        suite_buffs_by_char: dict[int, set[int]] | None = None,
        equip_hp_bonus_by_char: dict[int, dict[int, int]] | None = None,
        camp_lives: dict[int, int] | None = None,
        rng: random.Random | None = None,
    ):
        self.map_id = map_id
        self.map_filename = map_filename
        self.mode_type = mode_type
        self.catalog = catalog or CombatCatalog319()
        self.world = world_index
        self.geometry = map_geometry or default_map_geometry319()
        self.match_started_at: float = time.monotonic()
        self.peace_mode: bool = False
        self.sit_heal_interval_sec: float = self.geometry.sit_heal_interval_sec()
        self.prof_switch_cd_sec: float = self.geometry.prof_switch_cd_sec()
        self.rng = rng or random.Random()
        self.spawns = dict(spawns)
        self.combatants: dict[int, Combatant319] = {}
        self.recent_deaths: list[tuple[int, int]] = []
        self.first_blood_awarded: bool = False
        immune = set(water_immune_chars or ())
        sb_map = suite_buffs_by_char or {}
        ehp_map = equip_hp_bonus_by_char or {}
        for cid, camp in camps.items():
            sb = set(sb_map.get(cid, ()))
            is_water_imm = (cid in immune) or (STATUS_SUITE_WATER_IMMUNE in sb)
            c = Combatant319(
                char_id=cid, camp=camp, water_immune=is_water_imm,
                suite_buffs=sb, equip_hp_by_prof=dict(ehp_map.get(cid, {})),
            )
            c.apply_profession(1, 1, keep_ratio=False)
            self.combatants[cid] = c
        self.camp_lives: dict[int, int] = dict(camp_lives) if camp_lives else {1: 50, 2: 50}
        self.camp_scores: dict[int, int] = {1: 0, 2: 0}

    def initial_suite_status_frames(self) -> list[bytes]:
        """Emit 08/12 AddStatus for all equipped 3.19 Suite buffs (3030/3040/3050/3060/3080) on battle start."""
        frames: list[bytes] = []
        for cid, c in self.combatants.items():
            for buff_id in sorted(c.suite_buffs):
                frames.append(self.encode_add_status(cid, buff_id, cid, 999))
        return frames

    def pop_recent_deaths(self) -> list[tuple[int, int]]:
        deaths, self.recent_deaths = self.recent_deaths, []
        return deaths

    # ---- Wire encoders ([原版已验证] 3.19 spec) ----

    @staticmethod
    def encode_hp(c: Combatant319) -> bytes:
        return struct.pack("<BBIII", 7, 2, c.char_id, c.max_hp, max(0, c.cur_hp))

    @staticmethod
    def encode_add_status(entity_id: int, status_id: int, attacker_id: int, duration_sec: int, entity_type: int = ENTITY_USER) -> bytes:
        return struct.pack(
            "<BBIBHIBHH", 8, 0x12, entity_id, entity_type,
            status_id & 0xFFFF, attacker_id, ENTITY_USER, duration_sec & 0xFFFF, duration_sec & 0xFFFF,
        )

    @staticmethod
    def encode_remove_status(entity_id: int, status_id: int, entity_type: int = ENTITY_USER) -> bytes:
        return struct.pack("<BBIBHB", 8, 9, entity_id, entity_type, status_id & 0xFFFF, 0)

    @staticmethod
    def encode_skills(skill_ids: list[int]) -> bytes:
        # Guard against invalid skill_id=0 (SkillManager.cpp:1827-1855, 4715-4752)
        valid = [sid for sid in skill_ids if int(sid) > 0] or [2]
        body = b"".join(struct.pack("<HBI", sid & 0xFFFF, 1, 0) for sid in valid)
        return struct.pack("<BBH", 8, 3, len(valid)) + body

    @staticmethod
    def encode_die(char_id: int, auto_relive_sec: int = 5) -> bytes:
        return struct.pack("<BBIH", 4, 0x15, char_id, auto_relive_sec)

    @staticmethod
    def encode_kill_notice(attacker_id: int, defender_id: int, skill_id: int, kill_type: int = 1) -> bytes:
        return struct.pack("<BBIIBI", 4, 0x4D, attacker_id, defender_id, kill_type, skill_id)

    @staticmethod
    def encode_relive(char_id: int) -> bytes:
        return struct.pack("<BBI", 4, 0x1C, char_id)

    @staticmethod
    def encode_relive_options(wait_sec: int = 5) -> bytes:
        return struct.pack("<BBBBHH", 8, 0x0C, 1, 1, wait_sec, 0)

    # ---- Core combat actions ----

    def handle_skill_cast(
        self,
        attacker_id: int,
        payload: bytes,
        positions: dict[int, tuple[float, float, float]],
        yaw_byte: int = 0,
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """Handle C2S 08/01 (18B+ C2S_AttackSkillUpUserCommand).

        Returns `(broadcast_frames, per_char_private_frames)`.
        """
        if self.peace_mode:
            return [], {}
        if len(payload) < 18:
            return [], {}
        attacker = self.combatants.get(attacker_id)
        if attacker is None or not attacker.alive:
            return [], {}
        skill_id, skill_lv, dest_x, dest_z, _user_y, def_num = struct.unpack_from("<HBfffB", payload, 2)
        skill_row = self.catalog.skills.get(skill_id)
        if skill_row is None:
            return [struct.pack("<BBHB", 8, 0x13, skill_id & 0xFFFF, 1)], {}

        # Parse explicit defenders from client (6B each: u32 id, u8 type, bool defendByShield)
        explicit_defs: list[tuple[int, int]] = []
        off = 18
        for _ in range(def_num):
            if off + 6 > len(payload):
                break
            did, dtype, _ = struct.unpack_from("<IB?", payload, off)
            explicit_defs.append((did, dtype))
            off += 6

        # If AoE bomb/ring skill with no explicit target list, discover enemies within attackRadius
        radius = float(skill_row.get("attackRadius", 4.0) or 4.0)
        if not explicit_defs and (skill_id in BOMB_SKILLS or radius >= 5.0):
            for cid, target in self.combatants.items():
                if cid == attacker_id or not target.alive:
                    continue
                if self.mode_type in (1, 8, 15, 16) and attacker.camp and target.camp == attacker.camp and skill_id not in HEAL_SKILLS:
                    continue
                pos = positions.get(cid)
                if pos is not None and math.hypot(pos[0] - dest_x, pos[2] - dest_z) <= radius:
                    explicit_defs.append((cid, ENTITY_USER))

        is_can_shield = bool(int(skill_row.get("isCanShield", 1)))
        status_specs = _parse_status_list(skill_row.get("statusList", ""))
        now = time.monotonic()

        def_results: list[bytes] = []
        broadcast: list[bytes] = []
        private: dict[int, list[bytes]] = {}
        total_drain_heal = 0

        if attacker.resting:
            broadcast.extend(self.handle_rest(attacker_id, False))

        if skill_id in LOCK_SKILLS:
            attacker.active_lock_skill_id = skill_id
            if explicit_defs:
                attacker.lock_target_id, attacker.lock_target_type = explicit_defs[0]
            else:
                attacker.lock_target_id, attacker.lock_target_type = 0, 0

        for did, dtype in explicit_defs:
            if dtype != ENTITY_USER or did not in self.combatants:
                continue
            target = self.combatants[did]
            if not target.alive:
                continue

            if skill_id in HEAL_SKILLS:
                if attacker.camp and target.camp != attacker.camp:
                    continue
                heal_amt = max(10, attacker.attack)
                target.cur_hp = min(target.max_hp, target.cur_hp + heal_amt)
                def_results.append(struct.pack("<IB?IH", did, ENTITY_USER, False, heal_amt, 2))
                broadcast.append(self.encode_hp(target))
                continue

            # Friendly-fire guard in team modes only (FFA mode 2 allows hitting all players)
            if self.mode_type in (1, 8, 15, 16) and attacker.camp and target.camp == attacker.camp and did != attacker_id:
                continue

            # Revive invincibility (Status 8: 无敌金身) ignores damage and debuffs
            if STATUS_REVIVE_INVINCIBLE in target.statuses:
                def_results.append(encode_defencer_result(did, ENTITY_USER, True, 0, 1))
                continue

            if target.resting:
                broadcast.extend(self.handle_rest(did, False))

            blocked = bool(target.shielding and is_can_shield)
            raw_dmg = max(5, attacker.attack + (skill_lv * 4) - target.defence // 2)
            if skill_id in BOMB_SKILLS:
                raw_dmg = int(round(raw_dmg * 1.4))
            final_dmg = max(1, int(round(raw_dmg * (1.0 - SHIELD_DAMAGE_REDUCTION)))) if blocked else raw_dmg

            target.cur_hp = max(0, target.cur_hp - final_dmg)
            def_results.append(encode_defencer_result(did, ENTITY_USER, blocked, final_dmg, 1))
            broadcast.append(self.encode_hp(target))

            # Apply SkillBase status procs (e.g. Skill 2 -> 346 farmer stun, Fire 6/7 -> 301/306 burn)
            applied_burn = False
            for st_id, prob in status_specs:
                if prob >= 10000 or self.rng.randint(1, 10000) <= prob:
                    dur = 4 if st_id in (STATUS_FARMER_STUN, STATUS_STUN_GENERIC) else 5
                    target.statuses[st_id] = (attacker_id, now + dur, now + 1.0)
                    broadcast.append(self.encode_add_status(did, st_id, attacker_id, dur))
                    if 301 <= st_id <= 314:
                        applied_burn = True
            if skill_id in FIRE_SKILLS and not applied_burn:
                # [重构版自定] Fire basic attack (Skill 5) has empty statusList in 3.19 SkillBase;
                # apply verified burn status 303 so fire staff consistently deals burn DOT.
                target.statuses[STATUS_BURN_BASE] = (attacker_id, now + 5.0, now + 1.0)
                broadcast.append(self.encode_add_status(did, STATUS_BURN_BASE, attacker_id, 5))

            # Verified 3.19 Dark Priest drain pairing: 345 + 505 (EV-0039)
            if skill_id in DRAIN_SKILLS:
                total_drain_heal += max(5, final_dmg // 2)
                target.statuses[STATUS_DRAIN_A] = (attacker_id, now + 3.0, now + 99.0)
                attacker.statuses[STATUS_DRAIN_B] = (attacker_id, now + 3.0, now + 99.0)
                broadcast.append(self.encode_add_status(did, STATUS_DRAIN_A, attacker_id, 3))
                broadcast.append(self.encode_add_status(attacker_id, STATUS_DRAIN_B, attacker_id, 3))

            if target.cur_hp == 0:
                kill_bc, kill_priv = self._kill_combatant(target, attacker_id, skill_id, now)
                broadcast.extend(kill_bc)
                for k, v in kill_priv.items():
                    private.setdefault(k, []).extend(v)

        if total_drain_heal > 0 and attacker.alive:
            attacker.cur_hp = min(attacker.max_hp, attacker.cur_hp + total_drain_heal)
            broadcast.append(self.encode_hp(attacker))

        down_frame = encode_attack_skill_down(
            attacker_id, ENTITY_USER, skill_id, skill_lv, dest_x, dest_z, yaw_byte, def_results
        )
        return [down_frame, *broadcast], private

    def _kill_combatant(
        self,
        victim: Combatant319,
        killer_id: int,
        skill_id: int,
        now: float,
        *,
        killer_is_npc: bool = False,
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        # Suite 3050 (佣兵邪眼套装): reduces death respawn time from 5s -> 3s across both PvP & PVE kills
        wait_sec = 3 if STATUS_SUITE_FAST_RESPAWN in victim.suite_buffs else 5
        victim.alive = False
        victim.cur_hp = 0
        victim.shielding = False
        victim.tree_form = False
        victim.resting = False
        victim.dead_until = now + float(wait_sec)
        victim.deaths += 1
        victim.active_lock_skill_id = 0
        victim.lock_target_id = 0
        victim.lock_target_type = 0
        victim.carry_speed_factor = 1.0
        victim.statuses.clear()
        victim.recompute_move_speed()
        is_player_killer = (not killer_is_npc) and killer_id != victim.char_id and killer_id in self.combatants
        self.recent_deaths.append((victim.char_id, killer_id if is_player_killer else 0))
        if is_player_killer:
            self.combatants[killer_id].kills += 1
            self.combatants[killer_id].score += 10
        if victim.camp in self.camp_lives and self.camp_lives[victim.camp] > 0:
            self.camp_lives[victim.camp] -= 1
        broadcast = [
            self.encode_add_status(victim.char_id, STATUS_DEAD, killer_id, wait_sec),
            self.encode_die(victim.char_id, wait_sec),
            self.encode_kill_notice(killer_id, victim.char_id, skill_id),
        ]
        private: dict[int, list[bytes]] = {victim.char_id: [self.encode_relive_options(wait_sec)]}
        if is_player_killer:
            # [原版已验证] family_04_scene.cpp:914 (04/4b First Blood) & :941 (04/4c FreshKillData)
            if not self.first_blood_awarded:
                self.first_blood_awarded = True
                broadcast.append(struct.pack("<BBI", 4, 0x4B, killer_id))
            private.setdefault(killer_id, []).append(
                struct.pack("<BBH", 4, 0x4C, self.combatants[killer_id].kills & 0xFFFF)
            )
        return broadcast, private

    def kill_combatant_by_npc(
        self, victim_id: int, npc_id: int, skill_id: int, now: float | None = None
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """Unified death entry for Expedition/PVE NPC kills (preserves 3050 fast respawn & full status cleanup)."""
        victim = self.combatants.get(victim_id)
        if victim is None or not victim.alive:
            return [], {}
        t = time.monotonic() if now is None else now
        return self._kill_combatant(victim, npc_id, skill_id, t, killer_is_npc=True)

    def handle_suicide(
        self, char_id: int, *, skill_id: int = 0, allow_during_invincible: bool = False
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """Handle C2S 08/24 (cliff fall) or 0e/77 (stuck/kill-me).

        Ignore stale/in-flight 08/24 cliff-fall frames arriving during the 3s post-revive
        invincibility grace window (Status 8) so reviving after a fall never re-kills immediately.
        """
        victim = self.combatants.get(char_id)
        if victim is None or not victim.alive:
            return [], {}
        if not allow_during_invincible and STATUS_REVIVE_INVINCIBLE in victim.statuses:
            return [], {}
        return self._kill_combatant(victim, char_id, skill_id, time.monotonic())

    def handle_relive(self, char_id: int, now: float | None = None) -> tuple[list[bytes], tuple[float, float, float] | None]:
        """Handle C2S 08/05 or automatic respawn: enforces dead_until countdown, then repositions & emits 08/09, 04/1c, 07/02 & Status 8."""
        c = self.combatants.get(char_id)
        if c is None or c.alive:
            return [], None
        t = time.monotonic() if now is None else now
        if c.dead_until > 0.0 and t < c.dead_until:
            return [], None
        c.alive = True
        c.dead_until = 0.0
        c.cur_hp = c.max_hp
        c.resting = False
        c.carry_speed_factor = 1.0
        c.statuses.clear()
        # Suite 3030 (美国队长/SWAT/铁头套装): extra revive invincibility (6s vs 3s) + timed Status 3031 haste!
        inv_sec = 6 if STATUS_SUITE_REVIVE_BOOST in c.suite_buffs else 3
        c.statuses[STATUS_REVIVE_INVINCIBLE] = (char_id, t + float(inv_sec), t + 999.0)
        pos = self.spawns.get(char_id, (0.0, 10.0, 0.0))
        frames = [
            scene319.actor(char_id, pos),
            self.encode_remove_status(char_id, STATUS_DEAD),
            self.encode_relive(char_id),
            self.encode_hp(c),
            self.encode_add_status(char_id, STATUS_REVIVE_INVINCIBLE, char_id, inv_sec),
        ]
        if STATUS_SUITE_REVIVE_BOOST in c.suite_buffs:
            c.statuses[STATUS_SUITE_REVIVE_HASTE] = (char_id, t + float(inv_sec), t + 999.0)
            frames.append(self.encode_add_status(char_id, STATUS_SUITE_REVIVE_HASTE, char_id, inv_sec))
        c.recompute_move_speed()
        return frames, pos

    def handle_end_lock_skill(self, char_id: int) -> list[bytes]:
        """[原版已验证] MainPlayer.cpp:3788,3815,6353-6546 C2S 08/1b end continuous lock/channel skill.

        Clears active lock skill & target, removes channeling drain statuses (345/505), records brief CD,
        emits 04/0c S2C_NotifyEndUserLockUserCommand if a target was locked, and emits 04/0f unlock notify.
        """
        c = self.combatants.get(char_id)
        if c is None:
            return [struct.pack("<BBI", 4, 0x0F, char_id)]
        frames: list[bytes] = []
        now = time.monotonic()
        prev_skill = c.active_lock_skill_id
        prev_tid = c.lock_target_id
        prev_ttype = c.lock_target_type
        c.active_lock_skill_id = 0
        c.lock_target_id = 0
        c.lock_target_type = 0
        if prev_skill:
            c.skill_cooldowns[prev_skill] = now + 0.65
        if STATUS_DRAIN_B in c.statuses:
            c.statuses.pop(STATUS_DRAIN_B, None)
            frames.append(self.encode_remove_status(char_id, STATUS_DRAIN_B))
        if prev_tid and prev_tid in self.combatants:
            tgt = self.combatants[prev_tid]
            if STATUS_DRAIN_A in tgt.statuses:
                tgt.statuses.pop(STATUS_DRAIN_A, None)
                frames.append(self.encode_remove_status(prev_tid, STATUS_DRAIN_A))
            frames.append(struct.pack("<BBIII", 4, 0x0C, char_id, prev_ttype or ENTITY_USER, prev_tid))
        frames.append(struct.pack("<BBI", 4, 0x0F, char_id))
        return frames

    def handle_rest(self, char_id: int, active: bool) -> list[bytes]:
        """Handle C2S 08/1d (start sit/rest HP regen, Status 11) and 08/1e (end rest)."""
        c = self.combatants.get(char_id)
        if c is None or not c.alive:
            return []
        if active:
            if c.resting:
                return []
            now = time.monotonic()
            c.resting = True
            c.statuses[STATUS_REST] = (char_id, now + 30.0, now + 1.0)
            return [self.encode_add_status(char_id, STATUS_REST, char_id, 30)]
        if not c.resting:
            return []
        c.resting = False
        c.statuses.pop(STATUS_REST, None)
        return [
            self.encode_remove_status(char_id, STATUS_REST),
            struct.pack("<BBI", 7, 0x8D, 0),
        ]

    def handle_shield(self, char_id: int, up: bool) -> list[bytes]:
        """Handle C2S 08/29 (shield up) and 08/2a (shield down) with 378/538 statuses."""
        c = self.combatants.get(char_id)
        if c is None or not c.alive:
            return []
        c.shielding = up
        if up:
            now = time.monotonic()
            c.statuses[STATUS_SHIELD_WALL_1] = (char_id, now + 30.0, now + 999.0)
            return [
                struct.pack("<BBI", 8, 0x2B, char_id),
                self.encode_add_status(char_id, STATUS_SHIELD_WALL_1, char_id, 30),
            ]
        c.statuses.pop(STATUS_SHIELD_WALL_1, None)
        return [
            struct.pack("<BBI", 8, 0x2C, char_id),
            self.encode_remove_status(char_id, STATUS_SHIELD_WALL_1),
        ]

    def handle_tree_form(self, char_id: int, active: bool) -> list[bytes]:
        """Handle C2S 08/26 (request tree) and 08/27 (end tree)."""
        c = self.combatants.get(char_id)
        if c is None or not c.alive:
            return []
        c.tree_form = active
        if active:
            now = time.monotonic()
            c.statuses[STATUS_TREE_FORM] = (char_id, now + 60.0, now + 999.0)
            return [self.encode_add_status(char_id, STATUS_TREE_FORM, char_id, 60)]
        c.statuses.pop(STATUS_TREE_FORM, None)
        return [self.encode_remove_status(char_id, STATUS_TREE_FORM)]

    def handle_change_profession_level(
        self,
        char_id: int,
        prof_id: int | None = None,
        prof_level: int | None = None,
        *,
        enforce_cd: bool = False,
        now: float | None = None,
    ) -> tuple[list[bytes], list[bytes]]:
        """Handle C2S 08/1c (toggle prof level 1<->2) or explicit profession pickup switch.

        Honors `myhero.ini` `[interval] Keytime = 1000ms` when `enforce_cd=True`.
        Returns `(broadcast_frames, self_private_frames)`.
        """
        c = self.combatants.get(char_id)
        if c is None or not c.alive:
            return [], []
        t = time.monotonic() if now is None else now
        if enforce_cd and c.last_prof_switch_ts > 0.0 and (t - c.last_prof_switch_ts) < self.prof_switch_cd_sec:
            return [], []
        new_prof = prof_id if prof_id is not None else c.prof_id
        if prof_level is not None:
            new_lv = prof_level
        elif new_prof in (2, 3, 4, 5, 6):
            new_lv = 2 if c.prof_level == 1 else 1
        else:
            new_lv = 1
        c.apply_profession(new_prof, new_lv, keep_ratio=True)
        c.last_prof_switch_ts = t
        skills = self.catalog.skills_for_profession(new_prof, new_lv)
        return [self.encode_hp(c)], [self.encode_skills(skills)]

    def handle_fly_effect(
        self, attacker_id: int, payload: bytes, positions: dict[int, tuple[float, float, float]]
    ) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """Handle C2S 08/18 (19B+) -> broadcast S2C 08/19 (24B+), and trigger bomb explosion AoE for 28/29."""
        if len(payload) < 19:
            return [], {}
        # Exact unpack from 3.19 spec: skillID(2), skillLevel(4), bHaveTarget(5), num(6), srcPos(7..18), destPos[0](19..)
        skill_id, skill_lv, have_target, num = struct.unpack_from("<HB?B", payload, 2)
        src_bytes = payload[7:19]
        tail = payload[19:]
        fly_bc = struct.pack("<BBIBHB?B", 8, 0x19, attacker_id, ENTITY_USER, skill_id, skill_lv, have_target, num) + src_bytes + tail
        broadcast = [fly_bc]
        private: dict[int, list[bytes]] = {}
        if skill_id in BOMB_SKILLS and len(tail) >= 12:
            dx, dy, dz = struct.unpack_from("<fff", tail, 0)
            map_stem = Path(self.map_filename).stem
            # [原版已验证] OSM NoBombProject=1 zones suppress bomb projection/explosion over invalid water/void
            if self.geometry is not None and self.geometry.is_no_bomb_zone(map_stem, dx, dz):
                return broadcast, private
            synth_0801 = struct.pack("<BBHBfffB", 8, 1, skill_id, skill_lv, dx, dz, dy, 0)
            dmg_bc, dmg_priv = self.handle_skill_cast(attacker_id, synth_0801, positions)
            broadcast.extend(dmg_bc)
            for k, v in dmg_priv.items():
                private.setdefault(k, []).extend(v)
        return broadcast, private

    def check_water_hazard(
        self, char_id: int, x: float, y: float, z: float, *, now: float | None = None
    ) -> list[bytes]:
        """Check 3.19 OSM tidal/static water zones; extinguish fire & apply Status 3 unless Suite 3060 equipped."""
        c = self.combatants.get(char_id)
        if c is None or not c.alive:
            return []
        map_stem = Path(self.map_filename).stem
        in_water = False
        elapsed = max(0.0, (time.monotonic() if now is None else now) - self.match_started_at)
        if self.geometry is not None:
            in_water, _ = self.geometry.check_water_submersion(map_stem, x, y, z, elapsed)
        if not in_water and self.world is not None and map_stem in self.world.maps:
            m = self.world.maps[map_stem]
            for wp in getattr(m, "water_planes", ()):
                wy = getattr(wp, "mean_y", getattr(wp, "y", 0.0))
                if wp.min_x <= x <= wp.max_x and wp.min_z <= z <= wp.max_z and y <= wy + 0.8:
                    in_water = True
                    break
        if in_water:
            out: list[bytes] = []
            # [原版已验证] StatusBase 301..314 / 546: "水可以将火熄灭"
            for burn_id in [sid for sid in list(c.statuses) if 301 <= sid <= 314 or sid == 546]:
                c.statuses.pop(burn_id, None)
                out.append(self.encode_remove_status(char_id, burn_id))
            if not c.water_immune and not c.in_water:
                c.in_water = True
                now = time.monotonic()
                c.statuses[STATUS_WATER] = (0, now + 60.0, now + 1.0)
                out.append(self.encode_add_status(char_id, STATUS_WATER, 0, 60))
            return out
        if not in_water and c.in_water:
            c.in_water = False
            c.statuses.pop(STATUS_WATER, None)
            return [self.encode_remove_status(char_id, STATUS_WATER)]
        return []

    def tick(self, now: float | None = None, positions: dict[int, tuple[float, float, float]] | None = None) -> tuple[list[bytes], dict[int, list[bytes]]]:
        """Advance auto-respawn timers, rest HP regen (Status 11), DOTs (burn/water) and expire finished buffs."""
        t = time.monotonic() if now is None else now
        broadcast: list[bytes] = []
        private: dict[int, list[bytes]] = {}
        for c in self.combatants.values():
            if not c.alive:
                if c.dead_until > 0.0 and t >= c.dead_until:
                    relive_frames, pos = self.handle_relive(c.char_id, now=t)
                    if pos is not None and positions is not None:
                        positions[c.char_id] = pos
                    broadcast.extend(relive_frames)
                    skills = self.catalog.skills_for_profession(c.prof_id, c.prof_level)
                    private.setdefault(c.char_id, []).append(self.encode_skills(skills))
                continue
            expired = []
            for st_id, (att_id, exp_ts, next_dot) in list(c.statuses.items()):
                if t >= exp_ts:
                    expired.append(st_id)
                    continue
                if st_id == STATUS_REST and t >= next_dot:
                    c.statuses[st_id] = (att_id, exp_ts, t + 1.0)
                    if c.cur_hp < c.max_hp:
                        c.cur_hp = min(c.max_hp, c.cur_hp + 12)
                        broadcast.append(self.encode_hp(c))
                    if c.cur_hp >= c.max_hp:
                        expired.append(st_id)
                    continue
                is_burn = 301 <= st_id <= 314
                is_water = st_id == STATUS_WATER and not c.water_immune
                if (is_burn or is_water) and t >= next_dot:
                    if self.peace_mode or STATUS_REVIVE_INVINCIBLE in c.statuses:
                        c.statuses[st_id] = (att_id, exp_ts, t + 1.0)
                        continue
                    dot = BURN_DOT_DAMAGE if is_burn else WATER_DOT_DAMAGE
                    c.cur_hp = max(0, c.cur_hp - dot)
                    c.statuses[st_id] = (att_id, exp_ts, t + 1.0)
                    broadcast.append(self.encode_hp(c))
                    if c.cur_hp == 0:
                        kbc, kpriv = self._kill_combatant(c, att_id, 5 if is_burn else 0, t)
                        broadcast.extend(kbc)
                        for k, v in kpriv.items():
                            private.setdefault(k, []).extend(v)
                        break
            for st_id in expired:
                c.statuses.pop(st_id, None)
                if st_id == STATUS_SHIELD_WALL_1:
                    c.shielding = False
                if st_id == STATUS_TREE_FORM:
                    c.tree_form = False
                if st_id == STATUS_SUITE_REVIVE_HASTE:
                    c.recompute_move_speed()
                if st_id == STATUS_REST:
                    c.resting = False
                    broadcast.append(struct.pack("<BBI", 7, 0x8D, 0))
                broadcast.append(self.encode_remove_status(c.char_id, st_id))
        return broadcast, private


# Local import helper for Path used in check_water_hazard
from pathlib import Path  # noqa: E402
