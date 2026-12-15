"""Server-authoritative original profession skills for a local battle session.

Wire layouts, levels, ranges, CDs and missile speeds use recovered tables.
Damage/heal amounts, impact tolerance, DOT amounts and control duration are
explicit compatibility policy, not reconstructed official server formulas.
"""
from dataclasses import dataclass,replace
import math

try:
    from server.myhero_profession_skill_codec import get_skill_level,SKILL_LEVEL_CATALOG,SKILL_TARGET_CATALOG,SkillEffectResultFrame,SkillEffectTargetEntry
    from server.myhero_skill_levels import SKILL_LEVEL_ROWS,STATUS_BASE_ROWS
    from server.myhero_combat_codec import StartXuliSkillFrame,StartMissileFrame,CharacterHpSyncFrame,build_attack_result
    from server.myhero_respawn_codec import AddBuffFrame,DelBuffFrame
    from server.myhero_terrain_codec import encode_sod_float_update
except ModuleNotFoundError:
    from myhero_profession_skill_codec import get_skill_level,SKILL_LEVEL_CATALOG,SKILL_TARGET_CATALOG,SkillEffectResultFrame,SkillEffectTargetEntry
    from myhero_skill_levels import SKILL_LEVEL_ROWS,STATUS_BASE_ROWS
    from myhero_combat_codec import StartXuliSkillFrame,StartMissileFrame,CharacterHpSyncFrame,build_attack_result
    from myhero_respawn_codec import AddBuffFrame,DelBuffFrame
    from myhero_terrain_codec import encode_sod_float_update
import struct


# Wave 17: Hidden SkillBase status / knockback / retreat catalog (Round 4B diff)
HIDDEN_SKILL_EFFECTS: dict[int, dict[str, object]] = {
    2:   {"name": "昏厥攻击", "status_id": 346, "chance_bp": 7000, "duration_ms": 3000},
    5:   {"name": "火焰弹",   "status_id": 301, "chance_bp": 10000, "duration_ms": 4000},
    17:  {"name": "突刺冲击", "status_id": 14,  "chance_bp": 10000, "duration_ms": 2000},
    27:  {"name": "箭雨",     "retreat_m": 1.0},
    28:  {"name": "炸弹投掷", "status_id": 16,  "chance_bp": 10000, "duration_ms": 2500},
    29:  {"name": "炫目飞弹", "status_id": 16,  "chance_bp": 10000, "duration_ms": 2500},
    33:  {"name": "小鸡攻击", "status_id": 346, "chance_bp": 10000, "duration_ms": 2000},
    37:  {"name": "击退",     "blast_m": 4.0},
    38:  {"name": "治愈",     "status_id": 348, "chance_bp": 10000, "duration_ms": 3000},
    39:  {"name": "生命吸收", "status_id": 349, "chance_bp": 10000, "duration_ms": 3000},
    101: {"name": "亡者尖啸", "status_id": 1011, "chance_bp": 10000, "duration_ms": 3000, "aoe_radius_m": 6.0},
}


def resolve_hidden_skill_effect(
    skill_id: int,
    caster_id: int,
    target_id: int,
    *,
    roll_bp: int = 0,
    target_type: int = 1,
    existing_buffs: set[int] | dict[int, object] | None = None,
) -> tuple[list[bytes], dict[str, float]]:
    """Apply Wave 17 recovered hidden SkillBase status/retreat/blast effects safely."""
    spec = HIDDEN_SKILL_EFFECTS.get(int(skill_id))
    if spec is None:
        return [], {}
    frames: list[bytes] = []
    physics: dict[str, float] = {}
    status_id = spec.get("status_id")
    chance = int(spec.get("chance_bp", 10000))
    # Pitfall Rule 3: only apply player-targeted status buffs to characters (target_type == 1)
    if status_id is not None and int(target_type) == 1 and roll_bp < chance:
        sid = int(status_id)
        if existing_buffs and sid in existing_buffs:
            frames.append(DelBuffFrame(target_id, sid).encode())
        frames.append(AddBuffFrame(target_id, sid, caster_id).encode())
    if "retreat_m" in spec:
        physics["retreat_m"] = float(spec["retreat_m"])
    if "blast_m" in spec:
        physics["blast_m"] = float(spec["blast_m"])
    return frames, physics


@dataclass(frozen=True)
class Missile:
    at:int
    skill_id:int
    level:int
    target:tuple


@dataclass(frozen=True)
class Buff:
    expires:int
    next_tick:int
    skill_id:int
    level:int
    burn:bool=False
    caster_id:int=0


class SkillCastError(ValueError):
    def __init__(self,code,message):
        super().__init__(message)
        self.code=code


KNIGHT_CHARGE_SPRINT_STATUS: dict[int, int] = {
    1: 14,
    2: 1500,
    3: 1501,
    4: 1502,
}
KNIGHT_SPRINT_BASE_MULT: float = 1.65
KNIGHT_SPRINT_STEP_MULT: float = 0.08


class ProfessionCombat:
    def __init__(self,session):
        self.s=session
        self.charge=None
        self._knight_dash = None
        self.ready_at=0
        self.missiles=[]
        self.buffs={}
        self.base_bot_speed=session.bot.policy.move_speed
        self._bot_slowed=False
        self.locked_target=None  # (actor_kind, target_id) from C2S 04/0d
        self.active_beam=None    # (skill_id, target_id, next_tick_ms)
        self._recent_missile=None  # (skill_id, level, now_ms) for follow-up 08/18 bursts & 08/01 hit confirm

    def _start_knight_sprint(self, now: int, level: int, duration_ms: int, frames: list[bytes]) -> None:
        lv = max(1, min(4, int(level)))
        bid = KNIGHT_CHARGE_SPRINT_STATUS.get(lv, 14)
        cid = self.s.character.char_id
        prev_bid = int(getattr(self.s, '_knight_sprint_buff_id', 0) or 0)
        if prev_bid and prev_bid != bid:
            frames.append(DelBuffFrame(cid, prev_bid).encode())
        if prev_bid != bid or now >= int(getattr(self.s, '_knight_sprint_until_ms', 0) or 0):
            frames.append(AddBuffFrame(cid, bid, cid).encode())
        self.s._knight_sprint_buff_id = bid
        self.s._knight_sprint_mult = KNIGHT_SPRINT_BASE_MULT + KNIGHT_SPRINT_STEP_MULT * (lv - 1)
        self.s._knight_sprint_until_ms = max(int(getattr(self.s, '_knight_sprint_until_ms', 0) or 0), now + int(duration_ms))
        if hasattr(self.s, '_apply_speed_sync'):
            self.s._apply_speed_sync(self.s.main_position_at(now), now, frames)

    def _stop_knight_sprint(self, now: int, frames: list[bytes]) -> None:
        prev_bid = int(getattr(self.s, '_knight_sprint_buff_id', 0) or 0)
        had_sprint = bool(prev_bid or getattr(self.s, '_knight_sprint_until_ms', 0))
        if prev_bid:
            frames.append(DelBuffFrame(self.s.character.char_id, prev_bid).encode())
        self.s._knight_sprint_buff_id = 0
        self.s._knight_sprint_mult = 1.0
        self.s._knight_sprint_until_ms = 0
        if had_sprint and hasattr(self.s, '_apply_speed_sync'):
            self.s._apply_speed_sync(self.s.main_position_at(now), now, frames)

    def set_lock_target(self, target_kind, target_id):
        if target_kind not in (1, 2, 3) or target_id <= 0:
            raise ValueError('invalid lock target')
        frames = []
        if self.active_beam is not None and (target_kind, target_id) != (1, self.active_beam[1]):
            frames.extend(self._stop_beam())
        self.locked_target = (target_kind, target_id)
        frames += [struct.pack('<BBIII', 0x04, 0x0c, self.s.character.char_id, target_kind, target_id)]
        # Equip passive 3090 (嘲讽脸 — 紧箍咒 19501 / 圣光 19502): locking an enemy with 3090 triggers taunt.
        if target_kind == 1 and self.s.shared_world is not None:
            tsess = self.s.shared_world.sessions.get(target_id)
            if (tsess is not None and tsess.character.char_id != self.s.character.char_id
                    and not self.s.is_ally(tsess) and tsess.equip_profile.has_taunt_on_lock):
                frames.append(AddBuffFrame(self.s.character.char_id, 3090, target_id).encode())
        return frames

    def _other_drain_caster(self, target_id: int) -> int | None:
        if self.s.shared_world is None:
            return None
        for peer in tuple(self.s.shared_world.sessions.values()):
            if peer is self.s or peer.closed:
                continue
            pc = getattr(peer, 'profession_combat', None)
            if pc is not None and pc.active_beam is not None and pc.active_beam[0] == 39 and pc.active_beam[1] == target_id:
                return peer.character.char_id
        return None

    def _stop_beam(self):
        frames = []
        if self.active_beam is not None:
            sid, tid, _ = self.active_beam
            self.active_beam = None
            if sid == 39:
                if tid == self.s.bot_id:
                    if 345 in self.buffs:
                        frames.append(DelBuffFrame(self.s.bot_id, 345).encode())
                        self.buffs.pop(345, None)
                elif self.s.shared_world is not None:
                    tsess = self.s.shared_world.sessions.get(tid)
                    if tsess is not None and 345 in tsess.incoming_buffs:
                        other_cid = self._other_drain_caster(tid)
                        if other_cid is None:
                            frames.append(DelBuffFrame(tid, 345).encode())
                            tsess.incoming_buffs.pop(345, None)
                        else:
                            tsess.incoming_buffs[345] = replace(tsess.incoming_buffs[345], caster_id=other_cid)
                # Character::OnStatusChange (0x102200dd) handles status 0x159 (345)
                # on MainPlayer -> vtable+0x39c(0x14) ("Remove Buff StatusID_LineVampire").
                frames.append(DelBuffFrame(self.s.character.char_id, 345).encode())
            elif sid == 38:
                frames.append(DelBuffFrame(self.s.character.char_id, 344).encode())
        return frames

    def clear_lock_target(self):
        self.locked_target = None
        frames = self._stop_beam()
        frames.append(struct.pack('<BBI', 0x04, 0x0f, self.s.character.char_id))
        return frames

    def cancel_attack(self):
        self.clear_cast()
        frames = self._stop_beam()
        self._stop_knight_sprint(self.s.now_ms(), frames)
        frames.append(struct.pack('<BBI', 0x08, 0x25, self.s.character.char_id))
        return frames

    def _owned(self,skill_id,level):
        s=self.s
        if not s.active or s.closed or s.main_hp<=0:raise SkillCastError(7,'caster is not alive and active')
        if s.is_controlled(s.now_ms()):raise SkillCastError(13,'caster is controlled')
        princess_carrying = (
            s.special.carried_for(s.character.char_id) is not None
            if (s.mode_type==1 and s.special is not None and hasattr(s.special, 'carried_for'))
            else (s.mode_type==1 and s.special is not None and s.special.carried is not None)
        )
        if (s.mode_type==4 or s.map_id==401 and s.special is not None and not s.special.combat_ready
                or princess_carrying):
            raise SkillCastError(13,'skill is locked by the current mode state')
        # ProfessionLevel 3/2 teaches 16,17. The native client additionally
        # reports SkillBase 19 via 08/01 after a successful 17 (24 captures).
        if skill_id == 19:
            dash = self._knight_dash
            if (s.main_loadout.weapon_item_id != 16 or 17 not in s.main_loadout.skill_ids
                    or dash is None or not 0 <= s.now_ms() - dash[0] <= 1500):
                raise SkillCastError(1, 'knight slash requires a recent dash')
        elif skill_id not in s.main_loadout.skill_ids:
            raise SkillCastError(1,'skill is not learned for current profession')
        harvest_carrying = (
            s.harvest.carried_for(s.character.char_id) is not None
            if (s.harvest is not None and hasattr(s.harvest, 'carried_for'))
            else (s.harvest is not None and s.harvest.carried is not None)
        )
        if harvest_carrying:raise SkillCastError(10,'caster is carrying a material')
        try:return get_skill_level(skill_id,level)
        except ValueError as error:raise SkillCastError(5,str(error)) from error

    def start_charge(self,skill_id):
        self._owned(skill_id,1)
        levels=[v for (sid,_),v in SKILL_LEVEL_CATALOG.items() if sid==skill_id]
        if not any(v.max_charge_time_ms for v in levels):raise SkillCastError(2,'skill has no charge levels')
        now=self.s.now_ms()
        if now<self.ready_at:raise SkillCastError(11,'skill is in cooldown')
        if self.charge is not None:
            if self.charge[0]==skill_id:return []
            if now-self.charge[1]<5000:
                raise SkillCastError(13,'another charge is already pending')
        frames=[StartXuliSkillFrame(self.s.character.char_id,skill_id).encode()]
        self._knight_dash = None
        self.charge=(skill_id,now)
        if skill_id == 17:
            # Knight 突刺冲击 (config.ini [skill] sprintSpdRate01 = 60, StatusBase 14):
            # sprint boost activates immediately during charge so Knight charges fast.
            self._start_knight_sprint(now, 1, 3500, frames)
        return frames

    def _matches_recent_missile(self,skill_id,level,now,window_ms):
        return (self._recent_missile is not None
                and self._recent_missile[0]==skill_id
                and self._recent_missile[1]==level
                and 0<=now-self._recent_missile[2]<=window_ms)

    def _validate_cast(self,skill_id,level,origin,*,recent_window_ms=0):
        spec=self._owned(skill_id,level)
        now=self.s.now_ms()
        position=self.s.main_position_at(now)
        # Dash (4, 17), ranged (attack_type=2), and AoE (attack_type=3) 08/01 frames carry
        # the target/impact/dash-destination point rather than strictly the caster body.
        if skill_id == 19:
            # Local tolerance around the accepted dash start. Do not let a
            # moving player's later position extend the native 18 m travel.
            _, x, z = self._knight_dash
            max_origin_dist = get_skill_level(17, 1).throw_distance + 1.5
            if math.hypot(origin[0] - x, origin[1] - z) > max_origin_dist:
                raise SkillCastError(3, 'knight slash exceeds dash range')
        elif skill_id == 17:
            max_origin_dist = spec.throw_distance + 1.5
        elif skill_id == 4 or spec.attack_type in (2,3):
            max_origin_dist=min(64.0,max(20.0,float(spec.throw_distance)+float(spec.attack_radius)+8.0))
        else:
            max_origin_dist=8.0
        if any(not math.isfinite(x) for x in origin) or math.hypot(origin[0]-position[0],origin[1]-position[2])>max_origin_dist:
            raise SkillCastError(3,'skill origin differs from server caster position')
        is_recent=recent_window_ms>0 and self._matches_recent_missile(skill_id,level,now,recent_window_ms)
        if not is_recent:
            if now<self.ready_at:raise SkillCastError(11,'skill is in cooldown')
            if spec.max_charge_time_ms:
                # Native (4,1)/(17,1) have a single 1ms charge row. Preserve that
                # short tap behavior; multi-level claims require a real start.
                if level>1:
                    if self.charge is None or self.charge[0]!=skill_id:raise SkillCastError(4,'charged cast has no matching start')
                    if now-self.charge[1]+100<spec.max_charge_time_ms:raise SkillCastError(6,'claimed charge level exceeds elapsed time')
        return spec,now,position

    def _commit(self,spec,now):
        # Skill 19 has NeedGlobalCD=0. Its single-use dash token prevents
        # a replay without blocking the next charge (observed as soon as 214 ms).
        if spec.skill_id != 19:
            self.ready_at=now+spec.cold_time_ms
        self.clear_cast()

    @staticmethod
    def amount(level):return min(40,10+5*(level-1))

    def _effect(self,sid,level,target_id):
        return SkillEffectResultFrame(self.s.character.char_id,1,sid,level,
            (SkillEffectTargetEntry(target_id,1),)).encode()

    def _heal(self,sid,level,amount,*,target_sess=None):
        t = self.s if target_sess is None else target_sess
        if t.main_hp<=0:return []
        max_hp = max(1, int(getattr(t, 'main_max_hp', 100)))
        hp=min(max_hp,t.main_hp+amount)
        frames=[self._effect(sid,level,t.character.char_id),CharacterHpSyncFrame(t.character.char_id,max_hp,hp).encode()]
        t.main_hp=hp
        return frames

    def _damage_human(self,spec,level,amount,now,target_sess,*,grant_status=True):
        s=self.s
        if target_sess.main_hp<=0:return []
        tid=target_sess.character.char_id
        pending=[];frames=[self._effect(spec.skill_id,level,tid)]
        if getattr(target_sess, '_suite_invuln_until_ms', 0) and now < target_sess._suite_invuln_until_ms:
            return frames
        if hasattr(target_sess, 'apply_incoming_damage'):
            _applied, hp = target_sess.apply_incoming_damage(amount, now, attacker=s, frames=frames)
        else:
            hp = max(0, target_sess.main_hp - amount)
            target_sess.main_hp = hp
        if hp and grant_status:
            emitted_statuses=set()
            for status,probability in spec.status_grants:
                if probability<10000:continue
                row=STATUS_BASE_ROWS.get(status)
                if row is None:continue
                if status in target_sess.incoming_buffs:
                    frames.append(DelBuffFrame(tid,status).encode())
                frames.append(AddBuffFrame(tid,status,s.character.char_id).encode())
                emitted_statuses.add(status)
                duration=max(1,min(10,int(row['duritionTimeInMsc']) or 1))*1000
                burn=status in range(301,315)
                pending.append((status,Buff(now+duration,now+1000,spec.skill_id,level,burn,s.character.char_id)))
            hidden=HIDDEN_SKILL_EFFECTS.get(spec.skill_id)
            if hidden is not None and hidden.get('status_id') is not None:
                hsid=int(hidden['status_id'])
                if hsid not in emitted_statuses:
                    hframes,_=resolve_hidden_skill_effect(
                        spec.skill_id,s.character.char_id,tid,
                        roll_bp=(now+tid)%10000 if int(hidden.get('chance_bp',10000))<10000 else 0,
                        target_type=1,existing_buffs=target_sess.incoming_buffs)
                    if hframes:
                        frames.extend(hframes)
                        hdur=int(hidden.get('duration_ms',2000))
                        pending.append((hsid,Buff(now+hdur,now+1000,spec.skill_id,level,hsid in range(301,315),s.character.char_id)))
        target_sess._touch_main_action(target_sess.now_ms())
        hit=s._hit_frames(s.character.char_id,tid,hp=hp,skill_id=spec.skill_id,
            origin=(s.main_position_at(now)[0],s.main_position_at(now)[2]),now=now,
            defender_session=target_sess)
        # Drop only the redundant 08/02 swing (08/22 represents this impact); never drop prepended CarryClear (04/20) etc.
        skipped_swing=False
        for f in hit:
            if not skipped_swing and f[:2]==b'\x08\x02':
                skipped_swing=True
                continue
            frames.append(f)
        if hp>0 and pending:
            target_sess.incoming_buffs.update(pending)
            slowed=any(sid in range(339,344) or sid in (1503,1013) for sid in target_sess.incoming_buffs)
            if slowed and not target_sess._ice_slowed:
                target_sess._ice_slowed=True
                target_sess._apply_speed_sync(target_sess.main_position_at(now),now,frames)
        elif hp==0:
            if self.active_beam is not None and self.active_beam[1] == tid:
                frames.extend(self._stop_beam())
        return frames

    def _damage_target(self,spec,level,amount,now,target_sess,*,grant_status=True):
        if target_sess is None:
            return self._damage(spec,level,amount,now,grant_status=grant_status)
        return self._damage_human(spec,level,amount,now,target_sess,grant_status=grant_status)

    def _damage(self,spec,level,amount,now,*,grant_status=True):
        s=self.s
        if s.bot_hp<=0:return []
        eff_amount = s.scale_outgoing_damage(amount, now) if hasattr(s, 'scale_outgoing_damage') else amount
        hp=max(0,s.bot_hp-eff_amount)
        # Stage status frames before any HP/death mutation.
        pending=[];frames=[self._effect(spec.skill_id,level,s.bot_id)]
        if hp and grant_status:
            emitted_statuses=set()
            for status,probability in spec.status_grants:
                if probability<10000:continue  # Random proc rules remain an explicit later policy.
                row=STATUS_BASE_ROWS.get(status)
                if row is None:continue
                if status in self.buffs:frames.append(DelBuffFrame(s.bot_id,status).encode())
                frames.append(AddBuffFrame(s.bot_id,status,s.character.char_id).encode())
                emitted_statuses.add(status)
                # Duration unit in the legacy column name is not trusted as
                # a recovered formula: use a bounded local seconds policy.
                duration=max(1,min(10,int(row['duritionTimeInMsc']) or 1))*1000
                burn=status in range(301,315)
                pending.append((status,Buff(now+duration,now+1000,spec.skill_id,level,burn)))
            hidden=HIDDEN_SKILL_EFFECTS.get(spec.skill_id)
            if hidden is not None and hidden.get('status_id') is not None:
                hsid=int(hidden['status_id'])
                if hsid not in emitted_statuses:
                    hframes,_=resolve_hidden_skill_effect(
                        spec.skill_id,s.character.char_id,s.bot_id,
                        roll_bp=(now+s.bot_id)%10000 if int(hidden.get('chance_bp',10000))<10000 else 0,
                        target_type=1,existing_buffs=self.buffs)
                    if hframes:
                        frames.extend(hframes)
                        hdur=int(hidden.get('duration_ms',2000))
                        pending.append((hsid,Buff(now+hdur,now+1000,spec.skill_id,level,hsid in range(301,315))))
        hit=s._hit_frames(s.character.char_id,s.bot_id,hp=hp,skill_id=spec.skill_id,
            origin=(s.main_position_at(now)[0],s.main_position_at(now)[2]),now=now)
        skipped_swing=False
        for f in hit:
            if not skipped_swing and f[:2]==b'\x08\x02':
                skipped_swing=True
                continue
            frames.append(f)
        s.bot_hp=hp
        if hp==0:
            s.bot.alive=False
            frames.extend(DelBuffFrame(s.bot_id,sid).encode() for sid in self.buffs)
            self.buffs.clear()
            if self._bot_slowed:
                self._bot_slowed=False
                s.bot.policy=replace(s.bot.policy,move_speed=self.base_bot_speed)
                frames.append(encode_sod_float_update(s.bot_id,self.base_bot_speed))
            if self.active_beam is not None and self.active_beam[1] == s.bot_id:
                frames.extend(self._stop_beam())
        else:
            self.buffs.update(pending)
            slowed=any(sid in range(339,344) or sid in (1503,1013) for sid in self.buffs)
            if slowed and not self._bot_slowed:
                self._bot_slowed=True
                new_speed=self.base_bot_speed*0.6
                s.bot.policy=replace(s.bot.policy,move_speed=new_speed)
                frames.append(encode_sod_float_update(s.bot_id,new_speed))
        return frames

    def immediate(self,request):
        spec,now,pos=self._validate_cast(request.skill_id,request.skill_level,(request.origin_x,request.origin_z),
                                         recent_window_ms=3500)
        # Bomber thrown skills 28 (炸弹投掷), 29 (炫目飞弹), 31 (小炸弹) have Flyeffect='null'
        # in SkillBase.tbl32 and the native client sends them directly via C2S 08/01
        # (SkillReleaseRequest) rather than C2S 08/16 (ReleaseMissileRequest).
        is_bomber_direct = request.skill_id in (28, 29, 31)
        if spec.attack_type==2 and not is_bomber_direct:
            if self._matches_recent_missile(request.skill_id,request.skill_level,now,3500):
                # Native client sends a follow-up 08/01 impact confirmation after 08/18
                # missile release (observed e.g. Musketeer skill 27). Acknowledge cleanly
                # without double-damaging or rejecting the in-flight shot.
                live_ids={tid for tid,_,_,_ in self.s.enemy_targets(now)}
                matched=tuple(t.target_id for t in request.targets if t.actor_kind==1 and t.target_id in live_ids)
                return [build_attack_result(self.s.character.char_id,request.skill_id,
                    matched,skill_level=request.skill_level,origin=(request.origin_x,request.origin_z)).encode()]
            raise ValueError('ranged skill requires native missile request')
        if len(request.targets)>max(1,spec.max_target_num):raise ValueError('too many skill targets')
        rule = SKILL_TARGET_CATALOG[spec.target_rule_id]
        healing = 0 in rule.target_types and 1 in rule.target_relations
        if not healing and 1 in rule.target_relations:
            raise SkillCastError(8, 'skill requires an allied structure')
        if healing:
            allies=self.s.ally_targets(now)
            ally_by_id={tid:(apos,asess) for tid,apos,_,asess in allies}
            if request.skill_id==38 or spec.use_type==1:
                if request.targets:
                    target = request.targets[0]
                    key = (target.actor_kind, target.target_id)
                else:
                    key = self.locked_target or (1, self.s.character.char_id)
                if key[0] != 1 or key[1] not in ally_by_id:
                    raise SkillCastError(8, 'healing beam needs a living allied target')
                apos, recipient = ally_by_id[key[1]]
                if (math.hypot(pos[0]-apos[0],pos[2]-apos[2]) > spec.attack_radius+2.0
                        or abs(pos[1]-apos[1]) > 6.5):
                    raise SkillCastError(8, 'healing beam target is out of range')
                heal_sessions = [recipient]
            else:
                # AoE heal (e.g. Priest skill 10): heal self and closest in-range teammates up to max_target_num.
                in_range_ranked=[]
                for tid,apos,_hp,asess in allies:
                    horiz=math.hypot(pos[0]-apos[0],pos[2]-apos[2])
                    if horiz<=spec.attack_radius+1.5 and abs(pos[1]-apos[1])<=6.5:
                        in_range_ranked.append((tid!=self.s.character.char_id,horiz,asess))
                in_range_ranked.sort(key=lambda item: (item[0], item[1]))
                heal_sessions=[item[2] for item in in_range_ranked[:max(1,spec.max_target_num)]] or [self.s]
            frames=[build_attack_result(self.s.character.char_id,request.skill_id,
                (),skill_level=request.skill_level,origin=(pos[0],pos[2])).encode()]
            frames.extend(self._stop_beam())
            if request.skill_id == 38:
                tid = heal_sessions[0].character.char_id
                if tid != self.s.character.char_id:
                    frames.append(AddBuffFrame(self.s.character.char_id, 344, tid).encode())
                    self.active_beam = (38, tid, now + 1000)
            heal_amt=self.amount(request.skill_level)
            for asess in heal_sessions:
                frames.extend(self._heal(request.skill_id,request.skill_level,heal_amt,target_sess=asess))
            self._commit(spec,now)
            return frames

        if request.skill_id == 19:
            hy = self.s.ground.height_at(request.origin_x, request.origin_z, pos[1], vertical_window=6.0)
            if hy is None:
                raise SkillCastError(3, 'knight slash has no supported landing')
            pos = (request.origin_x, hy, request.origin_z)
        requested_ids={t.target_id for t in request.targets if t.actor_kind==1}
        hit_enemies=[]
        for tid,tpos,_thp,tsess in self.s.enemy_targets(now):
            if (0 not in rule.target_types or not set(rule.target_relations).intersection((0, 2))
                    or spec.max_target_num == 0):
                continue
            horiz=math.hypot(pos[0]-tpos[0],pos[2]-tpos[2])
            if request.skill_id == 4 or is_bomber_direct:
                horiz=min(horiz,math.hypot(request.origin_x-tpos[0],request.origin_z-tpos[2]))
            vert=abs(pos[1]-tpos[1])
            if not (horiz<=spec.attack_radius+(0 if request.skill_id == 19 else 1.5) and vert<=6.5):
                continue
            selected=(tid in requested_ids)
            locked=(self.locked_target==(1,tid))
            is_aoe_or_bomber = spec.attack_type == 3 or is_bomber_direct
            if not is_aoe_or_bomber:
                # Explicit packet targets always supersede stale lock state so
                # switching/retargeting never hits the previously locked enemy.
                if request.targets:
                    if not selected:
                        continue
                elif self.locked_target is not None:
                    if not locked:
                        continue
            drain_auto=(request.skill_id==39 and not request.targets and self.locked_target is None)
            if selected or locked or drain_auto or is_aoe_or_bomber:
                hit_enemies.append((horiz,tid,tsess))
        hit_enemies.sort(key=lambda item: item[0])
        hit_enemies=hit_enemies[:max(1,spec.max_target_num)]
        hit=bool(hit_enemies)
        frames=[build_attack_result(self.s.character.char_id,request.skill_id,
            tuple(tid for _,tid,_ in hit_enemies),skill_level=request.skill_level,
            origin=(request.origin_x,request.origin_z) if (request.skill_id in (4,17) or is_bomber_direct) else (pos[0],pos[2])).encode()]
        frames.extend(self._stop_beam())
        if hit:
            base_amt=20 if request.skill_id==4 else self.amount(request.skill_level)
            atk_scale = float(self.s.profession_attack_multiplier()) if hasattr(self.s, 'profession_attack_multiplier') else 1.0
            amount=max(1, int(round(base_amt * atk_scale)))
            if request.skill_id == 39:
                _, primary_tid, primary_sess = hit_enemies[0]
                before_hp = self.s.bot_hp if primary_sess is None else primary_sess.main_hp
            for _,tid,tsess in hit_enemies:
                frames.extend(self._damage_target(spec,request.skill_level,amount,now,tsess))
            if request.skill_id==39:
                after_hp = self.s.bot_hp if primary_sess is None else primary_sess.main_hp
                if after_hp < before_hp:
                    frames.extend(self._heal(39,1,5))
                if after_hp > 0:
                    target_buffs=self.buffs if primary_sess is None else primary_sess.incoming_buffs
                    frames.append(AddBuffFrame(self.s.character.char_id,345,primary_tid).encode())
                    if 345 not in target_buffs:
                        frames.append(AddBuffFrame(primary_tid,345,self.s.character.char_id).encode())
                        target_buffs[345]=Buff(now+10000,now+1000,39,1,False,self.s.character.char_id)
                    else:
                        target_buffs[345]=replace(target_buffs[345],expires=max(target_buffs[345].expires,now+10000))
                    self.active_beam=(39,primary_tid,now+1000)
        if request.skill_id in (17, 18):
            # Native StatusBase 14 / 1500 / 1501 / 1502 + sprintSpdRate01 (+65%..+89% move speed burst).
            self._start_knight_sprint(now, request.skill_level, 1500 if request.skill_id == 17 else 2500, frames)
        if is_bomber_direct and getattr(self.s, 'mechanisms', None) is not None:
            # Native EngineCore.dll LittleBomb throw sequence (0x101e7f20 S2C 04/12 -> 0x1021d050 Character::OnThrow
            # -> 0x1028ebc0 LittleBomb::OnThrow using config.ini [littlebomb01..07]):
            #   1. S2C 08/02 plays throw animation & hides hand bomb (littlebombhidetime)
            #   2. S2C 04/1f attaches kind=2 LittleBomb NPC (16003 / 16010..16015) to Character+0x104..0x10c
            #   3. S2C 04/12 instantiates & physically throws the LittleBomb in a parabolic arc; client reports C2S 04/61 on impact.
            #   CRITICAL (0x1028f0d9..0x1028f1a9): 04/12's (target_kind, target_id) is the OPTIONAL ENEMY TARGET
            #   to home onto (0, 0 = free throw along dir using config.ini throwpower/throwaxaf). Passing the bomb's
            #   own instance_id causes delta=0 so the bomb drops dead at the caster's feet!
            try:
                from server.myhero_battle_mechanisms_runtime import LITTLE_BOMB_BASE_IDS, LITTLE_BOMB_CHARGE_SPECS
                from server.myhero_world_resource_codec import (
                    OBJECT_KIND_NPC,
                    encode_carry_attach,
                    encode_carry_throw,
                )
            except ModuleNotFoundError:
                from myhero_battle_mechanisms_runtime import LITTLE_BOMB_BASE_IDS, LITTLE_BOMB_CHARGE_SPECS
                from myhero_world_resource_codec import (
                    OBJECT_KIND_NPC,
                    encode_carry_attach,
                    encode_carry_throw,
                )
            tier = max(1, min(7, int(request.skill_level)))
            bomb_spec = LITTLE_BOMB_CHARGE_SPECS[tier]
            bomb_base_id = LITTLE_BOMB_BASE_IDS.get(tier, 16003)
            # Determine throw direction: locked/requested enemy -> aimed 08/01 point -> facing yaw.
            dir_x, dir_z = self.s.main_facing_xz() if hasattr(self.s, 'main_facing_xz') else (1.0, 0.0)
            aim_target_id = 0
            aim_target = None
            for tid, tpos, _thp, _tsess in self.s.enemy_targets(now):
                if (request.targets and tid in requested_ids) or (not request.targets and self.locked_target == (1, tid)):
                    aim_target_id = int(tid)
                    aim_target = tpos
                    break
            aim_kind = 1 if aim_target_id else 0
            if aim_target is None and self.s.map_id == 801:
                npc_id = next((t.target_id for t in request.targets if t.actor_kind == 2), None)
                if not request.targets and self.locked_target and self.locked_target[0] == 2:
                    npc_id = self.locked_target[1]
                npc = getattr(self.s.special, 'npcs', {}).get(npc_id)
                if npc is not None and npc.hp > 0:
                    aim_kind, aim_target_id, aim_target = 2, npc_id, npc.position
            if aim_target is not None:
                adx = aim_target[0] - pos[0]
                adz = aim_target[2] - pos[2]
                adist = math.hypot(adx, adz)
                if adist > 0.25:
                    dir_x, dir_z = adx / adist, adz / adist
            else:
                odx = request.origin_x - pos[0]
                odz = request.origin_z - pos[2]
                odist = math.hypot(odx, odz)
                if odist > 0.35:
                    dir_x, dir_z = odx / odist, odz / odist
            est_dist = float(bomb_spec.get("est_dist", 9.0))
            land_x = pos[0] + dir_x * est_dist
            land_z = pos[2] + dir_z * est_dist
            land_y = self.s.ground.height_at(land_x, land_z, pos[1], vertical_window=10.0)
            land_pos = (land_x, pos[1] if land_y is None else land_y, land_z)
            bomb, _ = self.s.mechanisms.place_charged_little_bomb(
                self.s.character.char_id,
                self.s.camp,
                land_pos,
                tier,
                now,
                fuse_ms=2000,
                emit_spawn_frame=False,
            )
            frames.append(
                encode_carry_attach(
                    self.s.character.char_id,
                    bomb.instance_id,
                    bomb_base_id,
                    carried_kind=OBJECT_KIND_NPC,
                    carry_variant=self.s.camp,
                )
            )
            frames.append(
                encode_carry_throw(
                    self.s.character.char_id,
                    (dir_x, dir_z),
                    (pos[0], pos[1], pos[2]),
                    target_kind=aim_kind,
                    target_id=aim_target_id,
                )
            )
        if request.skill_id==17:
            hy=self.s.ground.height_at(request.origin_x,request.origin_z,pos[1],vertical_window=6.0)
            if hy is not None:
                self.s.main_position=(request.origin_x,hy,request.origin_z)
                self.s.main_motion=None
        elif request.skill_id == 19:
            self.s.main_position = pos
            self.s.main_motion = None
        self._commit(spec,now)
        if request.skill_id == 17:
            self._knight_dash = (now, request.origin_x, request.origin_z)
        return frames

    def missile(self,request):
        spec,now,pos=self._validate_cast(request.skill_id,request.skill_level,(request.origin_x,request.origin_z),
                                         recent_window_ms=500)
        if spec.attack_type!=2:raise ValueError('skill does not fire missiles')
        if not math.isfinite(request.origin_y) or abs(request.origin_y-pos[1])>8.0:
            raise ValueError('missile origin height differs from caster')
        if not 1<=len(request.target_positions)<=max(1,spec.max_target_num):
            raise ValueError('invalid missile count for skill level')
        for target in request.target_positions:
            if (any(not math.isfinite(x) for x in target) or abs(target[1]-pos[1])>64
                    or math.hypot(target[0]-pos[0],target[2]-pos[2])>spec.throw_distance+spec.attack_radius+2):
                raise ValueError('missile target exceeds native skill range')
        frames=[StartMissileFrame(self.s.character.char_id,request.skill_id,request.target_positions,
            (request.origin_x,request.origin_y,request.origin_z),request.skill_level,int(request.has_locked_target)).encode()]
        speed=SKILL_LEVEL_ROWS[(request.skill_id,request.skill_level)]['FlyHSpeed']
        pending=[Missile(now+max(1,int(math.dist(pos,t)/max(1,speed)*1000)),request.skill_id,
                         request.skill_level,tuple(t)) for t in request.target_positions]
        frames.extend(self._stop_beam())
        self.missiles.extend(pending)
        self._recent_missile=(request.skill_id,request.skill_level,now)
        self._commit(spec,now)
        return frames

    def bot_controlled(self,now):
        return any(b.expires>now and (sid in range(317,339) or sid in (346,1010,1011)) for sid,b in self.buffs.items())

    def poll(self,now):
        frames=[]
        for missile in tuple(self.missiles):
            if missile.at>now:continue
            spec=get_skill_level(missile.skill_id,missile.level)
            if self.s.active:
                impact_hits=[]
                for tid,tpos,_thp,tsess in self.s.enemy_targets(now):
                    dist=math.hypot(tpos[0]-missile.target[0],tpos[2]-missile.target[2])
                    if dist<=max(2.0,spec.attack_radius+0.5) and abs(tpos[1]-missile.target[1])<=6.5:
                        impact_hits.append((dist,tsess))
                impact_hits.sort(key=lambda item: item[0])
                atk_scale = float(self.s.profession_attack_multiplier()) if hasattr(self.s, 'profession_attack_multiplier') else 1.0
                mdmg = max(1, int(round(self.amount(missile.level) * atk_scale)))
                for _,tsess in impact_hits[:max(1,spec.max_target_num)]:
                    frames.extend(self._damage_target(spec,missile.level,mdmg,now,tsess))
            self.missiles.remove(missile)
        if (getattr(self.s, '_knight_sprint_until_ms', 0)
                and now >= int(self.s._knight_sprint_until_ms)):
            self._stop_knight_sprint(now, frames)
        if self.active_beam is not None:
            bsid, btid, bnext = self.active_beam
            pos = self.s.main_position_at(now)
            healing = bsid == 38
            targets = self.s.ally_targets(now) if healing else self.s.enemy_targets(now)
            entry = next((r for r in targets if r[0] == btid), None)
            spec = get_skill_level(bsid, 1)
            princess_carrying = (
                self.s.special.carried_for(self.s.character.char_id) is not None
                if (self.s.mode_type == 1 and self.s.special is not None and hasattr(self.s.special, 'carried_for'))
                else (self.s.mode_type == 1 and self.s.special is not None and self.s.special.carried is not None)
            )
            harvest_carrying = (
                self.s.harvest.carried_for(self.s.character.char_id) is not None
                if (self.s.harvest is not None and hasattr(self.s.harvest, 'carried_for'))
                else (self.s.harvest is not None and self.s.harvest.carried is not None)
            )
            mode_locked = (
                self.s.mode_type == 4
                or (self.s.map_id == 401 and self.s.special is not None and not self.s.special.combat_ready)
                or princess_carrying
                or harvest_carrying
            )
            if (not self.s.active or self.s.closed or self.s.main_hp <= 0 or entry is None
                    or self.s.is_controlled(now) or mode_locked
                    or bsid not in self.s.main_loadout.skill_ids
                    or math.hypot(pos[0]-entry[1][0], pos[2]-entry[1][2]) > spec.attack_radius + 2.0
                    or abs(pos[1]-entry[1][1]) > 6.5):
                frames.extend(self._stop_beam())
            elif now >= bnext:
                if healing:
                    frames.extend(self._heal(38, 1, self.amount(1), target_sess=entry[3]))
                else:
                    target_sess = entry[3]
                    before_hp = self.s.bot_hp if target_sess is None else target_sess.main_hp
                    frames.extend(self._damage_target(spec, 1, 6, now, target_sess, grant_status=False))
                    after_hp = self.s.bot_hp if target_sess is None else target_sess.main_hp
                    if after_hp < before_hp:
                        frames.extend(self._heal(39, 1, 5))
                    if self.active_beam is not None:
                        target_buffs = self.buffs if target_sess is None else target_sess.incoming_buffs
                        if 345 in target_buffs:
                            target_buffs[345] = replace(target_buffs[345], expires=max(target_buffs[345].expires, now + 10000))
                if self.active_beam is not None:
                    self.active_beam = (bsid, btid, now + 1000)
        for sid,buff in tuple(self.buffs.items()):
            if not self.s.active:break
            if self.s.bot_hp<=0:
                self.buffs.pop(sid,None);continue
            if now>=buff.expires:
                frames.append(DelBuffFrame(self.s.bot_id,sid).encode());self.buffs.pop(sid,None)
            elif buff.burn and now>=buff.next_tick:
                burn_dmg=max(5, 5 + int(buff.level))
                frames.extend(self._damage(get_skill_level(buff.skill_id,buff.level),buff.level,burn_dmg,now,grant_status=False))
                if sid in self.buffs:self.buffs[sid]=replace(buff,next_tick=now+1000)
        slowed=any(sid in range(339,344) or sid in (1503,1013) for sid in self.buffs)
        if slowed != self._bot_slowed:
            self._bot_slowed = slowed
            new_speed = self.base_bot_speed * (0.6 if slowed else 1.0)
            self.s.bot.policy=replace(self.s.bot.policy,move_speed=new_speed)
            if self.s.bot_hp > 0:
                frames.append(encode_sod_float_update(self.s.bot_id, new_speed))
        return frames

    def clear_cast(self):
        self._knight_dash = None
        self.charge=None

    def close(self):
        if self.active_beam is not None and self.active_beam[0] == 39 and self.s.shared_world is not None:
            tid = self.active_beam[1]
            stop_frames = self._stop_beam()
            tsess = self.s.shared_world.sessions.get(tid)
            if tsess is not None and not tsess.closed:
                target_dels = [f for f in stop_frames if f[:2] == b'\x08\x09' and int.from_bytes(f[2:6], 'little') == tid]
                if target_dels:
                    tsess._pending_terrain_frames.extend(target_dels)
        self.clear_cast();self.missiles.clear();self.buffs.clear()
        self.locked_target=None;self.active_beam=None;self._bot_slowed=False
