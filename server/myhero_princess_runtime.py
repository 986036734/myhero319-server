"""Local solo rescue rules over native NPC carry and Princess HUD frames.

Dynamic prison/throne points, 15s victory hold and 30s drop return are explicit
compatibility policy. They are not recovered original server placements/rules.
"""
from dataclasses import dataclass,replace
import math
try:
    from server.myhero_battle_world import WorldNpc
    from server.myhero_scene_npc_codec import NpcHpUpdate,encode_remove_scene_npc
    from server.myhero_world_resource_codec import CarryAttachCommand,CarryClearCommand,CarryPutDownCommand,encode_carry_throw
    from server.myhero_special_modes_codec import PrincessInitStateS2C,PrincessStateS2C,TeamResourceSnapshotS2C
except ModuleNotFoundError:
    from myhero_battle_world import WorldNpc
    from myhero_scene_npc_codec import NpcHpUpdate,encode_remove_scene_npc
    from myhero_world_resource_codec import CarryAttachCommand,CarryClearCommand,CarryPutDownCommand,encode_carry_throw
    from myhero_special_modes_codec import PrincessInitStateS2C,PrincessStateS2C,TeamResourceSnapshotS2C

@dataclass(frozen=True)
class PrincessWeightSpec:
    stage: int
    base_id: int
    throw_power: float
    eat_distance: float
    carry_speed_scale: float = 0.80


# Verified from config.ini [princess1..4] + NpcBase 13000..13003
PRINCESS_WEIGHT_STAGES: dict[int, PrincessWeightSpec] = {
    1: PrincessWeightSpec(1, 13000, 13.0, 2.0, 0.80),
    2: PrincessWeightSpec(2, 13001, 11.0, 2.5, 0.70),
    3: PrincessWeightSpec(3, 13002, 9.0, 3.5, 0.60),
    4: PrincessWeightSpec(4, 13003, 7.0, 5.0, 0.50),
}
PRINCESS_SLIM_INTERVAL_MS = 20_000
PRINCESS_PROTECT_DURATION_MS = 10_000


@dataclass(frozen=True)
class Princess:
    camp:int
    npc:WorldNpc
    state:int=1
    return_at:int=0
    win_at:int=0
    weight_stage:int=1
    slim_at:int=0
    protect_until:int=0

class PrincessRuntime:
    def __init__(self,session):
        self.s=session
        self.sessions: dict[int, object] = {session.character.char_id: session}
        self._carried_by: dict[int, int] = {}
        self.next_id=0x57010000;self.last_hud=-1
        def point(x,z,ref_y=12.0):
            y=session.ground.height_at(x,z,ref_y,vertical_window=50)
            if y is None:raise ValueError('princess point has no original collision support')
            return (x,y,z)
        self._norm_min_x = -140.0
        self._norm_span_x = 280.0
        if getattr(session, 'map_id', 1) == 1:
            # Aligned directly to miwusenlin.osm static landmark meshes:
            # dx_001_dilaofool_A/B (prisons) & dx_001_wangzuoqu_B/R (thrones).
            self.prisons={1:point(-104.52593,18.219917,12.2),2:point(104.51867,18.237974,12.2)}
            self.thrones={1:point(-86.270119,-45.778183,26.2),2:point(86.158569,-45.029716,26.2)}
        else:
            # Collision-verified symmetric base anchors for all extra ModeType=1 Princess maps (2..8).
            p1 = tuple(session.main_position)
            p2 = tuple(session.bot.position)
            def safe_near(base_pos, dx, dz):
                for scale in (1.0, 0.5, 0.25, 0.0):
                    tx, tz = base_pos[0] + dx * scale, base_pos[2] + dz * scale
                    y = session.ground.height_at(tx, tz, base_pos[1], vertical_window=20.0)
                    if y is not None:
                        return (tx, y, tz)
                return base_pos
            self.prisons = {1: safe_near(p1, -4.0, 4.0), 2: safe_near(p2, 4.0, 4.0)}
            self.thrones = {1: safe_near(p1, -2.0, -4.0), 2: safe_near(p2, 2.0, -4.0)}
            xs = [p1[0], p2[0], self.prisons[1][0], self.prisons[2][0], self.thrones[1][0], self.thrones[2][0]]
            lo, hi = min(xs) - 20.0, max(xs) + 20.0
            self._norm_min_x = lo
            self._norm_span_x = max(10.0, hi - lo)
        self.princesses={}
        for camp in (1,2):
            self.next_id+=1
            # Native CarryEligibility (0x1028e707) calls Npc::GetHp() (vtable+0x70) and rejects hp==0.
            npc=WorldNpc(self.next_id,13000,camp,self.prisons[3-camp],(0,0.,0,0,0),'princess',initial_hp=100)
            npc.spawn_frame();self.princesses[camp]=Princess(camp,npc)

    def register_session(self, session) -> None:
        self.sessions[session.character.char_id] = session

    def unregister_session(self, char_id: int) -> None:
        self.sessions.pop(char_id, None)

    @property
    def carried(self) -> int | None:
        cid = self.s.character.char_id
        if cid in self._carried_by:
            return self._carried_by[cid]
        return next(iter(self._carried_by.values()), None)

    @carried.setter
    def carried(self, value: int | None) -> None:
        self._carried_by.clear()
        if value is not None:
            self._carried_by[self.s.character.char_id] = value

    def carried_for(self, char_id: int) -> int | None:
        return self._carried_by.get(char_id)

    def carrier_of(self, princess_camp: int) -> int | None:
        for cid, pcamp in self._carried_by.items():
            if pcamp == princess_camp:
                return cid
        return None

    def norm(self, p):
        return min(1.0, max(0.0, (p[0] - self._norm_min_x) / self._norm_span_x))

    def hud(self,now):
        red,blue=self.princesses[2],self.princesses[1]
        def position(p):
            carrier_id = self.carrier_of(p.camp)
            if carrier_id is not None and carrier_id in self.sessions:
                return self.sessions[carrier_id].main_position_at(now)
            return p.npc.position
        return PrincessInitStateS2C(red.state,self.norm(position(red)),blue.state,self.norm(position(blue)),
            max(0,(red.win_at-now+999)//1000) if red.win_at else 0,
            max(0,(blue.win_at-now+999)//1000) if blue.win_at else 0,15).encode()

    def initial_frames(self, *, now=None, actor_camp: int | None = None):
        ts = self.s.now_ms() if now is None else now
        camp_byte = int(actor_camp if actor_camp is not None else (getattr(self.s, 'camp', 1) or 1))
        if camp_byte not in (1, 2):
            camp_byte = 1
        wood, stone = (0, 0)
        construction = getattr(self.s, 'construction', None)
        if construction is not None and hasattr(construction, 'resources_for'):
            wood, stone = construction.resources_for(camp_byte)
        frames = []
        for p in self.princesses.values():
            if self.carrier_of(p.camp) is None:
                frames.append(p.npc.spawn_frame())
                frames.append(NpcHpUpdate(p.npc.instance_id, p.npc.initial_hp or 100).encode())
        # CRITICAL (EngineCore 0x100b8207 -> SODM+0xe8 @ 0x101e8f50):
        # S2C 0e/0b byte[2] calls MainPlayer::SetCamp(byte[2]). Passing 0 overwrites
        # MainPlayer.camp to 0, breaking MainPlayer::OnKeyE (0x10297044) friendly/enemy
        # princess camp matching and blocking E-pickup on BOTH princesses!
        frames.append(TeamResourceSnapshotS2C(camp_byte, int(wood), int(stone)).encode())
        frames.append(self.hud(ts))
        return frames

    def hot_join_frames(self, char_id: int, remaining_sec: int) -> list[bytes]:
        _ = remaining_sec
        actor = self.sessions.get(char_id, self.s)
        camp_byte = int(getattr(actor, 'camp', 1) or 1)
        if camp_byte not in (1, 2):
            camp_byte = 1
        wood, stone = (0, 0)
        construction = getattr(actor, 'construction', None)
        if construction is not None and hasattr(construction, 'resources_for'):
            wood, stone = construction.resources_for(camp_byte)
        return [
            TeamResourceSnapshotS2C(camp_byte, int(wood), int(stone)).encode(),
            self.hud(self.s.now_ms()),
        ]

    def relocate_anchor(self, anchor_kind: str, camp: int, position: tuple[float, float, float], now: int) -> list[bytes]:
        """Relocate a prison or throne anchor live (used by Map Editor Plugin)."""
        camp = int(camp)
        if camp not in (1, 2):
            raise ValueError('camp must be 1 (blue) or 2 (red)')
        pos = (float(position[0]), float(position[1]), float(position[2]))
        frames: list[bytes] = []
        if anchor_kind == 'prison':
            self.prisons[camp] = pos
            # Camp C's prison holds the ENEMY princess (3 - C).
            held_camp = 3 - camp
            p = self.princesses.get(held_camp)
            if p is not None and p.state == 1 and self.carrier_of(held_camp) is None:
                frames.append(encode_remove_scene_npc(p.npc.instance_id))
                frames.extend(self._place(held_camp, pos, 1, now))
                frames.append(self.hud(now))
        elif anchor_kind == 'throne':
            self.thrones[camp] = pos
            p = self.princesses.get(camp)
            if p is not None and p.state == 4 and self.carrier_of(camp) is None:
                frames.append(encode_remove_scene_npc(p.npc.instance_id))
                frames.extend(self._place(camp, pos, 4, now))
                frames.append(self.hud(now))
        else:
            raise ValueError('anchor_kind must be prison or throne')
        return frames

    def pickup(self,request,*,actor_session=None):
        if request.obj_kind!=2:return None
        p=next((p for p in self.princesses.values() if p.npc.instance_id==request.obj_id),None)
        if p is None:return None
        actor = actor_session or self.s
        cid = actor.character.char_id
        self.sessions[cid] = actor
        if self.carrier_of(p.camp) is not None:
            raise ValueError('princess is already being carried')
        harvest_carrying = (
            actor.harvest.carried_for(cid) is not None
            if (actor.harvest is not None and hasattr(actor.harvest, 'carried_for'))
            else (actor.harvest is not None and actor.harvest.carried is not None)
        )
        if self.carried_for(cid) is not None or harvest_carrying:
            raise ValueError('already carrying an object')
        if p.state==4 and p.camp==actor.camp:raise ValueError('friendly princess is already on the throne')
        now = actor.now_ms()
        actor_pos = actor.main_position_at(now)
        if math.hypot(actor_pos[0]-p.npc.position[0], actor_pos[2]-p.npc.position[2]) > 5.0 or abs(actor_pos[1]-p.npc.position[1]) > 5.5:
            raise ValueError('princess is outside carry reach')
        frames=[encode_remove_scene_npc(p.npc.instance_id),
            CarryAttachCommand(cid,p.npc.instance_id,2,p.npc.base_id,p.camp).encode(),
            PrincessStateS2C(p.camp,3 if p.camp==actor.camp else 2,self.norm(p.npc.position)).encode()]
        self.princesses[p.camp]=replace(p,state=3 if p.camp==actor.camp else 2,return_at=0,win_at=0)
        self._carried_by[cid]=p.camp;actor.activity_count+=1
        if hasattr(actor, '_apply_speed_sync'):
            actor._apply_speed_sync(actor_pos, now, frames)
        return frames

    def carry_speed_scale_for(self, char_id: int) -> float:
        camp = self.carried_for(char_id)
        if camp is None:
            return 1.0
        p = self.princesses.get(camp)
        stage = p.weight_stage if p is not None else 1
        return PRINCESS_WEIGHT_STAGES[stage].carry_speed_scale

    def throw_power_for(self, camp: int) -> float:
        p = self.princesses.get(camp)
        stage = p.weight_stage if p is not None else 1
        return PRINCESS_WEIGHT_STAGES[stage].throw_power

    def protect_remaining_sec(self, camp: int, now: int) -> int:
        p = self.princesses.get(camp)
        if p is None or not p.protect_until or now >= p.protect_until:
            return 0
        return max(0, (p.protect_until - now + 999) // 1000)

    def feed_cake(self, actor_id: int, cake_obj_id: int, princess_npc_id: int, now: int) -> list[bytes]:
        """Handle ``C2S 04/13``, ``04/3e`` (Trigger 1 ``OnCakeHitPrincess`` @ ``0x100a0de0``), or ``04/64``:
        consume thrown cake and grow princess across 4 native weight stages (13000..13003)."""
        p = next((pr for pr in self.princesses.values() if pr.npc.instance_id == princess_npc_id), None)
        if p is None:
            return []
        try:
            from server.myhero_world_pickup_codec import encode_remove_non_character
            from server.myhero_battle_vfx_codec import EFFECT_BUILDING_RECEIVE, encode_object_effect
        except ModuleNotFoundError:
            from myhero_world_pickup_codec import encode_remove_non_character
            from myhero_battle_vfx_codec import EFFECT_BUILDING_RECEIVE, encode_object_effect
        next_stage = min(4, p.weight_stage + 1)
        spec = PRINCESS_WEIGHT_STAGES[next_stage]
        frames: list[bytes] = []
        if int(cake_obj_id) > 0:
            frames.append(encode_remove_non_character(int(cake_obj_id)))
            harvest = getattr(self.s, 'harvest', None)
            if harvest is not None:
                harvest.ground.pop(int(cake_obj_id), None)
                harvest._motion_origins.pop(int(cake_obj_id), None)
        if next_stage != p.weight_stage:
            new_id = self.next_id + 1
            self.next_id += 1
            new_npc = replace(p.npc, instance_id=new_id, base_id=spec.base_id, initial_hp=100)
            frames.append(encode_remove_scene_npc(p.npc.instance_id))
            frames.append(new_npc.spawn_frame())
            frames.append(NpcHpUpdate(new_npc.instance_id, 100).encode())
            frames.append(PrincessStateS2C(p.camp, p.state, self.norm(new_npc.position)).encode())
            frames.append(encode_object_effect(2, new_id, EFFECT_BUILDING_RECEIVE))
            self.princesses[p.camp] = replace(
                p,
                npc=new_npc,
                weight_stage=next_stage,
                slim_at=now + PRINCESS_SLIM_INTERVAL_MS,
            )
        else:
            frames.append(encode_object_effect(2, p.npc.instance_id, EFFECT_BUILDING_RECEIVE))
            self.princesses[p.camp] = replace(p, slim_at=now + PRINCESS_SLIM_INTERVAL_MS)
        return frames

    def _place(self,camp,position,state,now,*,reset=False):
        p=self.princesses[camp]
        stage = 1 if reset else p.weight_stage
        spec = PRINCESS_WEIGHT_STAGES[stage]
        npc=replace(p.npc,instance_id=self.next_id+1,base_id=spec.base_id,position=tuple(position),initial_hp=100)
        frames=[npc.spawn_frame(),NpcHpUpdate(npc.instance_id,100).encode(),PrincessStateS2C(camp,state,self.norm(position)).encode()]
        self.next_id+=1
        self.princesses[camp]=replace(p,npc=npc,state=state,
            weight_stage=stage,
            slim_at=(now + PRINCESS_SLIM_INTERVAL_MS) if stage > 1 else 0,
            protect_until=(now + PRINCESS_PROTECT_DURATION_MS) if state in (1, 4) else 0,
            return_at=now+30000 if state==5 else 0,win_at=now+15000 if state==4 else 0)
        return frames

    def drop(self,direction=(1.,0.),*,throw=None,forced=False,actor_session=None):
        actor = actor_session or self.s
        cid = actor.character.char_id
        camp = self.carried_for(cid)
        if camp is None:return []
        now=actor.now_ms();pos=actor.main_position_at(now)
        if throw is not None:
            if math.dist((throw.origin_x,throw.origin_y,throw.origin_z),pos)>4:raise ValueError('princess throw origin differs')
            response=encode_carry_throw(cid,direction,pos)
        elif forced:response=CarryClearCommand(cid).encode()
        else:response=CarryPutDownCommand(cid,*direction).encode()
        frames=[response,*self._place(camp,pos,5,now)]
        self._carried_by.pop(cid, None)
        if hasattr(actor, '_apply_speed_sync'):
            actor._apply_speed_sync(pos, now, frames)
        return frames

    def poll(self,now):
        frames=[]
        for cid, camp in tuple(self._carried_by.items()):
            actor = self.sessions.get(cid, self.s)
            target=self.thrones[actor.camp] if camp==actor.camp else self.prisons[actor.camp]
            pos = actor.main_position_at(now)
            if math.hypot(pos[0]-target[0], pos[2]-target[2]) <= 4.5 and abs(pos[1]-target[1]) <= 5.5:
                state=4 if camp==actor.camp else 1
                frames.extend([CarryClearCommand(cid).encode(),*self._place(camp,target,state,now)])
                self._carried_by.pop(cid, None)
                if hasattr(actor, '_apply_speed_sync'):
                    actor._apply_speed_sync(pos, now, frames)
        for camp,p in tuple(self.princesses.items()):
            if p.slim_at and p.weight_stage > 1 and now >= p.slim_at and self.carrier_of(camp) is None:
                lower = p.weight_stage - 1
                spec = PRINCESS_WEIGHT_STAGES[lower]
                new_id = self.next_id + 1
                self.next_id += 1
                new_npc = replace(p.npc, instance_id=new_id, base_id=spec.base_id, initial_hp=100)
                frames.extend([encode_remove_scene_npc(p.npc.instance_id), new_npc.spawn_frame(), NpcHpUpdate(new_npc.instance_id, 100).encode()])
                p = replace(p, npc=new_npc, weight_stage=lower, slim_at=(now + PRINCESS_SLIM_INTERVAL_MS) if lower > 1 else 0)
                self.princesses[camp] = p
            if p.return_at and now>=p.return_at:
                frames.extend([encode_remove_scene_npc(p.npc.instance_id),*self._place(camp,self.prisons[3-camp],1,now)])
            elif p.win_at and now>=p.win_at:
                frames.extend(self.s.finish(camp));return frames
        if now//1000!=self.last_hud:
            frames.append(self.hud(now));self.last_hud=now//1000
        return frames

    def close(self):
        self._carried_by.clear()
        self.sessions.clear()
