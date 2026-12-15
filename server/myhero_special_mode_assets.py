"""Strict, import-safe loader for independently exported special-mode and extra-map terrain."""
from pathlib import Path
import hashlib, json, math

try:
    from server.myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE
    from server.myhero_item_equip_message_catalog import ITEM_BASE_CATALOG, EQUIP_BASE_CATALOG
    from server.myhero_battle_world import BattleWorldLayout, WorldNpc
except ModuleNotFoundError:
    from myhero_ground import BattleGround, NATIVE_PLAYER_GROUND_CLEARANCE  # type: ignore[no-redef]
    from myhero_item_equip_message_catalog import ITEM_BASE_CATALOG, EQUIP_BASE_CATALOG  # type: ignore[no-redef]
    from myhero_battle_world import BattleWorldLayout, WorldNpc  # type: ignore[no-redef]


class SpecialModeAssets:
    def __init__(self, path):
        path = Path(path).resolve()
        data = json.loads(path.read_text(encoding='utf-8-sig'))
        if data.get('schema_version') != 1 or data.get('enabled') is not True:
            raise ValueError('special modes profile disabled')
        self.grounds = {}
        self.maps = {}
        self.extra_maps = {}
        self.extra_layouts = {}
        self.environments = {}
        self.policy = data['local_policy']
        self.zombie_weapon = data['zombie_weapon']
        equip = EQUIP_BASE_CATALOG[22]
        item = ITEM_BASE_CATALOG[22]
        if ((equip.profession_id, equip.profession_level, equip.equip_pos) != (51, 1, 129)
                or self.zombie_weapon != {'item_id': 22, 'jbo': item.zombie_obj_file}
                or not item.zombie_obj_file):
            raise ValueError('zombie weapon/model differs from the recovered item/equipment catalog')
        for mid, scene in ((301, 'rest_cake.osm'), (401, 'jiangshisenlin.osm')):
            row = data['maps'][str(mid)]
            collision = Path(row['collision_file']).resolve()
            if not collision.is_relative_to(path.parent) or row['scene'] != scene:
                raise ValueError('special collision path/scene mismatch')
            if hashlib.sha256(collision.read_bytes()).hexdigest() != row['collision_sha256']:
                raise ValueError('special collision identity differs')
            ground = BattleGround.load(collision, map_id=mid, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
            for key in ('main_spawn', 'bot_spawn', *(['cake_position'] if mid == 301 else [])):
                point = row[key]
                if len(point) != 3 or any(type(v) not in (int, float) or not math.isfinite(v) for v in point):
                    raise ValueError('special spawn is invalid')
                y = ground.height_at(point[0], point[2], point[1], vertical_window=.05)
                if y is None:
                    raise ValueError('special spawn has no collision support')
            self.grounds[mid] = ground
            self.maps[mid] = row
        expected = {
            'zombie_ready_seconds': 10, 'zombie_round_seconds': 240, 'zombie_between_rounds_seconds': 3,
            'princess_throne_hold_seconds': 15, 'princess_drop_reset_seconds': 30,
            'cake_initial_cream': 10, 'cake_cycle_seconds': 10, 'cake_exp_per_cream': 20,
        }
        if self.policy != expected:
            raise ValueError('special mode policy requires a reviewed version')

        # Optionally load validated extra playable battle maps if sibling extra_maps.json exists.
        extra_path = path.parent / 'extra_maps.json'
        if extra_path.is_file():
            extra_data = json.loads(extra_path.read_text(encoding='utf-8-sig'))
            if extra_data.get('schema_version') != 1:
                raise ValueError('unsupported extra_maps schema_version')
            ground_by_file: dict[Path, BattleGround] = {}
            for mid, row in sorted((int(k), v) for k, v in extra_data.get('maps', {}).items()):
                if mid in (1, 301, 401, 501):
                    continue
                collision = Path(row['collision_file']).resolve()
                if not collision.is_relative_to(path.parent):
                    raise ValueError('extra map collision path escapes runtime directory')
                if hashlib.sha256(collision.read_bytes()).hexdigest() != row['collision_sha256']:
                    raise ValueError(f'extra map {mid} collision identity differs')
                ground = ground_by_file.get(collision)
                if ground is None:
                    ground = BattleGround.load(collision, map_id=None, actor_height_offset=NATIVE_PLAYER_GROUND_CLEARANCE)
                    ground_by_file[collision] = ground
                for key in ('main_spawn', 'bot_spawn'):
                    point = row[key]
                    if len(point) != 3 or any(type(v) not in (int, float) or not math.isfinite(v) for v in point):
                        raise ValueError(f'extra map {mid} spawn is invalid')
                    if ground.height_at(point[0], point[2], point[1], vertical_window=.05) is None:
                        raise ValueError(f'extra map {mid} spawn has no collision support')
                self.grounds[mid] = ground
                self.extra_maps[mid] = row

        # Optionally load collision-verified local compatibility layouts for extra battle maps.
        layouts_path = path.parent / 'extra_map_layouts.v1.json'
        if layouts_path.is_file():
            layouts_data = json.loads(layouts_path.read_text(encoding='utf-8-sig'))
            if layouts_data.get('schema_version') != 1:
                raise ValueError('unsupported extra_map_layouts schema_version')
            if layouts_data.get('enabled', True) is not False:
                for mid_str, lrow in layouts_data.get('maps', {}).items():
                    mid = int(mid_str)
                    if mid not in self.extra_maps:
                        continue
                    if lrow.get('collision_sha256') != self.extra_maps[mid]['collision_sha256']:
                        raise ValueError(f'extra map {mid} layout collision_sha256 mismatch')
                    npcs = []
                    for obj in lrow.get('objects', ()):
                        # Legacy v1 stores yaw inside a five-element array.
                        yaw = obj.get('yaw')
                        if isinstance(yaw, list):
                            if len(yaw) != 5:
                                raise ValueError(f'extra map {mid} invalid yaw tuple')
                            yaw = yaw[1]
                        npc = WorldNpc(
                            instance_id=int(obj['instance_id']),
                            base_id=int(obj['base_npc_id']),
                            camp=int(obj['camp']),
                            position=tuple(float(v) for v in obj['position']),
                            wire_values=(0, 0.0, 0, 0, 0),
                            yaw=yaw,
                            kind=str(obj['kind']),
                            initial_hp=obj.get('initial_hp'),
                        )
                        npc.spawn_frame()
                        npcs.append(npc)
                    self.extra_layouts[mid] = BattleWorldLayout(
                        map_id=mid,
                        objects=tuple(npcs),
                        policy=str(lrow.get('policy', 'LOCAL_COMPATIBILITY_EXTRA_MAP_LAYOUT')),
                        source_sha256=lrow['collision_sha256'],
                    )

        # Optionally load verified native water-surface environments for extra/special maps
        # from sibling myhero_map_environment_candidates_v1/*.json.
        env_dir = path.parent.parent / 'myhero_map_environment_candidates_v1'
        if env_dir.is_dir():
            try:
                from server.myhero_environment import MapEnvironment
            except ModuleNotFoundError:
                from myhero_environment import MapEnvironment
            for env_file in sorted(env_dir.glob('*.json')):
                if env_file.name == 'catalog.json':
                    continue
                try:
                    raw_env = json.loads(env_file.read_text(encoding='utf-8-sig'))
                    if not raw_env.get('water_surfaces'):
                        continue
                    env_obj = MapEnvironment.load(env_file, allow_candidate=True)
                    for emid in env_obj.map_ids:
                        self.environments[int(emid)] = env_obj
                except Exception:
                    continue

    def map_profile(self, map_id: int) -> dict | None:
        return self.maps.get(map_id) or self.extra_maps.get(map_id)

    def ground_for_map(self, map_id: int):
        return self.grounds.get(map_id)

    def world_layout_for_map(self, map_id: int):
        return self.extra_layouts.get(map_id)

    def environment_for_map(self, map_id: int):
        return self.environments.get(map_id)
