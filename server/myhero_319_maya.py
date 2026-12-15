"""Provisional appearance-only placements for the local 3.19 acceptance profile."""
from dataclasses import dataclass
import math
import struct

from server.myhero_scene_npc_codec import encode_add_scene_npc


@dataclass(frozen=True)
class Placement:
    npc_id: int
    base_id: int
    camp: int
    x: float
    z: float
    yaw: int  # degrees about +Y, with local +Z pointing toward the production exit

    def frames(self):
        # 10274E19 looks up tableNpcBase, not SceneObj. Y comes from the client.
        yield encode_add_scene_npc(self.npc_id, self.base_id, self.camp, self.x, self.z)
        # 1027C777..1027C84B decodes XYZW and scale as uint16 / 1000 - 1.
        half = math.radians(self.yaw) / 2
        components = (0, math.sin(half), 0, math.cos(half), 1)
        yield struct.pack('<BBI5H', 4, 0x39, self.npc_id,
                          *(round(1000 * (1 + v)) for v in components))


# Only the timber platform origin is taken literally from an OSM entity.
# Other origins fit the courtyard paving and dungeon openings. These are
# test positions, not recovered original server coordinates or saved user edits.
TRIAL = (
    Placement(0x31900301, 11000, 1, -76, -24, 90),
    Placement(0x31900302, 11008, 1, -76, -14, 90),
    Placement(0x31900303, 11001, 1, -54, -24, -90),
    Placement(0x31900304, 14002, 1, -38.58, -10.10, 0),
    Placement(0x31900305, 11000, 2, 78, -24, -90),
    Placement(0x31900306, 11008, 2, 78, -14, -90),
    Placement(0x31900307, 11001, 2, 56, -24, 90),
    Placement(0x31900308, 14002, 2, 40.94, -9.80, 0),
    Placement(0x31900309, 12000, 0, 1.2903194, 31.157583, 0),
)


def preview_frames(map_id, mode):
    if (map_id, mode) not in ((3, 1), (503, 8)):
        return []
    return [frame for placement in TRIAL for frame in placement.frames()]
