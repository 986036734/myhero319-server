"""Local collision support for server-driven opponents; no client modifications.

Consumes world-space triangles exported from the actual map. This is a limited
walking provider, not an implementation of the original server's navigation.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

# Native v3 movement capture: 290 supported floor samples show the actor root
# about 1.439m above collision floor (fixed24 quantization). A 1.44m clearance
# keeps server navigation/LOS in the same coordinate frame as the real player.
# This is measured compatibility calibration, not a recovered server constant.
NATIVE_PLAYER_GROUND_CLEARANCE = 1.44


def sub(a, b):
    return tuple(x - y for x, y in zip(a, b))


def cross(a, b):
    return (a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0])


def dot(a, b):
    return sum(x*y for x, y in zip(a, b))


class BattleGround:
    def __init__(self, triangles, *, actor_height_offset, body_radius=.35,
                 max_step=.65, max_drop=1.):
        for name, value in [('actor_height_offset', actor_height_offset),
                            ('body_radius', body_radius), ('max_step', max_step),
                            ('max_drop', max_drop)]:
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError(f'{name} must be nonnegative and finite')
        if not 1 <= len(triangles) <= 50000:
            raise ValueError('triangle count outside supported bounds')
        self.offset, self.radius = actor_height_offset, body_radius
        self.step, self.drop = max_step, max_drop
        self.triangles, self.floor, self.cells = [], set(), {}
        for points in triangles:
            if len(points) != 3 or any(len(p) != 3 for p in points):
                raise ValueError('triangle must contain three 3D points')
            if any(type(v) not in (int, float) or not math.isfinite(v) or abs(v) > 32768
                   for p in points for v in p):
                raise ValueError('invalid coordinate')
            a, b, c = [tuple(float(x) for x in p) for p in points]
            n = cross(sub(b, a), sub(c, a))
            size = math.sqrt(dot(n, n))
            if size < 1e-10:
                continue
            index = len(self.triangles)
            self.triangles.append((a, b, c))
            if n[1] / size >= .85:
                self.floor.add(index)
            lo_x, hi_x = math.floor(min(p[0] for p in points)/4), math.floor(max(p[0] for p in points)/4)
            lo_z, hi_z = math.floor(min(p[2] for p in points)/4), math.floor(max(p[2] for p in points)/4)
            if (hi_x-lo_x+1)*(hi_z-lo_z+1) > 20000:
                raise ValueError('triangle spans too many spatial cells')
            for x in range(lo_x, hi_x+1):
                for z in range(lo_z, hi_z+1):
                    self.cells.setdefault((x, z), []).append(index)

    @classmethod
    def load(cls, path, *, map_id, actor_height_offset):
        with Path(path).open('rb') as stream:
            raw = stream.read(16*1024*1024+1)
        if len(raw) > 16*1024*1024:
            raise ValueError('collision export too large')
        data = json.loads(raw)
        if (data.get('schema_version') != 1 or data.get('map_id') != map_id
                or data.get('coordinate_space') != 'world'):
            raise ValueError('collision export does not match the requested map')
        return cls(data['triangles'], actor_height_offset=actor_height_offset)

    def height_at(self, x, z, near_y, *, vertical_window=None):
        if vertical_window is not None and (not math.isfinite(vertical_window) or vertical_window < 0):
            raise ValueError('ground projection window must be nonnegative and finite')
        heights = []
        for i in self.cells.get((math.floor(x/4), math.floor(z/4)), ()):
            if i not in self.floor:
                continue
            a, b, c = self.triangles[i]
            ux, uz, vx, vz = b[0]-a[0], b[2]-a[2], c[0]-a[0], c[2]-a[2]
            determinant = ux*vz-uz*vx
            if abs(determinant) < 1e-10:
                continue
            px, pz = x-a[0], z-a[2]
            u, v = (px*vz-pz*vx)/determinant, (ux*pz-uz*px)/determinant
            if u < -1e-7 or v < -1e-7 or u+v > 1+1e-7:
                continue
            y = a[1]+u*(b[1]-a[1])+v*(c[1]-a[1])+self.offset
            lower = self.drop if vertical_window is None else vertical_window
            upper = self.step if vertical_window is None else vertical_window
            if near_y-lower <= y <= near_y+upper:
                heights.append(y)
        return min(heights, key=lambda y: abs(y-near_y)) if heights else None

    def _blocked(self, start, end):
        direction = sub(end, start)
        candidates = set()
        for x in range(math.floor(min(start[0], end[0])/4), math.floor(max(start[0], end[0])/4)+1):
            for z in range(math.floor(min(start[2], end[2])/4), math.floor(max(start[2], end[2])/4)+1):
                candidates.update(self.cells.get((x, z), ()))
        for i in candidates:
            a, b, c = self.triangles[i]
            e1, e2 = sub(b, a), sub(c, a)
            p = cross(direction, e2)
            determinant = dot(e1, p)
            if abs(determinant) < 1e-9:
                continue
            inverse = 1/determinant
            offset = sub(start, a)
            u = dot(offset, p)*inverse
            if not 0 <= u <= 1:
                continue
            q = cross(offset, e1)
            v = dot(direction, q)*inverse
            t = dot(e2, q)*inverse
            if 0 <= v and u+v <= 1 and 1e-6 < t < 1-1e-6:
                return True
        return False

    def walk_step(self, start, x, z):
        if any(not math.isfinite(v) for v in (*start, x, z)):
            raise ValueError('walking coordinates must be finite')
        distance = math.hypot(x-start[0], z-start[2])
        if distance > 4:
            return None  # Local walking segments only; never teleport across a map.
        y = start[1]
        for step in range(1, max(1, math.ceil(distance/.4))+1):
            fraction = step/max(1, math.ceil(distance/.4))
            px, pz = start[0]+(x-start[0])*fraction, start[2]+(z-start[2])*fraction
            y = self.height_at(px, pz, y)
            if y is None:
                return None
            for dx, dz in [(self.radius, 0), (-self.radius, 0), (0, self.radius), (0, -self.radius)]:
                if self.height_at(px+dx, pz+dz, y) is None:
                    return None
        sx, sz = x-start[0], z-start[2]
        perpendicular = (0, 0) if distance == 0 else (-sz/distance*self.radius, sx/distance*self.radius)
        for dx, dz in [(0, 0), perpendicular, (-perpendicular[0], -perpendicular[1])]:
            first = (start[0]+dx, start[1]-self.offset+.7, start[2]+dz)
            last = (x+dx, y-self.offset+.7, z+dz)
            if self._blocked(first, last):
                return None
        return y
