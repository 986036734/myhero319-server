"""Small server-side opponent controller, independent of the native wire codec.

The client supplies its models, animations and skills. This controller supplies
only decisions. Policy values are local test settings, not recovered official
AI. It is deliberately inactive until a battle service feeds a loaded actor,
current player position, walkable ground and verified action encoders.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Callable

Vec3 = tuple[float, float, float]
# Return an actor-root height at this XZ near the current root Y, or None when
# the movement segment is blocked/unsupported. The provider owns collision.
WalkStep = Callable[[Vec3, float, float], float | None]


def _point(value: Vec3) -> Vec3:
    if (not isinstance(value, (tuple, list)) or len(value) != 3
            or any(type(v) not in (int, float) or not math.isfinite(v) for v in value)):
        raise ValueError('position must have three finite coordinates')
    return tuple(float(v) for v in value)


@dataclass(frozen=True)
class BotPolicy:
    move_speed: float
    attack_reach: float
    attack_interval_ms: int
    max_vertical_reach: float = 1.5
    think_interval_ms: int = 100
    max_step_ms: int = 200

    def __post_init__(self):
        for name in ('move_speed', 'attack_reach', 'max_vertical_reach'):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise ValueError(f'{name} must be positive and finite')
        for name in ('attack_interval_ms', 'think_interval_ms', 'max_step_ms'):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f'{name} must be a positive integer')


@dataclass(frozen=True)
class BotIntent:
    kind: str  # move, stop, attack
    actor_id: int
    target_id: int
    timestamp_ms: int
    start: Vec3
    target: Vec3
    yaw: float


class ServerBot:
    """One transient enemy actor; never creates accounts or awards currency."""

    def __init__(self, actor_id: int, position: Vec3, policy: BotPolicy):
        if type(actor_id) is not int or not 1 <= actor_id <= 0xffffffff:
            raise ValueError('actor_id must be a nonzero u32')
        if not isinstance(policy, BotPolicy):
            raise ValueError('policy is required')
        self.actor_id = actor_id
        self.position = _point(position)
        self.policy = policy
        self.alive = True
        self._last_tick: int | None = None
        self._last_attack: int | None = None
        self._moving = False
        self._yaw = 0.0

    def step(self, now_ms: int, *, target_id: int, target_position: Vec3,
             target_alive: bool, walk_step: WalkStep) -> tuple[BotIntent, ...]:
        if type(now_ms) is not int or not 0 <= now_ms <= 0xffffffffffffffff:
            raise ValueError('timestamp must be a u64')
        if type(target_id) is not int or not 1 <= target_id <= 0xffffffff:
            raise ValueError('target_id must be a nonzero u32')
        if type(target_alive) is not bool:
            raise ValueError('target_alive must be a boolean')
        target = _point(target_position)
        if self._last_tick is not None and now_ms < self._last_tick:
            raise ValueError('battle clock must be monotonic')
        if self._last_tick is None:
            self._last_tick = now_ms
            return ()  # Start the clock after the native scene-ready ACK.
        elapsed = now_ms - self._last_tick
        if elapsed < self.policy.think_interval_ms:
            return ()
        self._last_tick = now_ms
        if not self.alive:
            self._moving = False
            return ()

        def intent(kind: str, destination: Vec3) -> BotIntent:
            return BotIntent(kind, self.actor_id, target_id, now_ms,
                             self.position, destination, self._yaw)

        if not target_alive or target_id == self.actor_id:
            if self._moving:
                self._moving = False
                return (intent('stop', self.position),)
            return ()
        dx, dz = target[0] - self.position[0], target[2] - self.position[2]
        distance = math.hypot(dx, dz)
        vertical = abs(target[1] - self.position[1])
        if distance:
            # Native captured movement: yaw ~= 0 advances towards +Z.
            self._yaw = math.atan2(dx, dz)
        if distance <= self.policy.attack_reach:
            actions = []
            if self._moving:
                self._moving = False
                actions.append(intent('stop', self.position))
            if (vertical <= self.policy.max_vertical_reach
                    and walk_step(self.position, target[0], target[2]) is not None
                    and (self._last_attack is None
                         or now_ms - self._last_attack >= self.policy.attack_interval_ms)):
                self._last_attack = now_ms
                actions.append(intent('attack', target))
            return tuple(actions)
        travel = min(self.policy.move_speed * min(elapsed, self.policy.max_step_ms) / 1000,
                     distance - self.policy.attack_reach)
        if travel <= 0:
            return ()
        # Local steering tries a small fan of directions. The collision provider
        # rejects holes, walls and unsupported height changes; never walk blindly
        # through them. Full-map navigation is a separate provider responsibility.
        options = []
        for angle in (0, math.pi / 6, -math.pi / 6, math.pi / 3, -math.pi / 3):
            ux, uz = dx / distance, dz / distance
            sx = (ux * math.cos(angle) - uz * math.sin(angle)) * travel
            sz = (ux * math.sin(angle) + uz * math.cos(angle)) * travel
            x, z = self.position[0] + sx, self.position[2] + sz
            y = walk_step(self.position, x, z)
            if y is None:
                continue
            if type(y) not in (int, float) or not math.isfinite(y):
                raise ValueError('collision provider returned a non-finite height')
            remaining = math.hypot(target[0] - x, target[2] - z)
            options.append((remaining, (x, float(y), z)))
        if not options:
            if self._moving:
                self._moving = False
                return (intent('stop', self.position),)
            return ()
        _, destination = min(options, key=lambda p: p[0])
        self._yaw = math.atan2(destination[0] - self.position[0],
                               destination[2] - self.position[2])
        result = intent('move', destination)
        self.position = destination
        self._moving = True
        return (result,)
