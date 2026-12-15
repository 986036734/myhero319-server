"""Persistent VIP membership and bag-slot expansion service for MyHero (2013).

Uses statically verified native wire formats from legacy ``EngineCore.dll`` and
lossless ``.tbl32`` catalogs (``VipOpen.tbl32``, ``VipLevel.tbl32``,
``PackageOpen.tbl32``):
- C2S ``07/48`` (4B, ``0x10087675..0x10087708``): buy/extend VIP plan.
- S2C ``07/49`` (13B, ``0x101eae30``): full VIP state sync (type, level, grow, expire).
- S2C ``07/4a`` (8B, ``0x101eaed0``): VIP level & grow update + celebration ``0x28d1``.
- S2C ``07/4b`` (6B, ``0x101eb040``): VIP expiry timestamp update.
- S2C ``07/4d`` (3B, ``0x101eb090``): VIP type & VIP backpack visibility sync.
- C2S ``06/22`` (4B, ``0x1003ba85``): expand bag cells (Main=1, Main_2=6).
- S2C ``06/23`` (4B, ``0x10083040 -> 0x10039ff0``): bag capacity rebuild.

Additive SQLite tables only (``character_vip``, ``character_bag_slots``); never
alters or drops existing tables. Dual-entry safe.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import time
from typing import Callable, Final
import uuid

try:
    from server.myhero_inventory_codec import PackageID, encode_package_capacity
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_outer_loop_codec import ChatSystemMessage, PackageOpenCellRequest
    from server.myhero_progression_economy_catalog import PACKAGE_OPEN_CATALOG, VIP_LEVEL_CATALOG
    from server.myhero_social_vip_suite_codec import VIP_OPEN_CATALOG, VipOpenPlan, compute_vip_price
    from server.myhero_wallets import InsufficientBalanceError, MAX_BALANCE, WalletBalance, WalletStore, _utc_now
except ModuleNotFoundError:
    from myhero_inventory_codec import PackageID, encode_package_capacity
    from myhero_money_codec import encode_money_snapshot
    from myhero_outer_loop_codec import ChatSystemMessage, PackageOpenCellRequest
    from myhero_progression_economy_catalog import PACKAGE_OPEN_CATALOG, VIP_LEVEL_CATALOG
    from myhero_social_vip_suite_codec import VIP_OPEN_CATALOG, VipOpenPlan, compute_vip_price
    from myhero_wallets import InsufficientBalanceError, MAX_BALANCE, WalletBalance, WalletStore, _utc_now


FAMILY_USER_DATA: Final[int] = 0x07
C2S_VIP_BUY: Final[int] = 0x48
S2C_VIP_FULL_SYNC: Final[int] = 0x49
S2C_VIP_LEVEL_SYNC: Final[int] = 0x4A
S2C_VIP_EXPIRE_SYNC: Final[int] = 0x4B
S2C_VIP_TYPE_SYNC: Final[int] = 0x4D

DEFAULT_BAG_SLOTS: Final[dict[int, int]] = {
    PackageID.MAIN: 15,
    PackageID.MAIN_2: 0,
}
MAX_BAG_SLOTS: Final[dict[int, int]] = {
    PackageID.MAIN: 25,
    PackageID.MAIN_2: 25,
}
# MoneyType mapping in PackageOpen.tbl32 / ShopItem.tbl32:
# 1 = bind diamond, 2 = unbind diamond, 3 = cash (stars)
MONEY_TYPE_TO_COLUMN: Final[dict[int, str]] = {
    1: "bind",
    2: "unbind",
    3: "cash",
}
MONEY_TYPE_LABELS: Final[dict[int, str]] = {
    1: "绑定钻石",
    2: "钻石",
    3: "星星",
}


@dataclass(frozen=True, slots=True)
class VipState:
    char_id: int
    vip_type: int
    vip_level: int
    grow_value: int
    expire_at: int

    @property
    def is_active(self) -> bool:
        return self.vip_type > 0 and self.expire_at > int(time.time())


def decode_buy_vip_request(payload: bytes) -> int:
    """Decode 4B C2S ``07/48`` (``[07, 48, u16_le plan_days_or_id]``)."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) != 4:
        raise ValueError("07/48 VIP purchase request requires exactly 4 bytes")
    if payload[0] != FAMILY_USER_DATA or payload[1] != C2S_VIP_BUY:
        raise ValueError("unexpected opcode for VIP purchase request")
    return struct.unpack_from("<H", payload, 2)[0]


def resolve_vip_plan(param: int) -> VipOpenPlan:
    """Resolve ``07/48`` u16 argument by days (30/90/180, native ``[edi+4]``) or plan_id (1/2/3)."""
    for plan in VIP_OPEN_CATALOG.values():
        if plan.vip_time_days == param:
            return plan
    if param in VIP_OPEN_CATALOG:
        return VIP_OPEN_CATALOG[param]
    raise ValueError(f"unsupported VIP plan parameter: {param}")


def compute_vip_level(grow_value: int) -> int:
    """Map cumulative VIP grow points to tier ``1..7`` using ``VipLevel.tbl32``."""
    level = 1
    for tier in sorted(VIP_LEVEL_CATALOG):
        entry = VIP_LEVEL_CATALOG[tier]
        if entry.max_grow_value > 0 and grow_value >= entry.max_grow_value:
            level = min(7, tier + 1)
        else:
            break
    return level


def encode_vip_full_sync(vip_type: int, vip_level: int, grow_value: int, expire_at: int) -> bytes:
    """Encode 13B S2C ``07/49`` (``0x101eae30``): ``<BBBHII``."""
    return struct.pack(
        "<BBBHII",
        FAMILY_USER_DATA,
        S2C_VIP_FULL_SYNC,
        int(vip_type) & 0xFF,
        max(1, min(7, int(vip_level))),
        max(0, int(grow_value)) & 0xFFFFFFFF,
        max(0, int(expire_at)) & 0xFFFFFFFF,
    )


def encode_vip_level_sync(grow_value: int, vip_level: int) -> bytes:
    """Encode 8B S2C ``07/4a`` (``0x101eaed0``): ``<BBIH``."""
    return struct.pack(
        "<BBIH",
        FAMILY_USER_DATA,
        S2C_VIP_LEVEL_SYNC,
        max(0, int(grow_value)) & 0xFFFFFFFF,
        max(1, min(7, int(vip_level))),
    )


def encode_vip_expire_sync(expire_at: int) -> bytes:
    """Encode 6B S2C ``07/4b`` (``0x101eb040``): ``<BBI``."""
    return struct.pack("<BBI", FAMILY_USER_DATA, S2C_VIP_EXPIRE_SYNC, max(0, int(expire_at)) & 0xFFFFFFFF)


def encode_vip_type_sync(vip_type: int) -> bytes:
    """Encode 3B S2C ``07/4d`` (``0x101eb090``): ``<BBB``."""
    return struct.pack("<BBB", FAMILY_USER_DATA, S2C_VIP_TYPE_SYNC, int(vip_type) & 0xFF)


class LocalVipBagService:
    """SQLite-backed VIP status and bag-expansion service."""

    def __init__(self, db_path: str | Path) -> None:
        self.wallets = WalletStore(db_path)
        self.path = self.wallets.path
        with self.wallets._connection() as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_vip (
                    char_id INTEGER PRIMARY KEY REFERENCES characters(char_id),
                    vip_type INTEGER NOT NULL DEFAULT 0 CHECK(vip_type BETWEEN 0 AND 255),
                    vip_level INTEGER NOT NULL DEFAULT 1 CHECK(vip_level BETWEEN 1 AND 7),
                    grow_value INTEGER NOT NULL DEFAULT 0 CHECK(grow_value >= 0),
                    expire_at INTEGER NOT NULL DEFAULT 0 CHECK(expire_at >= 0),
                    updated_at INTEGER NOT NULL DEFAULT 0
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_bag_slots (
                    char_id INTEGER NOT NULL REFERENCES characters(char_id),
                    bag_type INTEGER NOT NULL CHECK(bag_type IN (1, 6)),
                    unlocked_slots INTEGER NOT NULL CHECK(unlocked_slots BETWEEN 0 AND 25),
                    stage INTEGER NOT NULL DEFAULT 0 CHECK(stage BETWEEN 0 AND 25),
                    updated_at INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(char_id, bag_type)
                )"""
            )

    def _read_vip(self, db, char_id: int, now: int) -> VipState:
        row = db.execute(
            "SELECT vip_type, vip_level, grow_value, expire_at FROM character_vip WHERE char_id=?",
            (char_id,),
        ).fetchone()
        if row is None:
            return VipState(char_id=char_id, vip_type=0, vip_level=1, grow_value=0, expire_at=0)
        vip_type, vip_level, grow_value, expire_at = row
        effective_type = vip_type if expire_at > now else 0
        return VipState(
            char_id=char_id,
            vip_type=effective_type,
            vip_level=max(1, min(7, vip_level)),
            grow_value=max(0, grow_value),
            expire_at=max(0, expire_at),
        )

    def get_vip_badge(self, char_id: int, *, now: int | None = None) -> tuple[int, int]:
        """Return active ``(vip_level, vip_type)`` for ``char_id``, or ``(0, 0)`` if inactive."""
        ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN")
            state = self._read_vip(db, int(char_id), ts)
            if state.vip_type > 0:
                return (state.vip_level, state.vip_type)
            return (0, 0)

    def get_vip_state(self, account: str, expected_char_id: int | None = None, *, now: int | None = None) -> VipState:
        ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN")
            char_id = self.wallets._character_id(db, account)
            if expected_char_id is not None and char_id != expected_char_id:
                raise ValueError("VIP actor is not owned by account")
            return self._read_vip(db, char_id, ts)

    def get_bag_capacities(self, account: str, expected_char_id: int | None = None, *, now: int | None = None) -> dict[int, int]:
        ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN")
            char_id = self.wallets._character_id(db, account)
            if expected_char_id is not None and char_id != expected_char_id:
                raise ValueError("bag actor is not owned by account")
            caps = dict(DEFAULT_BAG_SLOTS)
            for bag_type, slots in db.execute(
                "SELECT bag_type, unlocked_slots FROM character_bag_slots WHERE char_id=?",
                (char_id,),
            ).fetchall():
                if bag_type in caps:
                    caps[bag_type] = max(caps[bag_type], min(MAX_BAG_SLOTS[bag_type], int(slots)))
            vip = self._read_vip(db, char_id, ts)
            if vip.vip_type > 0:
                caps[PackageID.VIP] = VIP_LEVEL_CATALOG[vip.vip_level].vip_package_grid_num
            else:
                caps[PackageID.VIP] = 0
            return caps

    def login_sync_frames(
        self, account: str, expected_char_id: int | None = None, *, now: int | None = None
    ) -> list[bytes]:
        """Return native S2C VIP sync (07/49) + any expanded bag capacity (06/23) frames."""
        ts = int(time.time()) if now is None else int(now)
        vip = self.get_vip_state(account, expected_char_id=expected_char_id, now=ts)
        caps = self.get_bag_capacities(account, expected_char_id=expected_char_id, now=ts)
        frames: list[bytes] = []
        if vip.vip_type > 0 or vip.grow_value > 0 or vip.expire_at > 0:
            frames.append(encode_vip_full_sync(vip.vip_type, vip.vip_level, vip.grow_value, vip.expire_at))
            if vip.vip_type > 0:
                frames.append(encode_vip_type_sync(vip.vip_type))
                # Do NOT send S2C 07/4a (VIP level-up celebration 0x28d1) during login/scene
                # snapshots; 07/49 already syncs vip_level/grow_value silently and 07/4a is
                # emitted only in buy_vip() when new_level > old.vip_level.
                if caps[PackageID.VIP] > 0:
                    frames.append(encode_package_capacity(PackageID.VIP, caps[PackageID.VIP]))
        if caps[PackageID.MAIN] > DEFAULT_BAG_SLOTS[PackageID.MAIN]:
            frames.append(encode_package_capacity(PackageID.MAIN, caps[PackageID.MAIN]))
        if caps[PackageID.MAIN_2] > DEFAULT_BAG_SLOTS[PackageID.MAIN_2]:
            frames.append(encode_package_capacity(PackageID.MAIN_2, caps[PackageID.MAIN_2]))
        return frames

    def buy_vip(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> list[bytes]:
        param = decode_buy_vip_request(payload)
        plan = resolve_vip_plan(param)
        price = compute_vip_price(plan.plan_id, apply_discount=False)
        ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            owned = self.wallets._character_id(db, account)
            if owned != char_id:
                raise ValueError("VIP buyer is not owned by account")
            row = db.execute(
                "SELECT cash, bind, unbind FROM character_wallets WHERE char_id=?",
                (char_id,),
            ).fetchone()
            cash, bind, unbind = row if row is not None else (0, 0, 0)
            if unbind < price:
                return [
                    ChatSystemMessage(
                        f"VIP开通失败：需要 {price} 钻石（当前 {unbind} 钻石），余额不足。"
                    ).encode()
                ]
            new_unbind = unbind - price
            updated_iso = _utc_now()
            op_id = f"vip:{plan.plan_id}:{uuid.uuid4().hex[:12]}"
            if row is None:
                db.execute(
                    "INSERT INTO character_wallets(char_id, cash, bind, unbind, updated_at) VALUES(?,?,?,?,?)",
                    (char_id, cash, bind, new_unbind, updated_iso),
                )
            else:
                db.execute(
                    "UPDATE character_wallets SET unbind=?, updated_at=? WHERE char_id=?",
                    (new_unbind, updated_iso, char_id),
                )
            db.execute(
                "INSERT INTO wallet_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    char_id,
                    op_id,
                    0,
                    0,
                    -price,
                    f"vip open {plan.vip_time_days}d",
                    cash,
                    bind,
                    new_unbind,
                    updated_iso,
                ),
            )
            old = self._read_vip(db, char_id, ts)
            new_expire = max(ts, old.expire_at) + plan.vip_time_days * 86400
            new_type = max(old.vip_type, plan.vip_type)
            new_grow = old.grow_value + plan.vip_time_days * 10
            new_level = compute_vip_level(new_grow)
            vip_grid = VIP_LEVEL_CATALOG[new_level].vip_package_grid_num
            frames = [
                encode_money_snapshot(cash=cash, bind=bind, unbind=new_unbind),
                encode_vip_full_sync(new_type, new_level, new_grow, new_expire),
                encode_vip_type_sync(new_type),
                encode_package_capacity(PackageID.VIP, vip_grid),
                ChatSystemMessage(
                    f"VIP开通成功：{plan.vip_time_days}天（VIP{new_level}），已解锁VIP包裹 {vip_grid} 格！"
                ).encode(),
            ]
            if new_level > old.vip_level:
                frames.insert(2, encode_vip_level_sync(new_grow, new_level))
            if prepare_delivery is not None:
                for raw in frames:
                    prepare_delivery(raw)
            db.execute(
                """INSERT INTO character_vip(char_id, vip_type, vip_level, grow_value, expire_at, updated_at)
                   VALUES(?,?,?,?,?,?)
                   ON CONFLICT(char_id) DO UPDATE SET
                       vip_type=excluded.vip_type,
                       vip_level=excluded.vip_level,
                       grow_value=excluded.grow_value,
                       expire_at=excluded.expire_at,
                       updated_at=excluded.updated_at""",
                (char_id, new_type, new_level, new_grow, new_expire, ts),
            )
            return frames

    def buy_vip_for_other(
        self,
        account: str,
        sender_char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> tuple[int | None, list[bytes], list[bytes]]:
        """Handle native 40B ``C2S 0d/22`` ``SendBuyVipOther`` (``0x10087740``, ``<BBHI32s``)."""
        if len(payload) != 40 or payload[:2] != b"\x0d\x22":
            raise ValueError(f"C2S 0d/22 SendBuyVipOther requires exactly 40B, got {len(payload)}B")
        days_param = struct.unpack_from("<H", payload, 2)[0]
        target_name = payload[8:40].split(b"\x00", 1)[0].decode("utf-8", errors="strict").strip()
        if not target_name:
            return None, [ChatSystemMessage("帮好友开通VIP失败：目标玩家名不能为空。").encode()], []
        plan = resolve_vip_plan(days_param)
        price = compute_vip_price(plan.plan_id, apply_discount=False)
        ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            owned = self.wallets._character_id(db, account)
            if owned != sender_char_id:
                raise ValueError("VIP gift buyer is not owned by account")
            dest = db.execute(
                "SELECT char_id, char_name FROM characters WHERE char_name=? COLLATE NOCASE",
                (target_name,),
            ).fetchone()
            if dest is None:
                return None, [ChatSystemMessage(f"帮好友开通VIP失败：找不到玩家「{target_name}」。").encode()], []
            target_char_id, resolved_name = int(dest[0]), str(dest[1])
            if target_char_id == sender_char_id:
                return None, [ChatSystemMessage("帮好友开通VIP失败：不能给自己使用好友赠送功能。").encode()], []
            sender_name_row = db.execute(
                "SELECT char_name FROM characters WHERE char_id=?", (sender_char_id,)
            ).fetchone()
            sender_name = str(sender_name_row[0]) if sender_name_row is not None else account
            row = db.execute(
                "SELECT cash, bind, unbind FROM character_wallets WHERE char_id=?",
                (sender_char_id,),
            ).fetchone()
            cash, bind, unbind = row if row is not None else (0, 0, 0)
            if unbind < price:
                return (
                    None,
                    [
                        ChatSystemMessage(
                            f"帮好友开通VIP失败：需要 {price} 钻石（当前 {unbind} 钻石），余额不足。"
                        ).encode()
                    ],
                    [],
                )
            new_unbind = unbind - price
            updated_iso = _utc_now()
            op_id = f"vip_gift:{plan.plan_id}:{target_char_id}:{uuid.uuid4().hex[:10]}"
            if row is None:
                db.execute(
                    "INSERT INTO character_wallets(char_id, cash, bind, unbind, updated_at) VALUES(?,?,?,?,?)",
                    (sender_char_id, cash, bind, new_unbind, updated_iso),
                )
            else:
                db.execute(
                    "UPDATE character_wallets SET unbind=?, updated_at=? WHERE char_id=?",
                    (new_unbind, updated_iso, sender_char_id),
                )
            db.execute(
                "INSERT INTO wallet_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    sender_char_id,
                    op_id,
                    0,
                    0,
                    -price,
                    f"vip gift {plan.vip_time_days}d to {resolved_name}",
                    cash,
                    bind,
                    new_unbind,
                    updated_iso,
                ),
            )
            old = self._read_vip(db, target_char_id, ts)
            new_expire = max(ts, old.expire_at) + plan.vip_time_days * 86400
            new_type = max(old.vip_type, plan.vip_type)
            new_grow = old.grow_value + plan.vip_time_days * 10
            new_level = compute_vip_level(new_grow)
            vip_grid = VIP_LEVEL_CATALOG[new_level].vip_package_grid_num
            db.execute(
                """INSERT INTO character_vip(char_id, vip_type, vip_level, grow_value, expire_at, updated_at)
                   VALUES(?,?,?,?,?,?)
                   ON CONFLICT(char_id) DO UPDATE SET
                       vip_type=excluded.vip_type,
                       vip_level=excluded.vip_level,
                       grow_value=excluded.grow_value,
                       expire_at=excluded.expire_at,
                       updated_at=excluded.updated_at""",
                (target_char_id, new_type, new_level, new_grow, new_expire, ts),
            )
            sender_frames = [
                encode_money_snapshot(cash=cash, bind=bind, unbind=new_unbind),
                ChatSystemMessage(
                    f"已成功为「{resolved_name}」开通 {plan.vip_time_days} 天 VIP！"
                ).encode(),
            ]
            target_frames = [
                encode_vip_full_sync(new_type, new_level, new_grow, new_expire),
                encode_vip_type_sync(new_type),
                encode_package_capacity(PackageID.VIP, vip_grid),
                ChatSystemMessage(
                    f"好友「{sender_name}」为您开通了 {plan.vip_time_days} 天 VIP（VIP{new_level}）！"
                ).encode(),
            ]
            if new_level > old.vip_level:
                target_frames.insert(1, encode_vip_level_sync(new_grow, new_level))
            if prepare_delivery is not None:
                for raw in sender_frames:
                    prepare_delivery(raw)
            return target_char_id, sender_frames, target_frames

    def expand_bag(
        self,
        account: str,
        char_id: int,
        char_level: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], object] | None = None,
        *,
        now: int | None = None,
    ) -> list[bytes]:
        req = PackageOpenCellRequest.decode(payload)
        bag_type = req.bag_type
        if bag_type not in DEFAULT_BAG_SLOTS:
            return [ChatSystemMessage(f"背包扩格失败：不支持的包裹类型 {bag_type}。").encode()]
        default_slots = DEFAULT_BAG_SLOTS[bag_type]
        max_slots = MAX_BAG_SLOTS[bag_type]
        max_stage = max_slots - default_slots
        # Accept both 1-based stage (1..max_stage) and target unlocked slot count (default+1..max_slots).
        if 1 <= req.target_cell <= max_stage:
            target_stage = req.target_cell
            target_slots = default_slots + target_stage
        elif default_slots < req.target_cell <= max_slots:
            target_slots = req.target_cell
            target_stage = target_slots - default_slots
        else:
            return [ChatSystemMessage(f"背包扩格失败：无效的扩格阶段 {req.target_cell}。").encode()]

        ts = int(time.time()) if now is None else int(now)
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            owned = self.wallets._character_id(db, account)
            if owned != char_id:
                raise ValueError("bag expansion actor is not owned by account")
            cur_row = db.execute(
                "SELECT unlocked_slots, stage FROM character_bag_slots WHERE char_id=? AND bag_type=?",
                (char_id, bag_type),
            ).fetchone()
            cur_slots = max(default_slots, int(cur_row[0])) if cur_row is not None else default_slots
            cur_stage = max(0, int(cur_row[1])) if cur_row is not None else 0
            if target_slots <= cur_slots:
                frames = [
                    encode_package_capacity(bag_type, cur_slots),
                    ChatSystemMessage(f"背包扩格：当前包裹已解锁 {cur_slots} 格。").encode(),
                ]
                if prepare_delivery is not None:
                    for raw in frames:
                        prepare_delivery(raw)
                return frames

            # Sum exact PackageOpen.tbl32 costs for stages (cur_stage + 1 .. target_stage).
            costs = {"cash": 0, "bind": 0, "unbind": 0}
            cost_labels: list[str] = []
            for st in range(cur_stage + 1, target_stage + 1):
                entry = PACKAGE_OPEN_CATALOG.get((bag_type, st))
                if entry is None:
                    return [ChatSystemMessage(f"背包扩格失败：未配置阶段 {st}。").encode()]
                if char_level < entry.need_level:
                    return [
                        ChatSystemMessage(
                            f"背包扩格失败：需要角色等级 {entry.need_level}（当前 {char_level} 级）。"
                        ).encode()
                    ]
                col = MONEY_TYPE_TO_COLUMN.get(entry.money_type)
                if col is None:
                    raise ValueError(f"unsupported PackageOpen money_type={entry.money_type}")
                costs[col] += entry.money_value
                cost_labels.append(f"{entry.money_value}{MONEY_TYPE_LABELS[entry.money_type]}")

            wrow = db.execute(
                "SELECT cash, bind, unbind FROM character_wallets WHERE char_id=?",
                (char_id,),
            ).fetchone()
            cash, bind, unbind = wrow if wrow is not None else (0, 0, 0)
            if cash < costs["cash"] or bind < costs["bind"] or unbind < costs["unbind"]:
                need_parts = []
                if costs["cash"]:
                    need_parts.append(f"{costs['cash']} 星星")
                if costs["bind"]:
                    need_parts.append(f"{costs['bind']} 绑定钻石")
                if costs["unbind"]:
                    need_parts.append(f"{costs['unbind']} 钻石")
                return [
                    ChatSystemMessage(
                        f"背包扩格失败：需要 {'/'.join(need_parts)}，当前余额不足。"
                    ).encode()
                ]
            new_cash = cash - costs["cash"]
            new_bind = bind - costs["bind"]
            new_unbind = unbind - costs["unbind"]
            frames = [
                encode_money_snapshot(cash=new_cash, bind=new_bind, unbind=new_unbind),
                encode_package_capacity(bag_type, target_slots),
                ChatSystemMessage(f"背包扩格成功：包裹已解锁至 {target_slots} 格！").encode(),
            ]
            if prepare_delivery is not None:
                for raw in frames:
                    prepare_delivery(raw)
            updated_iso = _utc_now()
            op_id = f"bag_expand:{bag_type}:{target_stage}:{uuid.uuid4().hex[:12]}"
            if wrow is None:
                db.execute(
                    "INSERT INTO character_wallets(char_id, cash, bind, unbind, updated_at) VALUES(?,?,?,?,?)",
                    (char_id, new_cash, new_bind, new_unbind, updated_iso),
                )
            else:
                db.execute(
                    "UPDATE character_wallets SET cash=?, bind=?, unbind=?, updated_at=? WHERE char_id=?",
                    (new_cash, new_bind, new_unbind, updated_iso, char_id),
                )
            if costs["cash"] or costs["bind"] or costs["unbind"]:
                db.execute(
                    "INSERT INTO wallet_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        char_id,
                        op_id,
                        -costs["cash"],
                        -costs["bind"],
                        -costs["unbind"],
                        f"bag {bag_type} expand to {target_slots}",
                        new_cash,
                        new_bind,
                        new_unbind,
                        updated_iso,
                    ),
                )
            db.execute(
                """INSERT INTO character_bag_slots(char_id, bag_type, unlocked_slots, stage, updated_at)
                   VALUES(?,?,?,?,?)
                   ON CONFLICT(char_id, bag_type) DO UPDATE SET
                       unlocked_slots=excluded.unlocked_slots,
                       stage=excluded.stage,
                       updated_at=excluded.updated_at""",
                (char_id, bag_type, target_slots, target_stage, ts),
            )
            return frames


__all__ = [
    "FAMILY_USER_DATA",
    "C2S_VIP_BUY",
    "S2C_VIP_FULL_SYNC",
    "S2C_VIP_LEVEL_SYNC",
    "S2C_VIP_EXPIRE_SYNC",
    "S2C_VIP_TYPE_SYNC",
    "DEFAULT_BAG_SLOTS",
    "MAX_BAG_SLOTS",
    "VipState",
    "decode_buy_vip_request",
    "resolve_vip_plan",
    "compute_vip_level",
    "encode_vip_full_sync",
    "encode_vip_level_sync",
    "encode_vip_expire_sync",
    "encode_vip_type_sync",
    "LocalVipBagService",
]
