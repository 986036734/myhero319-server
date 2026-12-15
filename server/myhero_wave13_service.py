"""Wave 13 Shop/Social/DailyNews/Suggestion/Rename/Expiry/Presence service (pure stdlib + SQLite).

Every opcode and wire offset below is Capstone-verified against ``EngineCore.dll``:
- ``C2S 07/22`` (39B ``<BBBI32s`` @ ``0x10086e70``) ``SendChangeName`` -> ``S2C 07/23`` (4B ``<BBBB`` @ ``0x10081d72``)
- ``C2S 06/2d`` (``47 + msg_len`` @ ``0x10060310``) ``ShopPresentOneItem`` -> ``S2C 06/2e`` + ``S2C 06/2f`` + ``S2C 15/03`` + recipient attachment mail
- ``C2S 06/24`` (2B @ ``0x10085c00``) ``GetTemporaryBagItem`` -> ``S2C 06/1a`` (2B @ ``0x10083071``) + ``encode_add_item``
- ``S2C 06/1d`` (11B ``<BBIIB`` @ ``0x100833cb``) item overdue update
- ``S2C 06/2a`` (``<BBH`` + ``N*u32`` @ ``0x1008337a``) batch delete expired items
- ``S2C 06/32`` (10B ``<BBII`` @ ``0x1008344f``) item valid-times update
- ``S2C 06/2f`` (5B ``<BBBH`` via ``myhero_shop_notice_codec.encode_shop_notice``) shop item notice
- ``S2C 07/61`` (``<BBH`` + ``UserDailyDataProto`` @ ``0x100683e0``) HeroNews daily stats
- ``C2S 12/0d`` (``<BBH`` + ``SuggestionProto`` @ ``0x1008868c``) player feedback/advice
- ``C2S 07/6a`` (``<BBH`` + ``ClientSysInfoProto``) client hardware/FPS/ping telemetry ingest
- ``C2S 0d/24`` (6B ``<BBI``) & friend online/offline push -> ``S2C 0d/25`` (7B ``<BBIB`` @ ``0x1009ab28``)
- ``RoomBaseUserDataProto`` helper for online invite lists
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import sqlite3
import struct
import time
import uuid
from pathlib import Path
from typing import Any, Final

try:
    from server.myhero_characters import CharacterNameTakenError, CharacterStore
    from server.myhero_inventory_codec import ItemAttribute, PackageID, WireItem, encode_add_item
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_outer_loop_codec import ChatSystemMessage
    from server.myhero_proto_codec import (
        ClientSysInfoProto,
        DailyItemDataProto,
        RoomBaseUserDataProto,
        SuggestionProto,
        UserDailyDataProto,
    )
    from server.myhero_shop_notice_codec import encode_shop_notice
    from server.myhero_shop_codec import CartLine, Currency, encode_cart_purchase, parse_price_field
    from server.myhero_item_equip_message_catalog import EQUIP_BASE_CATALOG
    from server.myhero_shop_catalog import ShopCatalog
    from server.myhero_wallets import InsufficientBalanceError, WalletStore
except ModuleNotFoundError:
    from myhero_characters import CharacterNameTakenError, CharacterStore
    from myhero_inventory_codec import ItemAttribute, PackageID, WireItem, encode_add_item
    from myhero_money_codec import encode_money_snapshot
    from myhero_outer_loop_codec import ChatSystemMessage
    from myhero_proto_codec import (
        ClientSysInfoProto,
        DailyItemDataProto,
        RoomBaseUserDataProto,
        SuggestionProto,
        UserDailyDataProto,
    )
    from myhero_shop_notice_codec import encode_shop_notice
    from myhero_shop_codec import CartLine, Currency, encode_cart_purchase, parse_price_field
    from myhero_item_equip_message_catalog import EQUIP_BASE_CATALOG
    from myhero_shop_catalog import ShopCatalog
    from myhero_wallets import InsufficientBalanceError, WalletStore

FAMILY_ITEM: Final[int] = 0x06
FAMILY_CHAR: Final[int] = 0x07
FAMILY_SOCIAL: Final[int] = 0x0D
FAMILY_MAIL: Final[int] = 0x12

RENAME_OK: Final[int] = 1
RENAME_DUPLICATE: Final[int] = 2
RENAME_INVALID: Final[int] = 3


# ---------------------------------------------------------------------------
# Pure binary codecs (100% verified against EngineCore.dll)
# ---------------------------------------------------------------------------

def encode_temp_bag_notice() -> bytes:
    """Encode native 2B ``S2C 06/1a`` (``0x10083071`` -> event ``0x1151``)."""
    return bytes((FAMILY_ITEM, 0x1A))


def encode_item_overdue_update(instance_id: int, overdue_unix_sec: int, overdue_flag: int = 1) -> bytes:
    """Encode native 11B ``S2C 06/1d`` (``0x100833cb``, ``<BBIIB``)."""
    return struct.pack(
        "<BBIIB",
        FAMILY_ITEM,
        0x1D,
        int(instance_id) & 0xFFFFFFFF,
        int(overdue_unix_sec) & 0xFFFFFFFF,
        int(overdue_flag) & 0xFF,
    )


def encode_item_expired_batch_delete(instance_ids: list[int] | tuple[int, ...]) -> bytes:
    """Encode native ``S2C 06/2a`` (``0x1008337a``, ``<BBH`` + ``N*u32``)."""
    ids = [int(x) & 0xFFFFFFFF for x in instance_ids[:0xFFFF]]
    return struct.pack("<BBH", FAMILY_ITEM, 0x2A, len(ids)) + b"".join(struct.pack("<I", x) for x in ids)


def encode_item_valid_times_update(instance_id: int, valid_times: int) -> bytes:
    """Encode native 10B ``S2C 06/32`` (``0x1008344f``, ``<BBII``)."""
    return struct.pack(
        "<BBII",
        FAMILY_ITEM,
        0x32,
        int(instance_id) & 0xFFFFFFFF,
        max(0, int(valid_times)) & 0xFFFFFFFF,
    )


def encode_rename_response(mode: int, result: int) -> bytes:
    """Encode native 4B ``S2C 07/23`` (``0x10081d72``, ``<BBBB``)."""
    return struct.pack("<BBBB", FAMILY_CHAR, 0x23, int(mode) & 0xFF, int(result) & 0xFF)


def encode_user_daily_data(daily: UserDailyDataProto) -> bytes:
    """Encode native ``S2C 07/61`` (``0x100683e0``, ``<BBH`` + protobuf ``UserDailyData``)."""
    pb = daily.encode()
    return struct.pack("<BBH", FAMILY_CHAR, 0x61, len(pb)) + pb


def encode_friend_online_state(char_id: int, online: bool) -> bytes:
    """Encode native 7B ``S2C 0d/25`` (``0x1009ab28``, ``<BBIB`` -> FriendState_1/2)."""
    return struct.pack("<BBIB", FAMILY_SOCIAL, 0x25, int(char_id) & 0xFFFFFFFF, 1 if online else 0)


def build_room_base_user_data(
    name: str,
    level: int = 1,
    label: int = 0,
    vip_level: int = 0,
    vip_type: int = 0,
    state: int = 1,
    nick_name_color: int = 0,
) -> RoomBaseUserDataProto:
    """Construct a native ``RoomBaseUserDataProto`` record for invite/lobby lists."""
    return RoomBaseUserDataProto(
        name=name,
        level=max(1, int(level)),
        label=max(0, int(label)),
        vip_level=max(0, int(vip_level)),
        vip_type=max(0, int(vip_type)),
        state=int(state),
        nick_name_color=int(nick_name_color),
    )


@dataclasses.dataclass(frozen=True)
class ChangeNameRequest:
    mode: int
    item_instance_id: int
    new_name: str


def decode_change_name_request(payload: bytes) -> ChangeNameRequest:
    """Decode native 39B ``C2S 07/22`` (``0x10086e70``)."""
    if len(payload) != 39 or payload[:2] != b"\x07\x22":
        raise ValueError(f"C2S 07/22 SendChangeName requires exactly 39B, got {len(payload)}B")
    mode = payload[2]
    inst_id = struct.unpack_from("<I", payload, 3)[0]
    raw_name = payload[7:39].split(b"\x00", 1)[0]
    new_name = raw_name.decode("utf-8", errors="strict").strip()
    return ChangeNameRequest(mode=mode, item_instance_id=inst_id, new_name=new_name)


@dataclasses.dataclass(frozen=True)
class ShopPresentRequest:
    recipient_name: str
    shop_id: int
    line: CartLine
    message: str


def is_native_shop_present_payload(payload: bytes) -> bool:
    """Distinguish native ``ShopPresentOneItem`` (``0x10060310``) from 60B legacy CDKey stub."""
    if len(payload) < 48 or payload[:2] != b"\x06\x2d":
        return False
    msg_len = struct.unpack_from("<H", payload, 45)[0]
    return msg_len >= 1 and len(payload) == 47 + msg_len and payload[-1] == 0


def decode_shop_present_request(payload: bytes) -> ShopPresentRequest:
    """Decode native ``C2S 06/2d`` ``ShopPresentOneItem`` (``0x10060310``)."""
    if not is_native_shop_present_payload(payload):
        raise ValueError("payload is not a valid C2S 06/2d ShopPresentOneItem frame")
    recipient = payload[2:34].split(b"\x00", 1)[0].decode("utf-8", errors="strict").strip()
    # 0x100603e5..0x100604da writes shop ID and the same 10-byte
    # offer coordinates, quantity, duration and currency as 06/1b.
    line = CartLine(*struct.unpack_from("<BBBHIB", payload, 35))
    if not recipient or line.count > 9 or b"\x00" in payload[47:-1]:
        raise ValueError("invalid recipient, quantity or gift message")
    return ShopPresentRequest(recipient, payload[34], line, payload[47:-1].decode("utf-8"))


def decode_suggestion_request(payload: bytes) -> SuggestionProto:
    """Decode native ``C2S 12/0d`` (``0x1008868c``, ``<BBH`` + ``SuggestionProto``)."""
    if len(payload) < 4 or payload[:2] != b"\x12\x0d":
        raise ValueError("C2S 12/0d Suggestion requires >= 4 bytes")
    pb_len = struct.unpack_from("<H", payload, 2)[0]
    if len(payload) != 4 + pb_len:
        raise ValueError(f"C2S 12/0d length mismatch: header={pb_len}, actual={len(payload) - 4}")
    return SuggestionProto.decode(payload[4:])


# ---------------------------------------------------------------------------
# SQLite-backed Wave 13 Service
# ---------------------------------------------------------------------------

def _renewal_tier(item_id: int, add_seconds: int):
    equip = EQUIP_BASE_CATALOG.get(item_id)
    if equip is None or not equip.add_over_due_price:
        return None
    return next((tier for tier in parse_price_field(equip.add_over_due_price)
                 if tier.duration_seconds == add_seconds and tier.currency in Currency.NAMES), None)


def equip_overdue_fee_for_duration(item_id: int, add_seconds: int) -> int | None:
    """Return the exact EquipBase renewal price, or None for an absent tier."""
    tier = _renewal_tier(item_id, add_seconds)
    return tier.price if tier is not None else None


class LocalWave13Service:
    """Additive SQLite service for Wave 13 features: DailyNews, Suggestions, ClientSysInfo, Rename, ShopPresent & TempBag/Expiry."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        character_store: CharacterStore | None = None,
        wallet_store: WalletStore | None = None,
        mailbox: Any = None,
        shop_catalog: ShopCatalog | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.character_store = character_store or CharacterStore(self.db_path)
        self.wallet_store = wallet_store
        self.mailbox = mailbox
        self.shop_catalog = shop_catalog
        self._init_schema()

    @contextlib.contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS character_daily_stats (
                    char_id INTEGER NOT NULL,
                    stat_day TEXT NOT NULL,
                    init_level INTEGER NOT NULL DEFAULT 1,
                    exp INTEGER NOT NULL DEFAULT 0,
                    star INTEGER NOT NULL DEFAULT 0,
                    blue_stone INTEGER NOT NULL DEFAULT 0,
                    kill_num INTEGER NOT NULL DEFAULT 0,
                    killed_num INTEGER NOT NULL DEFAULT 0,
                    first_blood_times INTEGER NOT NULL DEFAULT 0,
                    max_serial_kill_num INTEGER NOT NULL DEFAULT 0,
                    revenge_times INTEGER NOT NULL DEFAULT 0,
                    game_share_times INTEGER NOT NULL DEFAULT 0,
                    complete_war_times INTEGER NOT NULL DEFAULT 0,
                    handover_day_quest_num INTEGER NOT NULL DEFAULT 0,
                    fresh_lottery_times INTEGER NOT NULL DEFAULT 0,
                    use_cream_num INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (char_id, stat_day)
                );
                CREATE TABLE IF NOT EXISTS player_suggestions (
                    suggestion_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    char_id INTEGER NOT NULL,
                    account TEXT NOT NULL,
                    suggestion_type INTEGER NOT NULL DEFAULT 0,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS client_sys_info_logs (
                    char_id INTEGER PRIMARY KEY,
                    raw_blob BLOB NOT NULL,
                    cpu_type TEXT NOT NULL DEFAULT '',
                    gpu_type TEXT NOT NULL DEFAULT '',
                    ping INTEGER NOT NULL DEFAULT 0,
                    frame_rate INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                """
            )

    @staticmethod
    def _today() -> str:
        return datetime.date.today().isoformat()

    # ------------------------------------------------------------------
    # 1. HeroNews / UserDailyData (S2C 07/61)
    # ------------------------------------------------------------------
    def record_daily_stat(self, char_id: int, **stats) -> UserDailyDataProto:
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.record_daily_stat_in_transaction(conn, char_id, **stats)
        return self.get_daily_data(char_id, default_level=stats.get("init_level", 1))

    def record_daily_stat_in_transaction(
        self, conn,
        char_id: int,
        *,
        init_level: int = 1,
        exp: int = 0,
        star: int = 0,
        blue_stone: int = 0,
        kill_num: int = 0,
        killed_num: int = 0,
        first_blood_times: int = 0,
        serial_kill: int = 0,
        revenge_times: int = 0,
        game_share_times: int = 0,
        complete_war_times: int = 0,
        handover_day_quest_num: int = 0,
        fresh_lottery_times: int = 0,
        use_cream_num: int = 0,
    ) -> None:
        if not conn.in_transaction:
            raise ValueError("daily progress requires an open transaction")
        day = self._today()
        now = int(time.time())
        conn.execute(
            """
            INSERT INTO character_daily_stats (
                char_id, stat_day, init_level, exp, star, blue_stone,
                kill_num, killed_num, first_blood_times, max_serial_kill_num,
                revenge_times, game_share_times, complete_war_times,
                handover_day_quest_num, fresh_lottery_times, use_cream_num, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(char_id, stat_day) DO UPDATE SET
                exp = exp + excluded.exp,
                star = star + excluded.star,
                blue_stone = blue_stone + excluded.blue_stone,
                kill_num = kill_num + excluded.kill_num,
                killed_num = killed_num + excluded.killed_num,
                first_blood_times = first_blood_times + excluded.first_blood_times,
                max_serial_kill_num = MAX(max_serial_kill_num, excluded.max_serial_kill_num),
                revenge_times = revenge_times + excluded.revenge_times,
                game_share_times = game_share_times + excluded.game_share_times,
                complete_war_times = complete_war_times + excluded.complete_war_times,
                handover_day_quest_num = handover_day_quest_num + excluded.handover_day_quest_num,
                fresh_lottery_times = fresh_lottery_times + excluded.fresh_lottery_times,
                use_cream_num = use_cream_num + excluded.use_cream_num,
                updated_at = excluded.updated_at
            """,
            (
                int(char_id),
                day,
                max(1, int(init_level)),
                max(0, int(exp)),
                max(0, int(star)),
                max(0, int(blue_stone)),
                max(0, int(kill_num)),
                max(0, int(killed_num)),
                max(0, int(first_blood_times)),
                max(0, int(serial_kill)),
                max(0, int(revenge_times)),
                max(0, int(game_share_times)),
                max(0, int(complete_war_times)),
                max(0, int(handover_day_quest_num)),
                max(0, int(fresh_lottery_times)),
                max(0, int(use_cream_num)),
                now,
            ),
        )


    def get_daily_data(self, char_id: int, *, default_level: int = 1) -> UserDailyDataProto:
        day = self._today()
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT init_level, exp, star, blue_stone, kill_num, killed_num,
                       first_blood_times, max_serial_kill_num, revenge_times,
                       game_share_times, complete_war_times, handover_day_quest_num,
                       fresh_lottery_times, use_cream_num
                FROM character_daily_stats
                WHERE char_id=? AND stat_day=?
                """,
                (int(char_id), day),
            ).fetchone()
        if row is None:
            return UserDailyDataProto(
                init_level=max(1, int(default_level)),
                exp=0,
                star=0,
                blue_stone=0,
                kill_num=0,
                killed_num=0,
                first_blood_times=0,
                max_serial_kill_num=0,
                revenge_times=0,
                game_share_times=0,
                complete_war_times=0,
                handover_day_quest_num=0,
                fresh_lottery_times=0,
                use_cream_num=0,
                item_data=DailyItemDataProto(item_list=()),
            )
        return UserDailyDataProto(
            init_level=int(row[0]),
            exp=int(row[1]),
            star=int(row[2]),
            blue_stone=int(row[3]),
            kill_num=int(row[4]),
            killed_num=int(row[5]),
            first_blood_times=int(row[6]),
            max_serial_kill_num=int(row[7]),
            revenge_times=int(row[8]),
            game_share_times=int(row[9]),
            complete_war_times=int(row[10]),
            handover_day_quest_num=int(row[11]),
            fresh_lottery_times=int(row[12]),
            use_cream_num=int(row[13]),
            item_data=DailyItemDataProto(item_list=()),
        )

    # ------------------------------------------------------------------
    # 2. Mail.Suggestion (C2S 12/0d)
    # ------------------------------------------------------------------
    def submit_suggestion(self, account: str, char_id: int, payload: bytes) -> list[bytes]:
        sug = decode_suggestion_request(payload)
        title = (sug.title or "").strip()[:128]
        content = (sug.content or "").strip()[:4096]
        if not title and not content:
            return [ChatSystemMessage("反馈提交失败：标题和内容不能同时为空。").encode()]
        now = int(time.time())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO player_suggestions(char_id, account, suggestion_type, title, content, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (int(char_id), str(account), int(sug.type or 0), title, content, now),
            )
        return [ChatSystemMessage("您的建议已收到并保存，感谢支持！").encode()]

    def list_suggestions(self, char_id: int | None = None) -> list[dict[str, Any]]:
        with self._conn() as conn:
            if char_id is not None:
                rows = conn.execute(
                    "SELECT suggestion_id, char_id, account, suggestion_type, title, content, created_at "
                    "FROM player_suggestions WHERE char_id=? ORDER BY suggestion_id DESC",
                    (int(char_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT suggestion_id, char_id, account, suggestion_type, title, content, created_at "
                    "FROM player_suggestions ORDER BY suggestion_id DESC"
                ).fetchall()
        return [
            {
                "suggestion_id": int(r[0]),
                "char_id": int(r[1]),
                "account": str(r[2]),
                "type": int(r[3]),
                "title": str(r[4]),
                "content": str(r[5]),
                "created_at": int(r[6]),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # 3. ClientSysInfo (C2S 07/6a)
    # ------------------------------------------------------------------
    def ingest_client_sys_info(self, char_id: int, payload: bytes) -> None:
        if len(payload) < 4 or payload[:2] != b"\x07\x6a":
            return
        pb_len = struct.unpack_from("<H", payload, 2)[0]
        raw_pb = payload[4 : 4 + pb_len] if len(payload) == 4 + pb_len else payload[2:]
        cpu_type, gpu_type, ping, fps = "", "", 0, 0
        try:
            info = ClientSysInfoProto.decode(raw_pb)
            cpu_type = str(info.cpu_type or "")[:128]
            gpu_type = str(info.gpu_type or "")[:128]
            ping = int(info.ping or 0)
            fps = int(info.frame or 0)
        except ValueError:
            pass
        now = int(time.time())
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO client_sys_info_logs(char_id, raw_blob, cpu_type, gpu_type, ping, frame_rate, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(char_id) DO UPDATE SET
                    raw_blob=excluded.raw_blob,
                    cpu_type=excluded.cpu_type,
                    gpu_type=excluded.gpu_type,
                    ping=excluded.ping,
                    frame_rate=excluded.frame_rate,
                    updated_at=excluded.updated_at
                """,
                (int(char_id), raw_pb, cpu_type, gpu_type, ping, fps, now),
            )

    # ------------------------------------------------------------------
    # 4. AlterName / SendChangeName (C2S 07/22 -> S2C 07/23)
    # ------------------------------------------------------------------
    def handle_change_name(self, account: str, char_id: int, payload: bytes) -> tuple[str | None, list[bytes]]:
        req = decode_change_name_request(payload)
        if not req.new_name:
            return None, [encode_rename_response(req.mode, RENAME_INVALID)]
        try:
            updated = self.character_store.rename_for_account(account, req.new_name)
        except CharacterNameTakenError:
            return None, [encode_rename_response(req.mode, RENAME_DUPLICATE)]
        except ValueError:
            return None, [encode_rename_response(req.mode, RENAME_INVALID)]
        # Consume rename card instance if explicitly passed (best-effort)
        if req.mode == 2 and req.item_instance_id > 0:
            with self._conn() as conn:
                pk = self._inventory_pk_col(conn)
                if pk is not None:
                    row = conn.execute(
                        f"SELECT quantity FROM character_inventory WHERE {pk}=? AND char_id=?",
                        (int(req.item_instance_id), int(char_id)),
                    ).fetchone()
                    if row is not None:
                        qty = int(row[0])
                        if qty <= 1:
                            conn.execute(
                                f"DELETE FROM character_inventory WHERE {pk}=? AND char_id=?",
                                (int(req.item_instance_id), int(char_id)),
                            )
                        else:
                            conn.execute(
                                f"UPDATE character_inventory SET quantity=quantity-1 WHERE {pk}=? AND char_id=?",
                                (int(req.item_instance_id), int(char_id)),
                            )
        return updated.char_name, [
            encode_rename_response(req.mode, RENAME_OK),
            ChatSystemMessage(f"改名成功！您的新角色名为「{updated.char_name}」。").encode(),
        ]

    # ------------------------------------------------------------------
    # 5. ShopPresentOneItem (C2S 06/2d -> S2C 06/2e + 06/2f + 15/03 + Mail)
    # ------------------------------------------------------------------
    def handle_shop_present(
        self,
        sender_account: str,
        sender_char_id: int,
        sender_name: str,
        payload: bytes,
    ) -> list[bytes]:
        def reject(message):
            return [b"\x06\x2e", ChatSystemMessage(message).encode()]

        if self.wallet_store is None or self.mailbox is None or self.shop_catalog is None:
            return reject("商城赠礼暂不可用。")
        try:
            req = decode_shop_present_request(payload)
            if req.shop_id != self.shop_catalog.table.shop_id:
                return reject("商城编号无效。")
            plan = self.shop_catalog.plan(encode_cart_purchase((req.line,)))
        except ValueError:
            return reject("赠礼失败，请检查商品、数量和有效期。")
        offer = plan.lines[0].offer
        count = req.line.count
        cost = offer.unit_price * count
        # Split non-stackable outfits just as a normal checkout would.
        items = tuple(
            (offer.item_id, min(offer.max_stack, count - offset), offer.bound, offer.duration_seconds)
            for offset in range(0, count, offer.max_stack)
        )
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT c.char_id, a.account, c.char_name "
                "FROM characters c JOIN accounts a ON a.id = c.account_id "
                "WHERE c.char_name=? COLLATE NOCASE",
                (req.recipient_name,),
            ).fetchone()
            if row is None:
                return reject(f"找不到玩家「{req.recipient_name}」。")
            target_char_id, target_account, target_name = row
            if target_char_id == sender_char_id:
                return reject("不能赠送给自己。")
            op_id = f"gift:{sender_char_id}:{uuid.uuid4().hex}"
            try:
                receipt = self.wallet_store.apply_in_transaction(
                    conn, sender_account, {offer.currency: -cost},
                    operation_id=op_id, expected_char_id=sender_char_id,
                    reason=f"gift item {offer.item_id} x{count} to {target_name}",
                )
            except InsufficientBalanceError:
                return reject("赠礼失败，余额不足。")
            if not receipt.applied or not self.mailbox.add_system_mail_in_transaction(
                conn, target_account, op_id,
                f"来自「{sender_name}」的商城礼物",
                req.message.strip() or f"好友「{sender_name}」在商城向您赠送了一件礼物！",
                items=items,
            ):
                raise ValueError("duplicate gift transaction")
            balance = receipt.balance
            return [
                encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind),
                b"\x06\x2e",
                encode_shop_notice(1, offer.item_id),
                ChatSystemMessage(f"已成功将礼物通过邮件赠送给「{target_name}」！").encode(),
            ]

    # ------------------------------------------------------------------
    # 6. Temporary Bag Claim (C2S 06/24 -> S2C 06/1a + 06/02) & Expiry Sweep (S2C 06/2a)
    # ------------------------------------------------------------------
    @staticmethod
    def _inventory_pk_col(conn: sqlite3.Connection) -> str | None:
        """Return the primary key column name of ``character_inventory`` (``instance_id`` on live DB, ``id`` in legacy tests)."""
        cols = [str(r[1]) for r in conn.execute("PRAGMA table_info(character_inventory)").fetchall()]
        if not cols:
            return None
        if "instance_id" in cols:
            return "instance_id"
        if "id" in cols:
            return "id"
        return None

    def count_temporary_bag_items(self, char_id: int) -> int:
        """Return count of pending unclaimed items in Temporary Backpack (PackageID.TEMP)."""
        with self._conn() as conn:
            if self._inventory_pk_col(conn) is None:
                return 0
            row = conn.execute(
                "SELECT COUNT(*) FROM character_inventory WHERE char_id=? AND bag_id=?",
                (int(char_id), int(PackageID.TEMP)),
            ).fetchone()
            return int(row[0]) if row is not None else 0

    def claim_temporary_bag(self, char_id: int, *, main_capacity: int = 15) -> list[bytes]:
        frames: list[bytes] = []
        with self._conn() as conn:
            pk = self._inventory_pk_col(conn)
            if pk is None:
                return [encode_temp_bag_notice()]
            temp_rows = conn.execute(
                f"SELECT {pk}, item_id, quantity, bound, expires_at FROM character_inventory "
                f"WHERE char_id=? AND bag_id=? ORDER BY {pk} ASC",
                (int(char_id), int(PackageID.TEMP)),
            ).fetchall()
            if not temp_rows:
                return [encode_temp_bag_notice()]
            used = {
                int(r[0])
                for r in conn.execute(
                    "SELECT slot FROM character_inventory WHERE char_id=? AND bag_id=1",
                    (int(char_id),),
                ).fetchall()
            }
            free_slots = [s for s in range(max(15, int(main_capacity))) if s not in used]
            moved = 0
            for (inst_id, item_id, qty, bound, expires_at), slot in zip(temp_rows, free_slots):
                conn.execute(
                    f"UPDATE character_inventory SET bag_id=1, slot=? WHERE {pk}=? AND char_id=?",
                    (slot, int(inst_id), int(char_id)),
                )
                w = WireItem(
                    instance_id=int(inst_id),
                    item_base_id=int(item_id),
                    bag_type=PackageID.MAIN,
                    slot=slot,
                    attribute=ItemAttribute(
                        num=int(qty),
                        bind=bool(bound),
                        overdue_time_in_sec=(int(expires_at) if int(expires_at or 0) > 0 else None),
                    ),
                )
                frames.append(encode_add_item(w))
                moved += 1
        frames.append(encode_temp_bag_notice())
        if moved > 0:
            frames.append(ChatSystemMessage(f"已从临时背包提取 {moved} 件物品至主背包。").encode())
        return frames

    def sweep_expired_items(self, char_id: int, *, now_sec: int | None = None) -> list[bytes]:
        now = int(time.time()) if now_sec is None else int(now_sec)
        expired_ids: list[int] = []
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            pk = self._inventory_pk_col(conn)
            if pk is None:
                return []
            rows = conn.execute(
                f"SELECT {pk} FROM character_inventory WHERE char_id=? AND expires_at > 0 AND expires_at <= ?",
                (int(char_id), now),
            ).fetchall()
            expired_ids = [int(r[0]) for r in rows]
            if expired_ids:
                placeholders = ",".join("?" for _ in expired_ids)
                conn.execute(
                    f"DELETE FROM character_inventory WHERE char_id=? AND {pk} IN ({placeholders})",
                    (int(char_id), *expired_ids),
                )
        if not expired_ids:
            return []
        return [encode_item_expired_batch_delete(expired_ids)]

    # ------------------------------------------------------------------
    # 7. EquipAddFee (C2S 06/31 -> S2C 06/1d + 15/03) & Near-Expiry Notices
    # ------------------------------------------------------------------
    def handle_equip_add_fee(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        *,
        now_sec: int | None = None,
    ) -> list[bytes]:
        """Handle native 10B ``C2S 06/31`` ``EquipAddFee`` (``0x100602d0``, ``<BBII``)."""
        if len(payload) != 10 or payload[:2] != b"\x06\x31":
            raise ValueError(f"C2S 06/31 EquipAddFee requires exactly 10B, got {len(payload)}B")
        # ShortcutBuy (record 4040:82,150) passes m_time in seconds.
        # The Lua binding at 0x10084b47 passes both values through unchanged.
        inst_id, add_seconds = struct.unpack_from("<II", payload, 2)
        if self.wallet_store is None:
            return [ChatSystemMessage("装备续费暂不可用。").encode()]
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            pk = self._inventory_pk_col(conn)
            if pk is None:
                return [ChatSystemMessage("背包未初始化。").encode()]
            row = conn.execute(
                f"SELECT item_id, expires_at FROM character_inventory WHERE {pk}=? AND char_id=?",
                (inst_id, char_id),
            ).fetchone()
            if row is None:
                return [ChatSystemMessage("找不到该装备。").encode()]
            item_id, old_expires = int(row[0]), int(row[1] or 0)
            tier = _renewal_tier(item_id, add_seconds)
            if old_expires <= 0 or tier is None:
                return [ChatSystemMessage("该装备不支持所选续费期限。").encode()]
            now = int(time.time()) if now_sec is None else int(now_sec)
            new_expires = max(now, old_expires) + add_seconds
            if new_expires > 0xFFFFFFFF:
                raise ValueError("expiry exceeds client timestamp")
            try:
                receipt = self.wallet_store.apply_in_transaction(
                    conn, account, {Currency.NAMES[tier.currency]: -tier.price},
                    operation_id=f"renew:{char_id}:{inst_id}:{uuid.uuid4().hex}",
                    expected_char_id=char_id, reason=f"renew item {item_id} +{add_seconds}s",
                )
            except InsufficientBalanceError:
                return [ChatSystemMessage("装备续费失败，余额不足。").encode()]
            if not receipt.applied or conn.execute(
                f"UPDATE character_inventory SET expires_at=? WHERE {pk}=? AND char_id=?",
                (new_expires, inst_id, char_id),
            ).rowcount != 1:
                raise ValueError("renewal not applied")
            balance = receipt.balance
            return [
                encode_money_snapshot(cash=balance.cash, bind=balance.bind, unbind=balance.unbind),
                encode_item_overdue_update(inst_id, new_expires, 0),
                ChatSystemMessage(f"装备有效期已延长 {add_seconds // 86400} 天。").encode(),
            ]

    def near_expiry_notices(
        self,
        char_id: int,
        *,
        now_sec: int | None = None,
        window_sec: int = 86400,
    ) -> list[bytes]:
        """Return ``S2C 06/1d`` notices for items expiring within ``window_sec``."""
        now = int(time.time()) if now_sec is None else int(now_sec)
        cutoff = now + max(1, int(window_sec))
        with self._conn() as conn:
            pk = self._inventory_pk_col(conn)
            if pk is None:
                return []
            rows = conn.execute(
                f"SELECT {pk}, expires_at FROM character_inventory "
                "WHERE char_id=? AND expires_at > ? AND expires_at <= ?",
                (int(char_id), now, cutoff),
            ).fetchall()
        return [encode_item_overdue_update(int(r[0]), int(r[1]), 1) for r in rows]
