"""Owned persistent mailbox using the native list/detail protobuf envelopes + attachments."""
import json
import sqlite3
import struct
import time
import uuid

try:
    from server.myhero_inventory_codec import (
        ItemAttribute,
        PackageID,
        WireItem,
        encode_add_item,
    )
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_outer_loop_codec import ChatSystemMessage
    from server.myhero_proto_codec import (
        MailAllItemDataProto,
        MailDetailProto,
        MailTitleListProto,
        MailTitleProto,
    )
    from server.myhero_wallets import MAX_BALANCE, WalletStore, _utc_now
except ModuleNotFoundError:
    from myhero_inventory_codec import (
        ItemAttribute,
        PackageID,
        WireItem,
        encode_add_item,
    )
    from myhero_money_codec import encode_money_snapshot
    from myhero_outer_loop_codec import ChatSystemMessage
    from myhero_proto_codec import (
        MailAllItemDataProto,
        MailDetailProto,
        MailTitleListProto,
        MailTitleProto,
    )
    from myhero_wallets import MAX_BALANCE, WalletStore, _utc_now


def envelope(command, pb):
    if len(pb) > 0xFFFF:
        raise ValueError("mail protobuf exceeds native envelope")
    return struct.pack("<BBH", 0x12, command, len(pb)) + pb


class LocalMailbox:
    def __init__(self, path, privacy_checker=None):
        self.wallets = WalletStore(path)
        self._privacy_checker = privacy_checker
        with self.wallets._connection() as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_mail (
                mail_id INTEGER PRIMARY KEY AUTOINCREMENT,
                char_id INTEGER NOT NULL REFERENCES characters(char_id),
                created_at INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,
                read_state INTEGER NOT NULL DEFAULT 0 CHECK(read_state IN (0,1)),
                from_id INTEGER NOT NULL DEFAULT 0,dest_id INTEGER NOT NULL DEFAULT 0,
                from_name TEXT NOT NULL DEFAULT 'System',dest_name TEXT NOT NULL DEFAULT '',
                operation_id TEXT NOT NULL,UNIQUE(char_id,operation_id))"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS character_mail_attachments (
                mail_id INTEGER PRIMARY KEY REFERENCES character_mail(mail_id) ON DELETE CASCADE,
                money_stars INTEGER NOT NULL DEFAULT 0 CHECK(money_stars >= 0),
                items_json TEXT NOT NULL DEFAULT '[]',
                claimed INTEGER NOT NULL DEFAULT 0 CHECK(claimed IN (0,1)))"""
            )

    @staticmethod
    def _normalize_items(items):
        normalized = []
        for entry in items or ():
            if len(entry) == 2:
                item_id, qty = entry
                bound, duration = False, 0
            elif len(entry) == 4:
                item_id, qty, bound, duration = entry
            else:
                raise ValueError("mail attachment item must be (item_id, qty) or (item_id, qty, bound, duration_sec)")
            if not (1 <= int(item_id) <= 0xFFFF) or not (1 <= int(qty) <= 0xFFFFFFFF):
                raise ValueError("invalid mail attachment item_id or quantity")
            normalized.append([int(item_id), int(qty), bool(bound), max(0, int(duration))])
        return normalized

    def add_system_mail(self, account, operation_id, title, body, *, stars=0, items=()):
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            self.add_system_mail_in_transaction(db, account, operation_id, title, body, stars=stars, items=items)

    def add_system_mail_in_transaction(self, db, account, operation_id, title, body, *, stars=0, items=()):
        if not db.in_transaction:
            raise ValueError("mail delivery requires an open transaction")
        if not isinstance(title, str) or not title or len(title.encode("utf-8")) > 64:
            raise ValueError("invalid system mail title")
        if not isinstance(body, str) or len(body.encode("utf-8")) > 8192:
            raise ValueError("invalid mail body")
        if type(stars) is not int or not (0 <= stars <= MAX_BALANCE):
            raise ValueError("invalid mail star attachment")
        norm_items = self._normalize_items(items)
        char_id = self.wallets._character_id(db, account)
        cur = db.execute(
            "INSERT INTO character_mail(char_id,created_at,title,body,operation_id) VALUES(?,?,?,?,?) "
            "ON CONFLICT(char_id,operation_id) DO NOTHING",
            (char_id, int(time.time()), title, body, operation_id),
        )
        if cur.rowcount == 1 and (stars > 0 or norm_items):
            mail_id = cur.lastrowid
            db.execute(
                "INSERT INTO character_mail_attachments(mail_id,money_stars,items_json,claimed) VALUES(?,?,?,0)",
                (mail_id, stars, json.dumps(norm_items, separators=(",", ":"))),
            )

        return cur.rowcount == 1

    @staticmethod
    def _encode_attachment_preview(items_list):
        if not items_list:
            return b""
        blobs = []
        now_sec = int(time.time())
        for idx, (item_id, qty, bound, duration) in enumerate(items_list):
            exp = (now_sec + duration) if duration > 0 else None
            w = WireItem(
                instance_id=0x70000000 + idx + 1,
                item_base_id=int(item_id),
                bag_type=PackageID.MAIN,
                slot=idx,
                attribute=ItemAttribute(num=int(qty), bind=bool(bound), overdue_time_in_sec=exp),
            )
            blobs.append(w.encode())
        return MailAllItemDataProto(tuple(blobs)).encode()

    @staticmethod
    def _snapshot(db, char_id):
        rows = db.execute(
            """SELECT m.mail_id, m.created_at, m.title, m.read_state, m.from_id, m.dest_id,
                      m.from_name, m.dest_name, COALESCE(a.claimed, 1), COALESCE(a.money_stars, 0),
                      COALESCE(a.items_json, '[]')
               FROM character_mail m
               LEFT JOIN character_mail_attachments a ON a.mail_id = m.mail_id
               WHERE m.char_id=? ORDER BY m.mail_id DESC LIMIT 100""",
            (char_id,),
        ).fetchall()
        # Mail.lua AddMailID/SaveMail: system mailbox is type=1 with both
        # endpoint IDs zero; unread/read states are 1/2, not 0/1.
        entries = []
        for mid, created, title, state, source, dest, source_name, dest_name, claimed, stars, items_json in rows:
            has_att = (claimed == 0) and (stars > 0 or items_json not in ("", "[]"))
            entries.append(
                MailTitleProto(
                    created,
                    1,
                    mid,
                    state + 1,
                    title,
                    from_id=source,
                    dest_id=dest,
                    from_user_name=source_name,
                    dest_user_name=dest_name,
                    have_attachment=has_att,
                )
            )
        unread = db.execute(
            "SELECT count(*) FROM character_mail WHERE char_id=? AND read_state=0", (char_id,)
        ).fetchone()[0]
        return [envelope(6, MailTitleListProto(tuple(entries)).encode()), struct.pack("<BBI", 0x12, 8, unread)]

    @staticmethod
    def _decode_send(payload):
        # Native 0x10051088/0x100510e7/0x10051188: recipient@2,
        # title@34, body length@66, UTF-8 NUL-terminated body@68.
        if len(payload) < 69:
            raise ValueError("truncated send-mail request")
        length = struct.unpack_from("<H", payload, 66)[0]
        if not 1 <= length <= 1025 or len(payload) != 68 + length or payload[-1] != 0:
            raise ValueError("invalid send-mail body length")
        recipient = payload[2:34].split(b"\0", 1)[0].decode("utf-8")
        title = payload[34:66].split(b"\0", 1)[0].decode("utf-8")
        body = payload[68:-1].decode("utf-8")
        if not recipient or not title or not body or "\0" in body:
            raise ValueError("mail recipient/title/body must not be empty")
        if any(ord(c) < 32 and c not in "\r\n\t" for c in recipient + title + body):
            raise ValueError("mail control character")
        return recipient, title, body

    def _send_text(self, db, char_id, payload):
        recipient, title, body = self._decode_send(payload)
        dest = db.execute(
            "SELECT char_id,char_name FROM characters WHERE char_name=? COLLATE NOCASE",
            (recipient,),
        ).fetchone()
        if dest is None or dest[0] == char_id:
            return False
        if self._privacy_checker is not None:
            flags = self._privacy_checker(int(dest[0])) or {}
            if flags.get("decline_stranger_mail"):
                has_links = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='character_social_links'"
                ).fetchone()
                is_friend = False
                if has_links is not None:
                    is_friend = (
                        db.execute(
                            "SELECT 1 FROM character_social_links "
                            "WHERE owner_char_id=? AND target_char_id=? AND relation_type=1 LIMIT 1",
                            (int(dest[0]), int(char_id)),
                        ).fetchone()
                        is not None
                    )
                if not is_friend:
                    return False
        created = int(time.time())
        recent = db.execute(
            "SELECT 1 FROM character_mail WHERE char_id=? AND dest_id!=0 AND created_at>? LIMIT 1",
            (char_id, created - 2),
        ).fetchone()
        if recent:
            return False
        source_name = db.execute("SELECT char_name FROM characters WHERE char_id=?", (char_id,)).fetchone()[0]
        operation = "text:" + uuid.uuid4().hex
        # Distinct owned copies keep deleting one mailbox from deleting the other.
        db.execute(
            "INSERT INTO character_mail(char_id,created_at,title,body,read_state,dest_id,dest_name,operation_id) "
            "VALUES(?,?,?,?,1,?,?,?)",
            (char_id, created, title, body, dest[0], dest[1], operation + ":sent"),
        )
        db.execute(
            "INSERT INTO character_mail(char_id,created_at,title,body,from_id,from_name,operation_id) "
            "VALUES(?,?,?,?,?,?,?)",
            (dest[0], created, title, body, char_id, source_name, operation + ":received"),
        )
        return True

    @staticmethod
    def _bag_capacity(db, char_id):
        try:
            row = db.execute(
                "SELECT unlocked_slots FROM character_bag_slots WHERE char_id=? AND bag_type=1",
                (char_id,),
            ).fetchone()
            if row is not None:
                return max(15, min(25, int(row[0])))
        except sqlite3.OperationalError:
            pass
        return 15

    def _claim_attachment(self, db, char_id, mid):
        att = db.execute(
            "SELECT money_stars, items_json, claimed FROM character_mail_attachments WHERE mail_id=?",
            (mid,),
        ).fetchone()
        if att is None or att[2] != 0:
            return []
        stars, items_json, _ = att
        items_list = json.loads(items_json) if items_json else []
        if stars <= 0 and not items_list:
            return []
        extra_frames = []
        now_sec = int(time.time())
        if items_list:
            # Ensure character_inventory exists before checking free slots.
            has_inv = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='character_inventory'"
            ).fetchone()
            if has_inv is None:
                return [ChatSystemMessage("邮件附件领取失败：背包存储未初始化。").encode()]
            cap = self._bag_capacity(db, char_id)
            used_slots = {
                int(r[0])
                for r in db.execute(
                    "SELECT slot FROM character_inventory WHERE char_id=? AND bag_id=1",
                    (char_id,),
                ).fetchall()
            }
            free_slots = [s for s in range(cap) if s not in used_slots]
            if len(free_slots) < len(items_list):
                return [ChatSystemMessage("背包空间不足，无法领取邮件附件。").encode()]
            created_iso = _utc_now()
            for slot, (item_id, qty, bound, duration) in zip(free_slots, items_list):
                expires_at = (now_sec + int(duration)) if int(duration) > 0 else 0
                cur = db.execute(
                    """INSERT INTO character_inventory(char_id,bag_id,slot,item_id,quantity,bound,expires_at,created_at)
                       VALUES(?,1,?,?,?,?,?,?)""",
                    (char_id, slot, int(item_id), int(qty), int(bool(bound)), expires_at, created_iso),
                )
                inst_id = int(cur.lastrowid)
                w = WireItem(
                    instance_id=inst_id,
                    item_base_id=int(item_id),
                    bag_type=PackageID.MAIN,
                    slot=slot,
                    attribute=ItemAttribute(
                        num=int(qty),
                        bind=bool(bound),
                        overdue_time_in_sec=(expires_at if expires_at > 0 else None),
                        viewed=False,
                    ),
                )
                extra_frames.append(encode_add_item(w))
        if stars > 0:
            wrow = db.execute(
                "SELECT cash, bind, unbind FROM character_wallets WHERE char_id=?", (char_id,)
            ).fetchone()
            cash, bind, unbind = wrow if wrow is not None else (0, 0, 0)
            new_cash = min(MAX_BALANCE, cash + int(stars))
            ts_str = _utc_now()
            if wrow is None:
                db.execute(
                    "INSERT INTO character_wallets(char_id,cash,bind,unbind,updated_at) VALUES(?,?,?,?,?)",
                    (char_id, new_cash, bind, unbind, ts_str),
                )
            else:
                db.execute(
                    "UPDATE character_wallets SET cash=?, updated_at=? WHERE char_id=?",
                    (new_cash, ts_str, char_id),
                )
            delta_cash = new_cash - cash
            if delta_cash > 0:
                db.execute(
                    "INSERT OR IGNORE INTO wallet_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (char_id, f"mail_claim:{mid}", delta_cash, 0, 0, f"mail attachment #{mid}", new_cash, bind, unbind, ts_str),
                )
            extra_frames.append(encode_money_snapshot(cash=new_cash, bind=bind, unbind=unbind))
        db.execute("UPDATE character_mail_attachments SET claimed=1 WHERE mail_id=?", (mid,))
        db.execute("UPDATE character_mail SET read_state=1 WHERE mail_id=? AND char_id=?", (mid, char_id))
        extra_frames.append(ChatSystemMessage("邮件附件领取成功！").encode())
        return extra_frames

    def handle(self, account, char_id, payload, prepare_delivery):
        if payload[:2] not in (b"\x12\x09", b"\x12\x02", b"\x12\x03", b"\x12\x04", b"\x12\x01"):
            return None
        cmd = payload[1]
        if cmd != 1 and len(payload) != (2 if cmd == 9 else 6):
            raise ValueError("invalid mail request size")
        with self.wallets._connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            if self.wallets._character_id(db, account) != char_id:
                raise ValueError("mailbox actor is not owned")
            frames = []
            if cmd == 1:
                if not self._send_text(db, char_id, payload):
                    return [b"\x12\x0a"]
            elif cmd != 9:
                mid = int.from_bytes(payload[2:6], "little")
                row = db.execute(
                    "SELECT body FROM character_mail WHERE mail_id=? AND char_id=?", (mid, char_id)
                ).fetchone()
                if row is None:
                    raise ValueError("mail is absent or belongs to another actor")
                if cmd == 2:
                    att = db.execute(
                        "SELECT money_stars, items_json, claimed FROM character_mail_attachments WHERE mail_id=?",
                        (mid,),
                    ).fetchone()
                    if att is not None and att[2] == 0:
                        stars = int(att[0]) if att[0] > 0 else None
                        items_list = json.loads(att[1]) if att[1] else []
                        all_item_data = self._encode_attachment_preview(items_list)
                    else:
                        stars = None
                        all_item_data = b""
                    frames.append(envelope(7, MailDetailProto(mid, row[0], all_item_data, send_money=stars).encode()))
                    db.execute("UPDATE character_mail SET read_state=1 WHERE mail_id=? AND char_id=?", (mid, char_id))
                elif cmd == 3:
                    db.execute("DELETE FROM character_mail_attachments WHERE mail_id=?", (mid,))
                    db.execute("DELETE FROM character_mail WHERE mail_id=? AND char_id=?", (mid, char_id))
                elif cmd == 4:
                    frames.extend(self._claim_attachment(db, char_id, mid))
            frames.extend(self._snapshot(db, char_id))
            for frame in frames:
                prepare_delivery(frame)
            return frames
