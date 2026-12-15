"""Authenticated session chat; bounded queues, public/room/team/world/guild/private/speaker channels."""
import math
import sqlite3
import time
import weakref

try:
    from server.myhero_outer_loop_codec import (
        ChatSendRequest,
        ChatChannelBroadcast,
        ChatPrivateSendRequest,
        ChatPrivateMessage,
        ChatSystemMessage,
        S2C_CHAT_PRIVATE_RECV,
        S2C_CHAT_PRIVATE_SENT,
    )
    from server.myhero_wave18_codec import (
        encode_system_marquee_s2c,
    )
    from server.myhero_item_equip_message_catalog import SYSTEM_MESSAGE_CATALOG
    from server.myhero_wave18_systems import get_default_key_filter
except ModuleNotFoundError:
    from myhero_outer_loop_codec import (
        ChatSendRequest,
        ChatChannelBroadcast,
        ChatPrivateSendRequest,
        ChatPrivateMessage,
        ChatSystemMessage,
        S2C_CHAT_PRIVATE_RECV,
        S2C_CHAT_PRIVATE_SENT,
    )
    from myhero_wave18_codec import (
        encode_system_marquee_s2c,
    )
    from myhero_item_equip_message_catalog import SYSTEM_MESSAGE_CATALOG
    from myhero_wave18_systems import get_default_key_filter


class LocalChatHub:
    def __init__(self, key_filter=None):
        self.sessions = weakref.WeakValueDictionary()
        self.last_sent = {}
        self.key_filter = key_filter or get_default_key_filter()

    def register(self, session):
        self.sessions[session.conn_id] = session

    def unregister(self, conn_id):
        self.sessions.pop(conn_id, None)
        self.last_sent.pop(conn_id, None)

    @staticmethod
    def selected(session):
        machine = session.postauth_machine
        return (
            session.authenticated_account is not None
            and session.selected_character_id is not None
            and machine is not None
            and machine.character is not None
            and machine.character.char_id == session.selected_character_id
            and machine.phase.name not in ("DISCONNECTED", "AWAITING_GATEWAY_LOGIN")
        )

    @staticmethod
    def _validate_message(text):
        if not text.strip() or len(text.encode("utf-8")) > 240:
            raise ValueError("chat message must contain 1..240 UTF-8 bytes")
        if any(ord(c) < 32 and c not in ("\t",) for c in text):
            raise ValueError("chat control character")

    def _sanitize(self, text: str) -> str:
        return self.key_filter.sanitize(text) if self.key_filter is not None else text

    @staticmethod
    def _is_muted(session) -> bool:
        item_svc = getattr(session, "item_service", None)
        char_id = getattr(session, "selected_character_id", None)
        if item_svc is not None and char_id is not None and hasattr(item_svc, "is_muted"):
            try:
                return bool(item_svc.is_muted(char_id))
            except Exception:
                return False
        return False

    @staticmethod
    def _speaker_extra_flag(session) -> int:
        """Encode ``S2C 05/05``/``05/06``/``05/0b`` ``flags_u8`` (``EngineCore.dll 0x100538b2..0x100538d3``):
        - bit 0 (``0x01``): ``m_ChatEffect`` (color chat: ``ItemBuff (1,6)`` OR ``VipLevel.colorfulChat`` VIP 4..7)
        - bit 1 (``0x02``): ``m_ChatVipShow`` (VIP badge in chat: ``VipLevel.showVipInChat`` VIP 1..7)
        """
        flag = 0
        item_svc = getattr(session, "item_service", None)
        char_id = getattr(session, "selected_character_id", None)
        if item_svc is not None and char_id is not None and hasattr(item_svc, "has_color_chat"):
            try:
                if item_svc.has_color_chat(char_id):
                    flag |= 1
            except Exception:
                pass
        vip_level = 0
        vip_svc = getattr(session, "vip_bag_service", None)
        if vip_svc is not None and char_id is not None and hasattr(vip_svc, "get_vip_badge"):
            try:
                vip_level = int(vip_svc.get_vip_badge(char_id)[0])
            except Exception:
                vip_level = 0
        if vip_level >= 1:
            flag |= 2  # 3395_VipLevel.csv: showVipInChat=1 for VIP 1..7
        if vip_level >= 4:
            flag |= 1  # 3395_VipLevel.csv: colorfulChat=1 for VIP 4..7
        return flag

    def _check_cooldown(self, conn_id):
        now = time.monotonic()
        if now - self.last_sent.get(conn_id, -1e9) < 0.25:
            raise ValueError("chat cooldown")
        return now

    @staticmethod
    def _safe_name(session):
        return session.postauth_machine.character.char_name.encode("utf-8")[:31].decode("utf-8", errors="ignore")

    def broadcast_marquee(self, message: str, *, msg_type: int = 1) -> bytes:
        """Broadcast top system announcement (S2C 05/09) to all online selected sessions."""
        clean = self._sanitize(message)
        frame = encode_system_marquee_s2c(clean, msg_type=msg_type)
        for peer in tuple(self.sessions.values()):
            if self.selected(peer) and len(peer.pending_frames) < 64:
                peer.pending_frames.append(frame)
        return frame

    @staticmethod
    def _same_team(sender, peer):
        if sender.battle is not None or peer.battle is not None:
            return (sender.battle is not None and peer.battle is not None
                    and sender.battle.is_ally(peer.battle))
        camp = sender.room_service.camp_for_character(sender.selected_character_id)
        return camp > 0 and camp == peer.room_service.camp_for_character(peer.selected_character_id)

    def send(self, session, payload):
        request = ChatSendRequest.decode(payload)
        if not self.selected(session):
            raise ValueError("chat sender is not authenticated and selected")
        if self._is_muted(session):
            return [ChatSystemMessage("您当前处于禁言状态，不能与其他玩家聊天。").encode()]
        # Native Lua enums: 1=BigHorn(World), 2=Guild, 3=Room, 4=Team, 5=Around, 6=SmallHorn(World).
        if request.channel not in (1, 2, 3, 4, 5, 6):
            raise ValueError("chat channel is not connected")
        # EngineCore 0x100fd558 registers GongHui=2. This build has no
        # membership store. Never substitute a global audience for a guild.
        if request.channel == 2:
            return [ChatSystemMessage(SYSTEM_MESSAGE_CATALOG[152].text).encode()]
        room = (
            session.room_service.registry.room_for_character(session.selected_character_id)
            if session.room_service is not None
            else None
        )
        if request.channel in (3, 4) and room is None:
            raise ValueError("room chat requires a room")
        self._validate_message(request.message)
        now = self._check_cooldown(session.conn_id)
        name = self._safe_name(session)
        clean_msg = self._sanitize(request.message)
        # 05/06 and 05/0b both set channel 101 (private) in EngineCore.
        # A horn uses the normal 05/05 channel packet, exactly once.
        frame = ChatChannelBroadcast(
            request.channel, session.selected_character_id, name, clean_msg,
            flags_u8=self._speaker_extra_flag(session),
        ).encode()
        is_global = request.channel in (1, 6)
        recipients = []
        for peer in tuple(self.sessions.values()):
            if peer is session or not self.selected(peer) or len(peer.pending_frames) >= 64:
                continue
            if not is_global:
                if peer.postauth_machine.phase != session.postauth_machine.phase:
                    continue
                peer_room = (
                    peer.room_service.registry.room_for_character(peer.selected_character_id)
                    if peer.room_service is not None
                    else None
                )
                if room is not None:
                    if peer_room is None or peer_room.room_id != room.room_id:
                        continue
                    if request.channel == 4 and not self._same_team(session, peer):
                        continue
                elif peer_room is not None:
                    continue
                if request.channel == 5 and session.battle is not None:
                    if peer.battle is None or math.dist(session.battle.main_position, peer.battle.main_position) > 30:
                        continue
            recipients.append(peer)
        response = [frame]
        if is_global:
            item_id, missing = (1004, 154) if request.channel == 1 else (1003, 153)
            store = getattr(session, "item_service", None)
            try:
                update = store.consume_chat_horn(
                    session.authenticated_account, session.selected_character_id, item_id
                ) if store is not None else None
            except sqlite3.Error:
                return [ChatSystemMessage("背包暂时不可用，喇叭消息未发送。").encode()]
            if update is None:
                return [ChatSystemMessage(SYSTEM_MESSAGE_CATALOG[missing].text).encode()]
            response.append(update)
        for peer in recipients:
            peer.pending_frames.append(frame)
        self.last_sent[session.conn_id] = now
        return response

    def _find_target(self, target_name: str):
        low = target_name.lower()
        for peer in tuple(self.sessions.values()):
            if not self.selected(peer):
                continue
            if peer.postauth_machine.character.char_name.lower() == low:
                return peer
        return None

    @staticmethod
    def _is_blocked_stranger_whisper(session, target_session) -> bool:
        growth = getattr(target_session, "outer_growth_service", None) or getattr(
            session, "outer_growth_service", None
        )
        if growth is None:
            return False
        flags = growth.get_privacy_flags(target_session.selected_character_id) or {}
        if not flags.get("shield_stranger_pri_chat"):
            return False
        social = getattr(target_session, "social_service", None) or getattr(session, "social_service", None)
        is_friend = (
            social.is_friend(target_session.selected_character_id, session.selected_character_id)
            if social is not None and hasattr(social, "is_friend")
            else False
        )
        return not is_friend

    def send_private(self, session, payload):
        """Handle native C2S ``05/04`` private chat -> unicast ``05/06`` to target & ``05/0b`` to sender."""
        request = ChatPrivateSendRequest.decode(payload)
        if not self.selected(session):
            raise ValueError("private chat sender is not authenticated and selected")
        if self._is_muted(session):
            return [ChatSystemMessage("您当前处于禁言状态，无法发送私聊。").encode()]
        target_name = request.target_name.strip()
        if not target_name:
            raise ValueError("private chat target name must not be empty")
        self._validate_message(request.message)
        now = self._check_cooldown(session.conn_id)
        sender_name = self._safe_name(session)
        clean_msg = self._sanitize(request.message)
        target_session = self._find_target(target_name)
        self.last_sent[session.conn_id] = now
        if target_session is None or target_session is session:
            return [ChatSystemMessage(f"私聊发送失败：玩家「{target_name}」不在线或不能私聊自己。").encode()]
        social = getattr(session, "social_service", None) or getattr(target_session, "social_service", None)
        try:
            if social is not None and social.private_chat_blocked(
                    session.selected_character_id, target_session.selected_character_id):
                return [ChatSystemMessage(SYSTEM_MESSAGE_CATALOG[159].text).encode()]
            stranger_blocked = self._is_blocked_stranger_whisper(session, target_session)
        except sqlite3.Error:
            return [ChatSystemMessage("暂时无法确认私聊设置，消息未发送。").encode()]
        if stranger_blocked:
            return [ChatSystemMessage(f"私聊发送失败：玩家「{target_name}」已开启屏蔽陌生人私聊。").encode()]
        sender_flags = self._speaker_extra_flag(session)
        recv_frame = ChatPrivateMessage(
            S2C_CHAT_PRIVATE_RECV,
            session.selected_character_id,
            sender_name,
            clean_msg,
            flags_u8=sender_flags,
        ).encode()
        sent_frame = ChatPrivateMessage(
            S2C_CHAT_PRIVATE_SENT,
            target_session.selected_character_id,
            self._safe_name(target_session),
            clean_msg,
            flags_u8=sender_flags,
        ).encode()
        if len(target_session.pending_frames) >= 64:
            return [ChatSystemMessage("对方消息队列已满，请稍后重试。").encode()]
        target_session.pending_frames.append(recv_frame)
        return [sent_frame]

    @staticmethod
    def send_whisper_0502(session, payload):
        """Legacy gateway entry. EngineCore 0x10053f34 identifies this as a GM command."""
        raise ValueError("05/02 is not a player chat request")
