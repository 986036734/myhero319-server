"""Local MagicBox (Lottery) grid-flip and refresh service for Family ``0x07``.

Explicit local compatibility policy:
- ``open_grid_cost`` is ``0`` (never debits unverified official star prices).
- Grid rewards are bounded local-policy star prizes (``0`` / ``5`` / ``10`` / ``20``
  stars or ``empty`` / ``free_open_chance``) atomically credited to
  ``WalletStore`` with a unique ``operation_id`` per board cell before
  committing the flip.
- Official server drop tables and paid refresh-item consumption are NOT claimed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import random
import threading
from typing import Callable
import uuid

try:
    from server.myhero_magicbox_codec import (
        MagicBoxCodecError,
        REFRESH_COST_ITEM_TO_QUALITY,
        _GRID_COUNTS,
        decode_magicbox_open_grid_request,
        decode_magicbox_refresh_request,
        encode_magicbox_free_refresh_count,
        encode_magicbox_initialization,
        encode_magicbox_open_grid_result,
    )
    from server.myhero_money_codec import encode_money_snapshot
    from server.myhero_proto_codec import LotteryGridDataProto
    from server.myhero_wallets import WalletStore
except ModuleNotFoundError:
    from myhero_magicbox_codec import (  # type: ignore[no-redef]
        MagicBoxCodecError,
        REFRESH_COST_ITEM_TO_QUALITY,
        _GRID_COUNTS,
        decode_magicbox_open_grid_request,
        decode_magicbox_refresh_request,
        encode_magicbox_free_refresh_count,
        encode_magicbox_initialization,
        encode_magicbox_open_grid_result,
    )
    from myhero_money_codec import encode_money_snapshot  # type: ignore[no-redef]
    from myhero_proto_codec import LotteryGridDataProto  # type: ignore[no-redef]
    from myhero_wallets import WalletStore  # type: ignore[no-redef]

# Bounded local-policy star prizes per flip (explicit local compatibility policy).
_LOCAL_STAR_POOL: tuple[int, ...] = (0, 5, 10, 10, 15, 20)
_DEFAULT_FREE_REFRESHES = 5


@dataclass
class _MagicBoxBoard:
    board_id: str
    quality: int
    opened: dict[int, LotteryGridDataProto] = field(default_factory=dict)
    free_refreshes: int = _DEFAULT_FREE_REFRESHES


class LocalMagicBoxService:
    """In-memory per-character MagicBox boards backed by transactional ``WalletStore`` credits."""

    def __init__(self, wallet_store: WalletStore, *, rng: random.Random | None = None) -> None:
        self.wallets = wallet_store
        self._rng = rng or random.Random()
        self._boards: dict[int, _MagicBoxBoard] = {}
        self._lock = threading.RLock()

    def _board(self, char_id: int) -> _MagicBoxBoard:
        board = self._boards.get(char_id)
        if board is None:
            board = _MagicBoxBoard(board_id=uuid.uuid4().hex[:12], quality=1)
            self._boards[char_id] = board
        return board

    def open_window_init_frame(self, char_id: int) -> bytes:
        with self._lock:
            board = self._board(char_id)
            opened = tuple(board.opened[i] for i in sorted(board.opened))
            return encode_magicbox_initialization(
                quality=board.quality,
                open_grid_cost=0,
                mode=0,
                opened_grids=opened,
            )

    def open_window(self, char_id: int) -> list[bytes]:
        with self._lock:
            board = self._board(char_id)
            opened = tuple(board.opened[i] for i in sorted(board.opened))
            return [
                encode_magicbox_initialization(
                    quality=board.quality,
                    open_grid_cost=0,
                    mode=0,
                    opened_grids=opened,
                ),
                encode_magicbox_free_refresh_count(board.free_refreshes),
            ]

    def handle_open_grid(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], None],
    ) -> list[bytes]:
        grid_index = decode_magicbox_open_grid_request(payload)
        with self._lock:
            board = self._board(char_id)
            grid_count = _GRID_COUNTS[board.quality]
            if not (0 <= grid_index < grid_count):
                raise MagicBoxCodecError(f'grid_index {grid_index} outside 0..{grid_count - 1}')
            if grid_index in board.opened:
                # Idempotent: already opened grid returns its recorded result without double-crediting.
                frame = encode_magicbox_open_grid_result(board.opened[grid_index], next_open_cost=0)
                prepare_delivery(frame)
                return [frame]

            prize_stars = self._rng.choice(_LOCAL_STAR_POOL)
            if prize_stars > 0:
                grid_proto = LotteryGridDataProto(grid_index=grid_index, star=prize_stars)
            else:
                grid_proto = LotteryGridDataProto(grid_index=grid_index, empty=True)

            grid_frame = encode_magicbox_open_grid_result(grid_proto, next_open_cost=0)
            prepare_delivery(grid_frame)
            frames: list[bytes] = [grid_frame]
            if prize_stars > 0:
                saved = self.wallets.get_for_account(account)
                if saved.char_id != char_id:
                    raise ValueError('magicbox actor is not owned')
                # Pre-validate money frame encoding before committing wallet credit.
                preview_money = encode_money_snapshot(
                    cash=saved.cash + prize_stars, bind=saved.bind, unbind=saved.unbind
                )
                prepare_delivery(preview_money)
                op_id = f'magicbox:{board.board_id}:{grid_index}'
                receipt = self.wallets.apply_for_account(
                    account,
                    {'cash': prize_stars},
                    operation_id=op_id,
                    reason='local magicbox grid flip',
                )
                bal = receipt.balance
                money_frame = encode_money_snapshot(cash=bal.cash, bind=bal.bind, unbind=bal.unbind)
                prepare_delivery(money_frame)
                frames.append(money_frame)
            else:
                saved = self.wallets.get_for_account(account)
                if saved.char_id != char_id:
                    raise ValueError('magicbox actor is not owned')

            board.opened[grid_index] = grid_proto
            self._last_prize_stars = getattr(self, "_last_prize_stars", {})
            self._last_prize_stars[char_id] = int(prize_stars)
            return frames

    def handle_refresh(
        self,
        account: str,
        char_id: int,
        payload: bytes,
        prepare_delivery: Callable[[bytes], None],
    ) -> list[bytes]:
        cost_item_id = decode_magicbox_refresh_request(payload)
        saved = self.wallets.get_for_account(account)
        if saved.char_id != char_id:
            raise ValueError('magicbox actor is not owned')
        quality = REFRESH_COST_ITEM_TO_QUALITY[cost_item_id]
        with self._lock:
            old = self._board(char_id)
            next_free = max(0, old.free_refreshes - 1) if cost_item_id == 0 else old.free_refreshes
            new_board = _MagicBoxBoard(
                board_id=uuid.uuid4().hex[:12],
                quality=quality,
                free_refreshes=next_free,
            )
            frames = [
                encode_magicbox_initialization(quality=quality, open_grid_cost=0, mode=1),
                encode_magicbox_free_refresh_count(next_free),
            ]
            for f in frames:
                prepare_delivery(f)
            self._boards[char_id] = new_board
            return frames
