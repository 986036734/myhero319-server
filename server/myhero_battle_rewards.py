"""Owned, idempotent battle/chest rewards in one existing SQLite transaction.

Reward amounts and participation are explicit local compatibility policy.
Original warResultAwardParam numeric meaning is intentionally not guessed.
"""
from dataclasses import dataclass
import json
from datetime import datetime,timezone
try:
    from server.myhero_wallets import WalletStore,WalletBalance,MAX_BALANCE
    from server.myhero_progress_catalog import LEVEL_ROWS
except ModuleNotFoundError:
    from myhero_wallets import WalletStore,WalletBalance,MAX_BALANCE
    from myhero_progress_catalog import LEVEL_ROWS


@dataclass(frozen=True)
class Progress:
    char_id:int
    level:int
    exp:int


@dataclass(frozen=True)
class RewardReceipt:
    applied:bool
    wallet:WalletBalance
    progress:Progress
    frames:tuple


class BattleRewardStore:
    def __init__(self,path):
        self.wallets=WalletStore(path)
        self.path=self.wallets.path
        with self.wallets._connection() as db,db:
            db.execute('''CREATE TABLE IF NOT EXISTS character_exp (
                char_id INTEGER PRIMARY KEY REFERENCES characters(char_id),
                exp INTEGER NOT NULL CHECK(exp BETWEEN 0 AND 4294967295))''')
            db.execute('''CREATE TABLE IF NOT EXISTS battle_reward_grants (
                char_id INTEGER NOT NULL REFERENCES characters(char_id),
                operation_id TEXT NOT NULL,request_json TEXT NOT NULL,created_at TEXT NOT NULL,
                PRIMARY KEY(char_id,operation_id))''')

    @staticmethod
    def _progress(db,char_id):
        level=db.execute('SELECT level FROM character_levels WHERE char_id=?',(char_id,)).fetchone()
        exp=db.execute('SELECT exp FROM character_exp WHERE char_id=?',(char_id,)).fetchone()
        return Progress(char_id,level[0] if level else 1,exp[0] if exp else 0)

    def progress(self,account,expected_char_id=None):
        with self.wallets._connection() as db,db:
            db.execute('BEGIN')
            char_id=self.wallets._character_id(db,account)
            if expected_char_id is not None and char_id!=expected_char_id:raise ValueError('progress actor is not owned')
            return self._progress(db,char_id)

    def grant(self,account,char_id,operation_id,*,cash,exp,prepare_delivery,authorize=None,apply_mutation=None,
              resolve_match=None):
        if (not isinstance(operation_id,str) or not operation_id.isascii() or not 1<=len(operation_id)<=120
                or type(cash) is not int or not 0<=cash<=10000 or type(exp) is not int or not 0<=exp<=100000):
            raise ValueError('invalid server reward policy')
        request=json.dumps(dict(cash=cash,exp=exp),sort_keys=True)
        now=datetime.now(timezone.utc).isoformat(timespec='seconds')
        with self.wallets._connection() as db,db:
            db.execute('BEGIN IMMEDIATE')
            if self.wallets._character_id(db,account)!=char_id:raise ValueError('reward actor is not owned')
            if authorize is not None:authorize(db,char_id)
            old=db.execute('SELECT request_json FROM battle_reward_grants WHERE char_id=? AND operation_id=?',
                (char_id,operation_id)).fetchone()
            if resolve_match is not None:
                if not operation_id.startswith('battle:'):
                    raise ValueError('match resolver requires a battle operation')
                if old:
                    # No second consumption of boosts, protection or fines on retry.
                    current = self.wallets._ensure_wallet(db, char_id)
                    progress = self._progress(db, char_id)
                    return RewardReceipt(False, current, progress, ())
                details = resolve_match(db, char_id)
                cash, exp = details['cash'], details['exp']
                if (details['outcome'] not in ('win', 'draw', 'loss')
                        or type(cash) is not int or not 0 <= cash <= 10000
                        or type(exp) is not int or not 0 <= exp <= 100000):
                    raise ValueError('invalid match payout')
                request = json.dumps(details, sort_keys=True)
            if old and old[0]!=request:raise ValueError('reward retry has different values')
            applied=old is None
            current=self.wallets._ensure_wallet(db,char_id)
            progress=self._progress(db,char_id)
            balance=WalletBalance(char_id,current.cash+(cash if applied else 0),current.bind,current.unbind)
            if balance.cash>MAX_BALANCE:raise ValueError('reward exceeds wallet display range')
            if applied:
                level=progress.level;xp=progress.exp+exp
                while level<max(LEVEL_ROWS) and xp>=LEVEL_ROWS[level]['expNeeded']:
                    xp-=LEVEL_ROWS[level]['expNeeded'];level+=1
                if xp>0xffffffff:raise ValueError('experience exceeds native field width')
                progress=Progress(char_id,level,xp)
            # Every payload and outer frame must encode before committing.
            frames=tuple(prepare_delivery(balance,progress,applied))
            if applied:
                if apply_mutation is not None:apply_mutation(db,char_id)
                db.execute('UPDATE character_wallets SET cash=?,updated_at=? WHERE char_id=?',(balance.cash,now,char_id))
                db.execute('INSERT INTO wallet_operations VALUES(?,?,?,?,?,?,?,?,?,?)',
                    (char_id,operation_id,cash,0,0,'battle reward',balance.cash,balance.bind,balance.unbind,now))
                db.execute('INSERT INTO character_exp VALUES(?,?) ON CONFLICT(char_id) DO UPDATE SET exp=excluded.exp',
                    (char_id,progress.exp))
                db.execute('INSERT INTO character_levels VALUES(?,?,?) ON CONFLICT(char_id) DO UPDATE SET level=excluded.level,updated_at=excluded.updated_at',
                    (char_id,progress.level,now))
                db.execute('INSERT INTO battle_reward_grants VALUES(?,?,?,?)',(char_id,operation_id,request,now))
            return RewardReceipt(applied,balance,progress,frames)
