"""Strict pure-data codec for the MyHero battle-scene NPC packets (S2C 0x04/0x05, 0x04/0x06).

Everything modelled here was recovered statically from the shipped legacy
``EngineCore.dll`` (SHA256 38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00,
image base ``0x10000000``) and the v3 ``Resource.data`` + ``Data.index.txt``
pair. No PE, Lua, Flash, database or network access happens in this module.

Proven dispatch chain (all addresses are file/VA anchors in that DLL)
---------------------------------------------------------------------
``0x100B6157`` GamePro_Main::fam04 reads ``cmd = wire[1]``, keeps only
``cmd >= 0x0C`` (``0x100B615B`` ``add eax,-0x0c``, ``0x100B615E`` ``cmp eax,0x6f``)
and forwards everything below ``0x0C`` to the base handler at ``0x100B71B7``
(``call 0x10082140``). Therefore in the battle scene (map 501 / ModeType 8 /
``miwusenlin.osm``) the family 0x04 NPC commands reach ``GameProcedure::fam04``:

``0x1008217A`` reads ``cmd``, ``0x10082188`` indexes the 0x80-entry byte table
at ``0x100827a8``, ``0x1008218F`` jumps through the pointer table at ``0x10082748``.

    cmd 0x05 -> 0x1008241A  mov ecx,[0x109cabb4]   ; SceneObjectDataManager singleton
                            mov eax,[edx+0x34]     ; vtable slot +0x34
                            push edi               ; the WHOLE frame (family+cmd+payload)
                            call eax               ; -> 0x101E2B60 AddScenePKNpc
    cmd 0x06 -> 0x1008242D  push byte[edi+6]
                            push dword[edi+2]      ; npc id
                            push 2                 ; object key kind 2 == NPC
                            call [vtable+0x3c]     ; -> 0x101E5950 RemoveSceneObject

``[0x109cabb4]`` is the scene-object-data service pointer published while the
game procedure enters a scene (event ``0x46F`` result stored at ``0x1007FA94``).
The class it points to is the one whose vtable is ``0x1087E664`` (install sites
``0x101DFAB2`` and ``0x101DFC8E``); that identification is *inferred* from
``0x1087E664 + 0x34 == 0x101E2B60`` -- the slot the dispatcher calls -- and from
``+0x3C == 0x101E5950``, the removal that command 0x06 expects. It was not
observed at runtime, so it is labelled inferred here, not proven. The vtable
layout relied on is ``+0x1C`` = ``0x101E25B0`` (0x04/0x01 position update),
``+0x30`` = ``0x101E32F0`` (0x04/0x18, object key kind 3), ``+0x34`` =
``0x101E2B60`` (0x04/0x05 NPC create), ``+0x3C`` = ``0x101E5950`` (remove by
key kind). NPC objects always use key kind 2.

S2C 0x04/0x05 (AddScenePKNpc) wire layout -- 34 bytes, byte exact
-----------------------------------------------------------------
===  =====  =========================================================  ==========
off  type   field                                                      evidence
===  =====  =========================================================  ==========
 0   u8     family = 0x04                                             0x1008217A
 1   u8     command = 0x05                                            0x1008217E
 2   u8     unknown_byte_02  -> stNpcData+0x10                        0x101E301C
 3   u32    npc_id (= instance id, map key with kind 2)                0x101E2BA0
 7   u16    base_id (tableNpcBase row id)                             0x101E2BAE
 9   u8     camp_type ('campType:%u' in the 0x101E2CA2 log)            0x101E2C95
10   f32    x                                                          0x101E2C82
14   f32    z                                                          0x101E2C76
18   f32    unknown_f32_12       -> stNpcData+0x6C                     0x101E3040
22   u32    unknown_u32_16       -> stNpcData+0x7C                     0x101E2FF6
26   u32    unknown_u32_1a       -> stNpcData+0x70                     0x101E3028
30   u32    unknown_u32_1e       -> stNpcData+0x74                     0x101E3034
===  =====  =========================================================  ==========

``x``/``z`` are plain world floats; there is no Y on the wire. The consumer
builds ``Vector3(x, 0, z)`` at ``0x101E2D38``..``0x101E2D4E``. How the later
scene/factory resolves ground height must be verified separately; the absence
of a Y field alone does not establish that a model will land correctly.

The four trailing fields are copied verbatim into ``stNpcData`` and are **not**
named here: no reader in the create path branches on them, so their semantics
(animation state, owner, skin variant, ...) are unproven. They are kept as
``unknown_*`` on purpose; guessing would be exactly the kind of name-only
"recovery" this codec must avoid.

``npc_id == 0`` is rejected by the handler (``0x101E2BAE`` + ``0x101E2BC4``:
log ``'Npc id:%u,baseId:%u  !'`` and return false), and an unknown ``base_id``
is rejected too: the ``tableNpcBase`` lookup at ``0x101E2C36`` yields NULL and
``0x101E2CA2`` logs ``'S2C_AddScenePKNpcCommand,NULL == pTable ...'``. Sending an
unknown base id therefore never crashes the client, it silently skips the NPC.

S2C 0x04/0x06 (RemoveSceneNpc) wire layout -- 7 bytes, byte exact
------------------------------------------------------------------
===  =====  =========================================================  ==========
 0   u8     family = 0x04                                             0x1008217A
 1   u8     command = 0x06                                            0x1008217E
 2   u32    npc_id                                                    0x1008243D
 6   u8     flag_06 (forwarded as the 3rd argument of RemoveSceneObject)0x1008242D
===  =====  =========================================================  ==========

Object model attach (why a real model appears, not just a UI row)
-----------------------------------------------------------------
``0x101E2B60`` stores the frame into a 0xA8-byte ``stNpcData`` (allocated at
``0x101E2F71`` via ``0x103741A3`` and constructed by ``0x101DF8C0``), links it
into the SODM key map (key kind 2, ``0x101E9600``) and then switches on
``NpcBase.SubType`` (byte at row+9, read at ``0x101E313F``, jump table
``0x101E32B8``/``0x101E32C8``). For the subtypes in
:data:`SPAWN_ON_RECEIVE_SUBTYPES` (and ``0x24`` after extra bookkeeping) it calls
``0x101E4190`` and then ``0x101E4D50`` (CreateSceneObject) immediately; every
other subtype stays in the map until the normal view-range pass instantiates it.

When the actor is finally built, ``Npc::GetObjFileName`` (``0x102936E1``) returns
``NpcBase row + 0x0A`` and ``Npc::GetOsmFileName`` (``0x102937A1``) returns
``NpcBase row + 0x0E`` -- i.e. the client loads the row's ``objfile`` (``.jbo``)
mesh *and* the row's per-building ``OSMfile`` (``cj_use_*.osm``). Those
``cj_use_*`` sub-scenes are per NPC, not part of the static battle map, which is
why the battle ``.osm`` has no NPC nodes at all.

NpcBase.tbl32 row layout (record id 4371, table code ``NpcBase``)
----------------------------------------------------------------
28-byte packed row, no alignment padding -- identical in the tblx data section
and in the in-memory row the getters above walk::

    0x00 u32 ID        0x04 u32 name        0x08 u8 Type     0x09 u8 SubType
    0x0A u32 objfile   0x0E u32 OSMfile     0x12 u32 MatList  0x16 u32 ObjList
    0x1A u8  IsTempMesh                     0x1B u8  canBeAttack

Out of scope (deliberately not modelled)
----------------------------------------
* NPC HP: no family 0x04 command writes a scene-object HP. ``SceneObject::SetHp``
  (log string ``'SceneObject::SetHp NULL ptr'`` at ``0x108574C4``, body
  ``0x1028DD40``, slot ``+0x9C`` of e.g. vtable ``0x1087F48C``) exists, but no
  dispatch from ``GameProcedure::fam04``/``GamePro_Main::fam04`` reaches it.
  HP therefore arrives through the already-integrated combat protocol, not here.
* NPC movement/rotation: 0x04/0x01 addresses key kind 1 only (``push 1`` at
  ``0x101E25B9``), i.e. players. Scene NPCs are static; there is no NPC position
  update frame in family 0x04.
* Hub/square NPCs (``tableSquareNpcInfo``, ``SquareNPC``) are a separate,
  non-battle system and are not modelled.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Mapping

__all__ = [
    "ADD_SCENE_NPC_COMMAND",
    "ADD_SCENE_NPC_LENGTH",
    "CAMP_TYPE_CASES",
    "NPC_BASE_CATALOG",
    "NPC_BASE_COLUMN_OFFSETS",
    "NPC_BASE_RECORD_ID",
    "NPC_BASE_ROW_SIZE",
    "OBJECT_KEY_KIND_NPC",
    "REMOVE_SCENE_NPC_COMMAND",
    "REMOVE_SCENE_NPC_LENGTH",
    "SCENE_FAMILY",
    "SPAWN_CAMP_POINT_SUBTYPE",
    "SPAWN_ON_RECEIVE_SUBTYPES",
    "SPAWN_REGISTERED_DEFERRED_SUBTYPE",
    "AddSceneNpcPacket",
    "NpcBaseRow",
    "RemoveSceneNpcPacket",
    "SceneNpcCodecError",
    "SceneNpcModelPlan",
    "classify_scene_command",
    "decode_add_scene_npc",
    "decode_remove_scene_npc",
    "decode_scene_object_frame",
    "encode_add_scene_npc",
    "encode_remove_scene_npc",
    "get_npc_base",
    "is_known_npc_base",
    "plan_scene_npc_model",
    "require_npc_base",
    "spawn_strategy",
]

SCENE_FAMILY = 0x04
ADD_SCENE_NPC_COMMAND = 0x05
REMOVE_SCENE_NPC_COMMAND = 0x06

#: ``push 2`` at 0x101E2B9B -- scene-object map key kind used for NPCs.
OBJECT_KEY_KIND_NPC = 2

#: Last wire offset read by 0x101E2B60 is byte 0x1E..0x21 (0x101E3034), so 34 bytes.
ADD_SCENE_NPC_MIN_LENGTH = 0x22
ADD_SCENE_NPC_LENGTH = ADD_SCENE_NPC_MIN_LENGTH

#: 0x1008242D..0x10082443: u32 id at +2 and one flag byte at +6.
REMOVE_SCENE_NPC_LENGTH = 7

#: ``0x101E31FE``/``0x101E3207`` compare stNpcData+0x60 against 1 and 2.
CAMP_TYPE_CASES = (1, 2)

#: NpcBase.tbl32 lives in v3 Resource.data record id 4371 (0-based record index).
NPC_BASE_RECORD_ID = 4371
NPC_BASE_ROW_SIZE = 28
NPC_BASE_COLUMN_OFFSETS: Mapping[str, int] = {
    "ID": 0x00,
    "name": 0x04,
    "Type": 0x08,
    "SubType": 0x09,
    "objfile": 0x0A,
    "OSMfile": 0x0E,
    "MatList": 0x12,
    "ObjList": 0x16,
    "IsTempMesh": 0x1A,
    "canBeAttack": 0x1B,
}

#: 0x101E32B8/0x101E32C8 jump table groups that instantiate the actor at once.
SPAWN_ON_RECEIVE_SUBTYPES = frozenset({0x0F, 0x13, 0x18, 0x22, 0x25})
#: SubType 1: only copies the camp spawn point into stNpcData+0x40 (0x101E31E3).
SPAWN_CAMP_POINT_SUBTYPE = 1
#: SubType 0x24: extra registry insert at stNpcData+0x11C before the same create.
SPAWN_REGISTERED_DEFERRED_SUBTYPE = 0x24

#: Largest value an IEEE-754 binary32 can hold.
_F32_MAX = 3.4028234663852886e38


class SceneNpcCodecError(ValueError):
    """Raised when a scene-NPC frame or NpcBase lookup is invalid."""


def _check_int(name: str, value: int, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SceneNpcCodecError(f"{name} must be an int, got {type(value).__name__}")
    if not low <= value <= high:
        raise SceneNpcCodecError(f"{name} out of range [{low}, {high}]: {value}")
    return value


def _check_float(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SceneNpcCodecError(f"{name} must be a float, got {type(value).__name__}")
    out = float(value)
    if not math.isfinite(out):
        raise SceneNpcCodecError(f"{name} must be finite, got {value!r}")
    if abs(out) > _F32_MAX:
        raise SceneNpcCodecError(f"{name} does not fit an IEEE-754 binary32: {value!r}")
    return out


@dataclass(frozen=True)
class NpcBaseRow:
    """One packed 28-byte row of ``NpcBase.tbl32`` (v3 record id 4371)."""

    id: int
    name: str
    type: int
    subtype: int
    objfile: str
    osmfile: str
    mat_list: str
    obj_list: str
    is_temp_mesh: int
    can_be_attack: int

    def __post_init__(self) -> None:
        _check_int("id", self.id, 0, 0xFFFFFFFF)
        _check_int("type", self.type, 0, 0xFF)
        _check_int("subtype", self.subtype, 0, 0xFF)

    @property
    def mat_list_names(self) -> tuple[str, ...]:
        return tuple(part for part in self.mat_list.split(";") if part)

    @property
    def obj_list_names(self) -> tuple[str, ...]:
        return tuple(part for part in self.obj_list.split(";") if part)

    @property
    def spawn_strategy(self) -> str:
        return spawn_strategy(self.subtype)

    @property
    def has_geometry(self) -> bool:
        return bool(self.objfile or self.osmfile)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "subtype": self.subtype,
            "objfile": self.objfile,
            "osmfile": self.osmfile,
            "mat_list": self.mat_list,
            "mat_list_names": list(self.mat_list_names),
            "obj_list": self.obj_list,
            "obj_list_names": list(self.obj_list_names),
            "is_temp_mesh": bool(self.is_temp_mesh),
            "can_be_attack": bool(self.can_be_attack),
            "spawn_strategy": self.spawn_strategy,
        }


#: The 93 verified rows of NpcBase.tbl32, sorted by ID (generated literal).
_NPC_BASE_ROWS: tuple[NpcBaseRow, ...] = (
    NpcBaseRow(11000, '工人建筑', 1, 3, 'caijizhe.jbo', 'cj_use_caijizhe.osm', 'cj_use_caijizhe_R;cj_use_caijizhe_B', '', 0, 0),
    NpcBaseRow(11001, '投弹手建筑', 1, 3, 'baopozhuanjia.jbo', 'cj_use_baopozhuanjia.osm', 'cj_use_baopozhuanjia_R;cj_use_baopozhuanjia_B', '', 0, 0),
    NpcBaseRow(11002, '火法建筑', 1, 3, 'dayuansushi.jbo', 'cj_use_dayuansushi.osm', 'cj_use_dayuansushi_R;cj_use_dayuansushi_B', '', 0, 0),
    NpcBaseRow(11003, '冰法建筑', 1, 3, 'yuansushengzhe.jbo', 'cj_use_yuansushengzhe.osm', 'cj_use_yuansushengzhe_R;cj_use_yuansushengzhe_B', '', 0, 0),
    NpcBaseRow(11004, '牧师建筑', 1, 3, 'jisi.jbo', 'cj_use_jisi.osm', 'cj_use_jisi_R;cj_use_jisi_B', '', 0, 0),
    NpcBaseRow(11005, '祭祀建筑', 1, 3, 'heianjisi.jbo', 'cj_use_heianjisi.osm', 'cj_use_heianjisi_R;cj_use_heianjisi_B', '', 0, 0),
    NpcBaseRow(11006, '弓箭手建筑', 1, 3, 'lieshazhe.jbo', 'cj_use_lieshazhe.osm', 'cj_use_lieshazhe_R;cj_use_lieshazhe_B', '', 0, 0),
    NpcBaseRow(11007, '火枪手建筑', 1, 3, 'shensheshou.jbo', 'cj_use_shensheshou.osm', 'cj_use_shensheshou_R;cj_use_shensheshou_B', '', 0, 0),
    NpcBaseRow(11008, '战士建筑', 1, 3, 'shouweizhe.jbo', 'cj_use_shouweizhe.osm', 'cj_use_shouweizhe_R;cj_use_shouweizhe_B', '', 0, 0),
    NpcBaseRow(11009, '骑士建筑', 1, 3, 'anyingshouwei.jbo', 'cj_use_anyingshouwei.osm', 'cj_use_anyingshouwei_R;cj_use_anyingshouwei_B', '', 0, 0),
    NpcBaseRow(11011, '竞技场建筑', 1, 28, 'jingjichang.jbo', 'cj_use_jingjichang.osm', 'cj_use_jingjichang;cj_use_jingjichang;cj_use_jingjichang;', '', 0, 0),
    NpcBaseRow(11012, '商店建筑', 1, 28, 'shangdian.jbo', 'cj_use_shangdian.osm', 'cj_use_shangdian;cj_use_shangdian;cj_use_shangdian;', '', 0, 0),
    NpcBaseRow(11013, '飞艇建筑', 1, 28, 'feiting.jbo', 'cj_use_feiting.osm', 'cj_use_feiting;cj_use_feiting;cj_use_feiting;', '', 0, 0),
    NpcBaseRow(11014, '交友建筑', 1, 28, 'jiaoyou.jbo', 'cj_use_jiaoyou.osm', 'cj_use_jiaoyou;cj_use_jiaoyou;cj_use_jiaoyou;', '', 0, 0),
    NpcBaseRow(11015, '公会建筑', 1, 28, 'gonghui.jbo', 'cj_use_gonghui.osm', 'cj_use_gonghui;cj_use_gonghui;cj_use_gonghui;', '', 0, 0),
    NpcBaseRow(11016, '魔盒建筑', 1, 28, 'mohe.jbo', 'cj_use_mohe.osm', 'cj_use_mohe;cj_use_mohe;cj_use_mohe;', '', 0, 0),
    NpcBaseRow(11017, '名人堂建筑', 1, 28, 'mingrentang.jbo', 'cj_use_mingrentang.osm', 'cj_use_mingrentang;cj_use_mingrentang;cj_use_mingrentang;', '', 0, 0),
    NpcBaseRow(11018, '蛋糕房建筑', 1, 28, 'dangaofang.jbo', 'cj_use_dangaofang.osm', 'cj_use_dangaofang;cj_use_dangaofang;cj_use_dangaofang;', '', 0, 0),
    NpcBaseRow(11019, '兵器库建筑', 1, 28, 'bingqiku.jbo', 'cj_use_bingqiku.osm', 'cj_use_bingqiku;cj_use_bingqiku;cj_use_bingqiku;', '', 0, 0),
    NpcBaseRow(11020, '家园建筑', 1, 28, 'jiayuan.jbo', 'cj_use_jiayuan.osm', 'cj_use_jiayuan;cj_use_jiayuan;cj_use_jiayuan;', '', 0, 0),
    NpcBaseRow(11021, '可制作的蛋糕', 1, 34, 'guajidangao.jbo', 'cj_use_guajidangao.osm', '', '', 0, 0),
    NpcBaseRow(12000, '塔哨', 1, 2, 'tashao.jbo', 'cj_use_tashao.osm', 'cj_use_tashao_R;cj_use_tashao_B;cj_use_tashao_M', '', 0, 0),
    NpcBaseRow(12001, '碉堡', 1, 7, 'diaobao.jbo', 'cj_use_diaobao.osm', 'cj_use_diaobao_R;cj_use_diaobao_B;cj_use_diaobao_M', '', 0, 0),
    NpcBaseRow(12002, '无阵营塔哨', 1, 29, 'tashao_null.jbo', 'cj_use_tashao_null.osm', '', '', 0, 0),
    NpcBaseRow(13000, '公主1', 1, 1, 'gongzhuA.jbo', 'cj_use_gongzhu_A.osm', 'cj_use_gongzhu_A_R;cj_use_gongzhu_A_B', '', 0, 0),
    NpcBaseRow(13001, '公主2', 1, 1, 'gongzhuB.jbo', 'cj_use_gongzhu_B.osm', 'cj_use_gongzhu_A_R;cj_use_gongzhu_A_B', '', 0, 0),
    NpcBaseRow(13002, '公主3', 1, 1, 'gongzhuC.jbo', 'cj_use_gongzhu_C.osm', 'cj_use_gongzhu_A_R;cj_use_gongzhu_A_B', '', 0, 0),
    NpcBaseRow(13003, '公主4', 1, 1, 'gongzhuD.jbo', 'cj_use_gongzhu_D.osm', 'cj_use_gongzhu_D_R;cj_use_gongzhu_D_B', '', 0, 0),
    NpcBaseRow(14000, '迷雾地牢', 1, 12, 'dilaomen.jbo', 'cj_use_dilaomen.osm', '', '', 0, 0),
    NpcBaseRow(14001, '水晶地牢', 1, 12, 'shuijingdilao.jbo', 'cj_use_shuijingdilao.osm', 'cj_use_shuijingdilao_R;cj_use_shuijingdilao_B', '', 0, 0),
    NpcBaseRow(14002, '黄金地牢', 1, 12, 'huangjindilao.jbo', 'cj_use_huangjindilao.osm', '', '', 0, 0),
    NpcBaseRow(14003, '龙骨地牢', 1, 12, 'longgudilao.jbo', 'cj_use_longgudilao.osm', '', '', 0, 0),
    NpcBaseRow(14004, '蘑菇地牢', 1, 12, 'mgcdilao.jbo', 'cj_use_mgcdilaomen.osm', '', '', 0, 0),
    NpcBaseRow(15000, '小鸡', 1, 27, 'xiaoji.jbo', 'cj_use_xiaoji.osm', 'cj_use_xiaoji_R;cj_use_xiaoji_B', '', 0, 1),
    NpcBaseRow(15001, '小鸭', 1, 27, 'xiaoya.jbo', 'cj_use_xiaoya.osm', 'cj_use_xiaoya_R;cj_use_xiaoya_B', '', 0, 1),
    NpcBaseRow(16000, '蛋糕', 1, 4, 'dangao.jbo', 'cj_use_dangao.osm', '', '', 0, 0),
    NpcBaseRow(16001, '大炸弹', 1, 15, 'dazhadan.jbo', 'cj_use_dazhadan.osm', '', '', 0, 1),
    NpcBaseRow(16002, '超级炸弹', 1, 15, 'chaojizhadan.jbo', 'cj_use_chaojizhadan.osm', '', '', 0, 1),
    NpcBaseRow(16003, '小炸弹1', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', 'Wepon_xiaozhadan_R;Wepon_xiaozhadan_B;Wepon_xiaozhadan_Z', '', 0, 0),
    NpcBaseRow(16004, '魔法药水', 1, 24, 'mofayaoshui.jbo', 'cj_use_mofayaoshui.osm', '', '', 0, 0),
    NpcBaseRow(16005, '礼盒1', 1, 25, 'liheA.jbo', 'cj_use_lihe_A.osm', '', '', 0, 0),
    NpcBaseRow(16006, '礼盒2', 1, 25, 'liheB.jbo', 'cj_use_lihe_B.osm', '', '', 0, 0),
    NpcBaseRow(16007, '宝箱', 1, 25, 'baoxiangA.jbo', 'cj_use_baoxiang_A.osm', '', '', 0, 0),
    NpcBaseRow(16008, '金币NPC', 1, 30, 'xingxing.jbo', 'cj_use_xingxing.osm', '', '', 0, 0),
    NpcBaseRow(16009, '经验NPC', 1, 31, 'jingyan.jbo', 'cj_use_jingyan.osm', '', '', 0, 0),
    NpcBaseRow(16010, '小炸弹2', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', 'Wepon_xiaozhadan_R;Wepon_xiaozhadan_B;Wepon_xiaozhadan_Z', '', 0, 0),
    NpcBaseRow(16011, '小炸弹3', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', 'Wepon_xiaozhadan_R;Wepon_xiaozhadan_B;Wepon_xiaozhadan_Z', '', 0, 0),
    NpcBaseRow(16012, '小炸弹4', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', 'Wepon_xiaozhadan_R;Wepon_xiaozhadan_B;Wepon_xiaozhadan_Z', '', 0, 0),
    NpcBaseRow(16013, '小炸弹5', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', 'Wepon_xiaozhadan_R;Wepon_xiaozhadan_B;Wepon_xiaozhadan_Z', '', 0, 0),
    NpcBaseRow(16014, '小炸弹6', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', 'Wepon_xiaozhadan_R;Wepon_xiaozhadan_B;Wepon_xiaozhadan_Z', '', 0, 0),
    NpcBaseRow(16015, '小炸弹7', 1, 22, 'xiaozhadan.jbo', 'Wepon_xiaozhadan_Z_01.osm', 'Wepon_xiaozhadan_R;Wepon_xiaozhadan_B;Wepon_xiaozhadan_Z', '', 0, 0),
    NpcBaseRow(16016, '宝箱2', 1, 25, 'baoxiangA.jbo', 'cj_use_baoxiang_A.osm', '', '', 0, 0),
    NpcBaseRow(17000, '小弹簧垫', 1, 9, 'xiaotanhuangA.jbo', 'cj_use_xiaotanhuang_A.osm', '', '50-xiaotanhuangB.jbo', 0, 1),
    NpcBaseRow(17001, '透明小弹簧垫', 1, 9, 'xiaotanhuang0.jbo', 'cj_use_xiaotanhuang_tm.osm', '', '', 1, 0),
    NpcBaseRow(17002, '梯子', 1, 18, 'tiziA.jbo', 'cj_use_tizi_A.osm', '', '50-tiziB.jbo', 0, 1),
    NpcBaseRow(17003, '透明梯子', 1, 18, 'tizi0.jbo', 'cj_use_tizi_tm.osm', '', '', 1, 0),
    NpcBaseRow(17004, '大弹簧垫', 1, 8, 'datanhuang_weijian.jbo', 'cj_use_datanhuang_weijian.osm', '', '', 0, 0),
    NpcBaseRow(17005, '大弹簧垫', 1, 8, 'datanhuang_wancheng.jbo', 'cj_use_datanhuang_wancheng.osm', '', '', 0, 0),
    NpcBaseRow(17006, '大弹簧垫弹出部分', 1, 8, 'datanhuang3.jbo', 'cj_use_datanhuang3.osm', '', '', 0, 0),
    NpcBaseRow(17007, '城堡左大门', 1, 11, 'zuodamenA.jbo', 'cj_use_zuodamen_A.osm', 'cj_use_damen_R;cj_use_damen_B', '66-zuodamenB.jbo;33-zuodamenC.jbo', 0, 1),
    NpcBaseRow(17008, '城堡右大门', 1, 11, 'youdamenA.jbo', 'cj_use_youdamen_A.osm', 'cj_use_damen_R;cj_use_damen_B', '66-youdamenB.jbo;33-youdamenC.jbo', 0, 1),
    NpcBaseRow(17009, '透明城堡左大门', 1, 11, 'zuodamen0.jbo', 'cj_use_zuodamen_tm.osm', '', '', 1, 0),
    NpcBaseRow(17010, '透明城堡右大门', 1, 11, 'youdamen0.jbo', 'cj_use_youdamen_tm.osm', '', '', 1, 0),
    NpcBaseRow(17011, '井', 1, 20, 'jing.jbo', 'cj_use_jing.osm', '', '', 0, 0),
    NpcBaseRow(17012, '井盖', 1, 10, 'jinggaiA.jbo', 'cj_use_jinggai_A.osm', '', '75-jinggaiB.jbo;50-jinggaiC.jbo;25-jinggaiD.jbo;', 0, 1),
    NpcBaseRow(17013, '透明井盖', 1, 10, 'jinggai0.jbo', 'cj_use_jinggai_tm.osm', '', '', 1, 0),
    NpcBaseRow(17014, '传送门（不带阵营的）', 1, 26, 'chuansongmen.jbo', 'cj_use_chuansongmen.osm', '', '', 0, 0),
    NpcBaseRow(17016, '火焰建筑', 1, 23, 'huoyanjianzhu.jbo', 'cj_use_huoyanjianzhu.osm', '', '', 0, 0),
    NpcBaseRow(17017, '竞技场火焰石（火焰建筑）', 1, 23, 'huoyanshi.jbo', 'cj_use_huoyanshi.osm', '', '', 0, 0),
    NpcBaseRow(17018, '蘑菇弹簧', 1, 9, 'mogutanhuang.jbo', 'cj_use_mogutanhuang.osm', '', '', 0, 0),
    NpcBaseRow(17019, '公主笼子', 1, 35, 'gongzhulongzi.jbo', 'cj_gongzhulongzi.osm', '', '', 0, 0),
    NpcBaseRow(18000, '伸缩桥', 1, 33, 'shensuoqiao.jbo', 'cj_use_shensuoqiao.osm', 'cj_use_shensuoqiao_R;cj_use_shensuoqiao_B', '', 0, 0),
    NpcBaseRow(18001, '透明伸缩桥(暂时不用)', 1, 33, 'shensuoqiao0.jbo', 'cj_use_shensuoqiao_tm.osm', '', '', 1, 0),
    NpcBaseRow(18002, '伸缩桥(未建)', 1, 33, 'shensuoqiao_weijian.jbo', 'cj_use_shensuoqiao_weijian.osm', 'cj_use_shensuoqiao_R;cj_use_shensuoqiao_B', '', 0, 0),
    NpcBaseRow(18003, '浮动石块（樱之谷）', 1, 36, 'fushi_yingzhigu.jbo', 'cj_use_fushi_yingzhigu.osm', '', '', 0, 0),
    NpcBaseRow(18004, '中立弹簧', 1, 37, 'zhonglitanhuang.jbo', 'cj_use_zhonglitanhuang.osm', 'cj_use_zhonglitanhuang;cj_use_zhonglitanhuangB;cj_use_zhonglitanhuangS', '', 0, 0),
    NpcBaseRow(19001, '木栅栏', 1, 0, 'muzhalan1.jbo', 'cj_use_muzhalan1.osm', '', '', 0, 1),
    NpcBaseRow(19002, '大石块', 1, 19, 'dashikuaiA.jbo', 'cj_use_dashikuai_A.osm', '', '66-dashikuaiB.jbo;33-dashikuaiC.jbo', 0, 1),
    NpcBaseRow(19003, '小石块', 1, 19, 'xiaoshikuaiA.jbo', 'cj_use_xiaoshikuai_A.osm', '', '66-xiaoshikuaiB.jbo;33-xiaoshikuaiC.jbo', 0, 1),
    NpcBaseRow(19004, '蘑菇城挡路石', 1, 19, 'mgdanglushiA.jbo', 'cj_use_mgdanglushi_A.osm', '', '66-mgdanglushiB.jbo;33-mgdanglushiC.jbo', 0, 1),
    NpcBaseRow(20000, '树木', 1, 5, 'shumuA.jbo', 'cj_use_shumu_A.osm', '', '90-shumuB.jbo', 0, 1),
    NpcBaseRow(20001, '树桩', 1, 21, 'shuzhuang.jbo', 'cj_use_shuzhuang.osm', '', '', 0, 0),
    NpcBaseRow(20002, '矿堆1', 1, 6, 'kuangduiA.jbo', 'cj_use_kuangdui_A.osm', '', '', 0, 1),
    NpcBaseRow(20003, '矿堆2', 1, 6, 'kuangduiB.jbo', 'cj_use_kuangdui_B.osm', '', '', 0, 1),
    NpcBaseRow(20004, '矿堆3', 1, 6, 'kuangduiC.jbo', 'cj_use_kuangdui_C.osm', '', '', 0, 1),
    NpcBaseRow(20005, '矿堆4', 1, 6, 'kuangduiD.jbo', 'cj_use_kuangdui_D.osm', '', '', 0, 0),
    NpcBaseRow(20006, '椰子树', 1, 5, 'yezishuA.jbo', 'cj_use_yezishu_A.osm', '', '90-yezishuB.jbo', 0, 1),
    NpcBaseRow(20007, '椰子树桩', 1, 21, 'shuzhuang_yezi.jbo', 'cj_use_shuzhuang.osm', '', '', 0, 0),
    NpcBaseRow(20008, '蘑菇树', 1, 5, 'mogushuA.jbo', 'cj_use_mogushu_A.osm', '', '90-mogushuB.jbo', 0, 1),
    NpcBaseRow(20009, '蘑菇树桩', 1, 21, 'shuzhuang_mogu.jbo', 'cj_use_mogushuzhuang.osm', '', '', 0, 0),
    NpcBaseRow(40000, '训练假人', 2, 1, 'xunlianjiaren.jbo', 'cj_use_jiaren.osm', '', '', 0, 1),
    NpcBaseRow(40100, '萝卜特', 2, 1, 'jianzhuzhihun.jbo', 'cj_use_jianzhuzhihun.osm', '', '', 0, 1),
    NpcBaseRow(40101, '小鸡', 2, 1, 'xiaoji.jbo', 'cj_use_xiaoji.osm', '', '', 0, 1),
)

#: ``NpcBase.tbl32`` rows keyed by the u16 ``base_id`` carried at wire[7..8].
NPC_BASE_CATALOG: Mapping[int, NpcBaseRow] = {row.id: row for row in _NPC_BASE_ROWS}


def spawn_strategy(subtype: int) -> str:
    """Client-side spawn policy for an ``NpcBase.SubType`` value.

    Derived from the ``subtype - 1`` switch at ``0x101E3123`` (byte table
    ``0x101E32C8`` read at ``0x101E313F``, pointer table ``0x101E32B8``):

    ``create_on_receive``
        ``0x101E31AE`` -> ``0x101E4190`` + ``0x101E4D50`` CreateSceneObject runs
        while the create packet is still on the stack.
    ``register_then_create``
        SubType ``0x24`` -> ``0x101E314D`` inserts the key into ``stNpcData+0x11C``
        and then takes the same immediate-create path.
    ``camp_spawn_point_only``
        SubType 1 -> ``0x101E31E3`` copies the team spawn point
        (``SODM+0xD0`` for camp 2, ``SODM+0xE0`` for camp 1, see ``0x101E3215``
        and ``0x101E325D``) into ``stNpcData+0x40``; the actor itself is built by
        the ordinary view-range pass.
    ``deferred``
        Every other SubType jumps straight to the epilogue (``0x101E32A2``): the
        entry exists in the SODM map, the actor is created later when it enters
        the view range.
    """
    _check_int("subtype", subtype, 0, 0xFF)
    if subtype in SPAWN_ON_RECEIVE_SUBTYPES:
        return "create_on_receive"
    if subtype == SPAWN_REGISTERED_DEFERRED_SUBTYPE:
        return "register_then_create"
    if subtype == SPAWN_CAMP_POINT_SUBTYPE:
        return "camp_spawn_point_only"
    return "deferred"


def is_known_npc_base(base_id: int) -> bool:
    """True when ``base_id`` has a verified ``NpcBase.tbl32`` row."""
    if isinstance(base_id, bool) or not isinstance(base_id, int):
        return False
    return base_id in NPC_BASE_CATALOG


def get_npc_base(base_id: int) -> NpcBaseRow | None:
    """Return the verified ``NpcBase.tbl32`` row for ``base_id``, or None."""
    if isinstance(base_id, bool) or not isinstance(base_id, int):
        return None
    return NPC_BASE_CATALOG.get(base_id)


def require_npc_base(base_id: int) -> NpcBaseRow:
    """Validate that ``base_id`` exists in ``NpcBase.tbl32``."""
    _check_int("base_id", base_id, 0, 0xFFFF)
    row = NPC_BASE_CATALOG.get(base_id)
    if row is None:
        known = ", ".join(str(bid) for bid in sorted(NPC_BASE_CATALOG))
        raise SceneNpcCodecError(
            f"base_id {base_id} has no NpcBase.tbl32 row (0x101E2C36 would return "
            f"NULL and 0x101E2CA2 would drop the NPC); known ids: {known}"
        )
    return row


@dataclass(frozen=True)
class AddSceneNpcPacket:
    """S2C 0x04/0x05 ``AddScenePKNpcCommand`` -- 34 bytes.

    ``npc_id``/``base_id``/``camp_type``/``x``/``z`` are the named fields. The
    four ``unknown_*`` members are the trailing values the client copies into
    ``stNpcData`` without branching on them in the create handler. Later runtime
    readers are not established here; they are exposed byte-exactly instead of
    being given made-up names.
    """

    npc_id: int
    base_id: int
    camp_type: int
    x: float
    z: float
    unknown_byte_02: int = 0
    unknown_f32_12: float = 0.0
    unknown_u32_16: int = 0
    unknown_u32_1a: int = 0
    unknown_u32_1e: int = 0
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_int("npc_id", self.npc_id, 1, 0xFFFFFFFF)
        _check_int("base_id", self.base_id, 1, 0xFFFF)
        _check_int("camp_type", self.camp_type, 0, 0xFF)
        _check_float("x", self.x)
        _check_float("z", self.z)
        _check_int("unknown_byte_02", self.unknown_byte_02, 0, 0xFF)
        _check_float("unknown_f32_12", self.unknown_f32_12)
        _check_int("unknown_u32_16", self.unknown_u32_16, 0, 0xFFFFFFFF)
        _check_int("unknown_u32_1a", self.unknown_u32_1a, 0, 0xFFFFFFFF)
        _check_int("unknown_u32_1e", self.unknown_u32_1e, 0, 0xFFFFFFFF)
        if not isinstance(self.raw, (bytes, bytearray)):
            raise SceneNpcCodecError("raw must be bytes")

    @property
    def base(self) -> NpcBaseRow | None:
        return NPC_BASE_CATALOG.get(self.base_id)

    @property
    def spawn_strategy(self) -> str | None:
        row = self.base
        return None if row is None else row.spawn_strategy

    def to_dict(self) -> dict:
        row = self.base
        return {
            "family": SCENE_FAMILY,
            "command": ADD_SCENE_NPC_COMMAND,
            "length": len(self.raw) or ADD_SCENE_NPC_LENGTH,
            "npc_id": self.npc_id,
            "base_id": self.base_id,
            "camp_type": self.camp_type,
            "x": self.x,
            "z": self.z,
            "unknown_byte_02": self.unknown_byte_02,
            "unknown_f32_12": self.unknown_f32_12,
            "unknown_u32_16": self.unknown_u32_16,
            "unknown_u32_1a": self.unknown_u32_1a,
            "unknown_u32_1e": self.unknown_u32_1e,
            "npc_base_known": row is not None,
            "objfile": row.objfile if row is not None else None,
            "osmfile": row.osmfile if row is not None else None,
            "spawn_strategy": row.spawn_strategy if row is not None else None,
            "can_be_attack": bool(row.can_be_attack) if row is not None else None,
        }


@dataclass(frozen=True)
class RemoveSceneNpcPacket:
    """S2C 0x04/0x06 ``RemoveSceneNpc`` -- 7 bytes (key kind 2 is implicit)."""

    npc_id: int
    flag_06: int = 0
    raw: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _check_int("npc_id", self.npc_id, 1, 0xFFFFFFFF)
        _check_int("flag_06", self.flag_06, 0, 0xFF)
        if not isinstance(self.raw, (bytes, bytearray)):
            raise SceneNpcCodecError("raw must be bytes")

    def to_dict(self) -> dict:
        return {
            "family": SCENE_FAMILY,
            "command": REMOVE_SCENE_NPC_COMMAND,
            "length": len(self.raw) or REMOVE_SCENE_NPC_LENGTH,
            "object_key_kind": OBJECT_KEY_KIND_NPC,
            "npc_id": self.npc_id,
            "flag_06": self.flag_06,
        }


@dataclass(frozen=True)
class SceneNpcModelPlan:
    """What the original client will load for a given create frame."""

    base: NpcBaseRow
    objfile: str
    osmfile: str
    mat_list_names: tuple[str, ...]
    obj_list_names: tuple[str, ...]
    spawn_strategy: str
    can_be_attack: bool
    is_temp_mesh: bool

    def to_dict(self) -> dict:
        return {
            "base_id": self.base.id,
            "name": self.base.name,
            "type": self.base.type,
            "subtype": self.base.subtype,
            "objfile": self.objfile,
            "osmfile": self.osmfile,
            "mat_list_names": list(self.mat_list_names),
            "obj_list_names": list(self.obj_list_names),
            "spawn_strategy": self.spawn_strategy,
            "can_be_attack": self.can_be_attack,
            "is_temp_mesh": self.is_temp_mesh,
        }


_ADD_FORMAT = struct.Struct("<BBBIHBfffIII")
_REMOVE_FORMAT = struct.Struct("<BBIB")


def encode_add_scene_npc(
    npc_id: int,
    base_id: int,
    camp_type: int,
    x: float,
    z: float,
    *,
    unknown_byte_02: int = 0,
    unknown_f32_12: float = 0.0,
    unknown_u32_16: int = 0,
    unknown_u32_1a: int = 0,
    unknown_u32_1e: int = 0,
    require_known_base: bool = False,
) -> bytes:
    """Encode S2C 0x04/0x05 ``AddScenePKNpcCommand`` (34 bytes).

    ``npc_id`` must be non-zero (``0x101E2BAE``) and ``base_id`` must be a
    ``NpcBase.tbl32`` row or the client logs and drops the NPC. Pass
    ``require_known_base=True`` to enforce the table lookup locally.
    """
    packet = AddSceneNpcPacket(
        npc_id=npc_id,
        base_id=base_id,
        camp_type=camp_type,
        x=x,
        z=z,
        unknown_byte_02=unknown_byte_02,
        unknown_f32_12=unknown_f32_12,
        unknown_u32_16=unknown_u32_16,
        unknown_u32_1a=unknown_u32_1a,
        unknown_u32_1e=unknown_u32_1e,
    )
    if require_known_base:
        require_npc_base(packet.base_id)
    return _ADD_FORMAT.pack(
        SCENE_FAMILY,
        ADD_SCENE_NPC_COMMAND,
        packet.unknown_byte_02,
        packet.npc_id,
        packet.base_id,
        packet.camp_type,
        packet.x,
        packet.z,
        packet.unknown_f32_12,
        packet.unknown_u32_16,
        packet.unknown_u32_1a,
        packet.unknown_u32_1e,
    )


def decode_add_scene_npc(frame: bytes, *, allow_longer: bool = False) -> AddSceneNpcPacket:
    """Decode S2C 0x04/0x05 ``AddScenePKNpcCommand``.

    Rejects frames shorter than 34 bytes (``0x101E3034`` unconditionally reads
    ``dword [frame+0x1E]``) and, unless ``allow_longer=True``, longer ones.
    """
    if not isinstance(frame, (bytes, bytearray)):
        raise SceneNpcCodecError("frame must be bytes")
    if len(frame) < ADD_SCENE_NPC_MIN_LENGTH:
        raise SceneNpcCodecError(
            f"AddScenePKNpc (04/05) frame must be at least {ADD_SCENE_NPC_MIN_LENGTH} "
            f"bytes, got {len(frame)}"
        )
    if len(frame) > ADD_SCENE_NPC_MIN_LENGTH and not allow_longer:
        raise SceneNpcCodecError(
            f"AddScenePKNpc (04/05) frame is {len(frame)} bytes; pass allow_longer=True "
            f"to keep the extra {len(frame) - ADD_SCENE_NPC_MIN_LENGTH} bytes as opaque data"
        )
    if frame[0] != SCENE_FAMILY:
        raise SceneNpcCodecError(f"family must be 0x04, got 0x{frame[0]:02x}")
    if frame[1] != ADD_SCENE_NPC_COMMAND:
        raise SceneNpcCodecError(f"command must be 0x05, got 0x{frame[1]:02x}")
    values = _ADD_FORMAT.unpack_from(frame, 0)
    return AddSceneNpcPacket(
        unknown_byte_02=values[2],
        npc_id=values[3],
        base_id=values[4],
        camp_type=values[5],
        x=values[6],
        z=values[7],
        unknown_f32_12=values[8],
        unknown_u32_16=values[9],
        unknown_u32_1a=values[10],
        unknown_u32_1e=values[11],
        raw=bytes(frame),
    )


@dataclass(frozen=True)
class NpcHpUpdate:
    """09/00 NPC HP (10B). Zero invokes NPC death; 07/02 belongs to characters.

    Dispatch is reverified by recover_myhero_npc_dispatch_ground_review.py;
    a positive initial value was observed on four native NPC classes.
    """
    npc_id: int
    hp: int

    def encode(self) -> bytes:
        _check_int('npc_id',self.npc_id,1,0xffffffff)
        _check_int('hp',self.hp,0,0xffffffff)
        return struct.pack('<BBII',0x09,0x00,self.npc_id,self.hp)

    @classmethod
    def decode(cls, payload: bytes) -> 'NpcHpUpdate':
        if not isinstance(payload,(bytes,bytearray,memoryview)):
            raise SceneNpcCodecError('NPC HP payload must be bytes')
        if len(payload)!=10 or bytes(payload[:2])!=b'\x09\x00':
            raise SceneNpcCodecError('NPC HP frame must be 10 bytes with family09 command00')
        npc_id,hp=struct.unpack_from('<II',payload,2)
        result=cls(npc_id,hp);result.encode()
        return result


def encode_remove_scene_npc(npc_id: int, flag_06: int = 0) -> bytes:
    """Encode S2C 0x04/0x06 ``RemoveSceneNpc`` (7 bytes).

    ``0x10082441`` hard-codes the object key kind 2, so the wire carries only the
    npc id plus one flag byte.
    """
    packet = RemoveSceneNpcPacket(npc_id=npc_id, flag_06=flag_06)
    return _REMOVE_FORMAT.pack(SCENE_FAMILY, REMOVE_SCENE_NPC_COMMAND, packet.npc_id, packet.flag_06)


def decode_remove_scene_npc(frame: bytes, *, allow_longer: bool = False) -> RemoveSceneNpcPacket:
    """Decode S2C 0x04/0x06 ``RemoveSceneNpc``."""
    if not isinstance(frame, (bytes, bytearray)):
        raise SceneNpcCodecError("frame must be bytes")
    if len(frame) < REMOVE_SCENE_NPC_LENGTH:
        raise SceneNpcCodecError(
            f"RemoveSceneNpc (04/06) frame must be at least {REMOVE_SCENE_NPC_LENGTH} "
            f"bytes, got {len(frame)}"
        )
    if len(frame) > REMOVE_SCENE_NPC_LENGTH and not allow_longer:
        raise SceneNpcCodecError(
            f"RemoveSceneNpc (04/06) frame is {len(frame)} bytes; pass allow_longer=True "
            f"to keep the extra {len(frame) - REMOVE_SCENE_NPC_LENGTH} bytes as opaque data"
        )
    if frame[0] != SCENE_FAMILY:
        raise SceneNpcCodecError(f"family must be 0x04, got 0x{frame[0]:02x}")
    if frame[1] != REMOVE_SCENE_NPC_COMMAND:
        raise SceneNpcCodecError(f"command must be 0x06, got 0x{frame[1]:02x}")
    family, command, npc_id, flag = _REMOVE_FORMAT.unpack_from(frame, 0)
    return RemoveSceneNpcPacket(npc_id=npc_id, flag_06=flag, raw=bytes(frame))


def classify_scene_command(frame: bytes) -> int:
    """Return the family 0x04 command byte of ``frame`` after validation."""
    if not isinstance(frame, (bytes, bytearray)):
        raise SceneNpcCodecError("frame must be bytes")
    if len(frame) < 2:
        raise SceneNpcCodecError(f"scene frame must be at least 2 bytes, got {len(frame)}")
    if frame[0] != SCENE_FAMILY:
        raise SceneNpcCodecError(f"family must be 0x04, got 0x{frame[0]:02x}")
    return frame[1]


def decode_scene_object_frame(
    frame: bytes, *, allow_longer: bool = False
) -> AddSceneNpcPacket | RemoveSceneNpcPacket:
    """Decode either modelled scene-NPC frame (04/05 or 04/06)."""
    command = classify_scene_command(frame)
    if command == ADD_SCENE_NPC_COMMAND:
        return decode_add_scene_npc(frame, allow_longer=allow_longer)
    if command == REMOVE_SCENE_NPC_COMMAND:
        return decode_remove_scene_npc(frame, allow_longer=allow_longer)
    raise SceneNpcCodecError(
        f"family 0x04 command 0x{command:02x} is not modelled here; "
        f"only 0x05 (AddScenePKNpc) and 0x06 (RemoveSceneNpc) are proven scene-NPC frames"
    )


def plan_scene_npc_model(
    frame: bytes | AddSceneNpcPacket,
    *,
    strict: bool = True,
) -> SceneNpcModelPlan | None:
    """Resolve the original-client model plan for a create frame.

    Returns None for an unverified ``base_id`` when ``strict=False``; raises
    :class:`SceneNpcCodecError` otherwise. The plan mirrors what
    ``Npc::GetObjFileName``/``Npc::GetOsmFileName`` will read out of the
    ``NpcBase`` row. A non-empty name identifies the intended resource; actual
    asset presence and model creation still require their own checks.
    """
    packet = frame if isinstance(frame, AddSceneNpcPacket) else decode_add_scene_npc(frame)
    row = NPC_BASE_CATALOG.get(packet.base_id)
    if row is None:
        if strict:
            raise SceneNpcCodecError(
                f"base_id {packet.base_id} has no verified NpcBase.tbl32 row; the client "
                f"would log 'S2C_AddScenePKNpcCommand,NULL == pTable' and skip the NPC"
            )
        return None
    return SceneNpcModelPlan(
        base=row,
        objfile=row.objfile,
        osmfile=row.osmfile,
        mat_list_names=row.mat_list_names,
        obj_list_names=row.obj_list_names,
        spawn_strategy=row.spawn_strategy,
        can_be_attack=bool(row.can_be_attack),
        is_temp_mesh=bool(row.is_temp_mesh),
    )


def _self_check() -> dict:
    """Round-trip every verified row exactly once; used by ``__main__``/tests."""
    failures: list[str] = []
    for row in _NPC_BASE_ROWS:
        frame = encode_add_scene_npc(10000 + (row.id % 1000), row.id, 1, -40.5, 12.25, require_known_base=True)
        packet = decode_add_scene_npc(frame)
        if packet.base_id != row.id or len(frame) != ADD_SCENE_NPC_LENGTH:
            failures.append(f"row {row.id}")
        if packet.base is not row:
            failures.append(f"row {row.id} base identity")
    remove = decode_remove_scene_npc(encode_remove_scene_npc(4242, 1))
    if remove.npc_id != 4242 or remove.flag_06 != 1:
        failures.append("remove round-trip")
    return {
        "rows": len(_NPC_BASE_ROWS),
        "add_length": ADD_SCENE_NPC_LENGTH,
        "remove_length": REMOVE_SCENE_NPC_LENGTH,
        "failures": failures,
    }


if __name__ == "__main__":
    summary = _self_check()
    print(
        f"NpcBase rows={summary['rows']} add={summary['add_length']}B "
        f"remove={summary['remove_length']}B failures={len(summary['failures'])}"
    )
    raise SystemExit(0 if not summary["failures"] else 1)
