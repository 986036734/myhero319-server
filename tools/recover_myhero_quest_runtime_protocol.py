"""Native quest envelope/enums; gameplay definitions remain explicit local policy."""
from pathlib import Path
import hashlib,json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from tools.recover_myhero_prepare_room import PeImage
from tools.recover_myhero_gather_protocol import V3_DIR
ANCHORS=(
 (0x10085622,'mov','byte ptr [esp + 8], 0x16'),
 (0x10085627,'mov','byte ptr [esp + 9], 6'),
 (0x1008563d,'mov','word ptr [esp + 0xa], ax'),
 (0x1008565d,'mov','byte ptr [esp + 0xc], al'),
 (0x10085665,'push','5'),
 (0x100917cf,'mov','byte ptr [esp + 0xc], 0x16'),
 (0x100917d4,'mov','byte ptr [esp + 0xd], 0xc'),
 (0x100917dd,'mov','dword ptr [esp + 8], 2'),
 (0x10092e11,'movzx','eax, word ptr [edi + 2]'),
 (0x10092e16,'add','edi, 4'),
 (0x10092e1e,'call','0x1067f700'),
 (0x100fd70e,'push','2'),
 (0x100fd710,'push','0x10869a30'),
 (0x100fd756,'push','1'),
 (0x100fd758,'push','0x10869a40'),
 (0x100fd79e,'push','2'),
 (0x100fd7a0,'push','0x10869a58'),
 (0x100fd7e6,'push','3'),
 (0x100fd7e8,'push','0x10869a70'),
)
def main():
 p=PeImage(V3_DIR/'EngineCore.dll');m=Cs(CS_ARCH_X86,CS_MODE_32)
 sha=hashlib.sha256(p.data).hexdigest()
 assert sha=='38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00'
 checks=[]
 for va,mn,op in ANCHORS:
  i=next(m.disasm(p.read(va,15),va))
  checks.append(dict(va=hex(va),bytes=bytes(i.bytes).hex(),instruction=i.mnemonic+' '+i.op_str,ok=(i.mnemonic,i.op_str)==(mn,op)))
 names={hex(v):p.read(v,32).split(b'\0')[0].decode('ascii') for v in (0x10869a30,0x10869a40,0x10869a58,0x10869a70)}
 result=dict(sha256=sha,anchors=checks,enum_names=names,
     local_policy='Quest 60001: one eligible local match, 25 stars once; not an original quest definition.',
     native_ui='pending')
 (ROOT/'artifacts/reports/myhero_quest_runtime_protocol_20261201.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
 assert all(c['ok'] for c in checks)
 print('QUEST_RUNTIME_ANCHORS_OK',len(checks))
if __name__=='__main__':main()
