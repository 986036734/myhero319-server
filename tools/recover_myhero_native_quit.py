"""Pin the real QuitBattle -> Hall/Square path and separate cake stop 04/74."""
from pathlib import Path
import hashlib,json,struct,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from tools.recover_myhero_prepare_room import PeImage
from tools.recover_myhero_gather_protocol import V3_DIR
ANCHORS=(
 (0x100b59f1,'push','0x108619f8'),
 (0x100b59fb,'mov','dword ptr [esp + 0x24], 0x100b8940'),
 (0x100b89da,'push','0x100b8690'),
 (0x100b8a02,'push','0x100b8690'),
 (0x100b8695,'sub','eax, 1'),
 (0x100b8698,'jne','0x100b86cc'),
 (0x100b86a4,'cmp','eax, 4'),
 (0x100b86a7,'je','0x100b86b7'),
 (0x100b86b0,'push','0x4aa'),
 (0x100b86be,'push','0x4a9'),
 (0x100d2439,'add','eax, 0xfffffb97'),
 (0x100d2447,'movzx','eax, byte ptr [eax + 0x100d2790]'),
 (0x100d244e,'jmp','dword ptr [eax*4 + 0x100d2778]'),
 (0x100d24a3,'push','2'),
 (0x100d24a6,'mov','byte ptr [esp + 0x14], 2'),
 (0x100d24ab,'mov','byte ptr [esp + 0x15], 4'),
 (0x100d24e8,'push','2'),
 (0x100d24eb,'mov','byte ptr [esp + 0x14], 2'),
 (0x100d24f0,'mov','byte ptr [esp + 0x15], 6'),
 (0x100b88f8,'cmp','byte ptr [eax + 2], 0'),
 (0x100b8902,'mov','byte ptr [esp + 4], 4'),
 (0x100b8907,'mov','byte ptr [esp + 5], 0x74'),
 (0x100b8910,'mov','dword ptr [esp + 0xc], 2'),
)
def verify():
 p=PeImage(V3_DIR/'EngineCore.dll');m=Cs(CS_ARCH_X86,CS_MODE_32)
 sha=hashlib.sha256(p.data).hexdigest()
 assert sha=='38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00'
 assert p.read(0x108619f8,11)==b'QuitBattle\0'
 checks=[]
 for va,mn,op in ANCHORS:
  i=next(m.disasm(p.read(va,15),va))
  checks.append(dict(va=hex(va),bytes=bytes(i.bytes).hex(),instruction=i.mnemonic+' '+i.op_str,ok=(i.mnemonic,i.op_str)==(mn,op)))
 routes={}
 for event,target in ((0x4aa,0x100d24e4),(0x4a9,0x100d249f)):
  index=p.read(0x100d2790+event-0x469,1)[0]
  actual=struct.unpack('<I',p.read(0x100d2778+4*index,4))[0]
  assert actual==target
  routes[hex(event)]=dict(index=index,target=hex(actual))
 assert all(c['ok'] for c in checks)
 return dict(sha256=sha,anchors=checks,event_routes=routes,
   quit_callback='Confirmation=1 -> mode4 emits 0x4a9/0204 Square, others 0x4aa/0206 Hall',
   cake_stop='0474 is a distinct CakeMgr-gated sender, never ordinary battle quit',
   native_acceptance='pending')
def main():
 result=verify()
 (ROOT/'artifacts/reports/myhero_native_quit_protocol_20261201.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
 print('NATIVE_QUIT_OK',len(result['anchors']),'anchors; 2 event routes')
if __name__=='__main__':main()
