"""Byte-anchored mail request/list/detail envelopes and end-lock input."""
from pathlib import Path
import hashlib,json,struct,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from tools.recover_myhero_prepare_room import PeImage
from tools.recover_myhero_gather_protocol import V3_DIR

ANCHORS=(
    (0x100fd3f0,'push','5'),
    (0x100fd438,'push','3'),
    (0x100fd480,'push','1'),
    (0x100fd4c8,'push','0x65'),
    (0x100fd5a0,'push','4'),
    (0x100fd5e8,'push','6'),
    (0x10051088,'lea','edi, [esp + 0xd2]'),
    (0x10051093,'mov','byte ptr [esp + 0xb0], 0x12'),
    (0x1005109b,'mov','byte ptr [esp + 0xb1], 1'),
    (0x100510e7,'lea','edi, [esp + 0xb2]'),
    (0x10051160,'lea','edi, [esp + 0xf4]'),
    (0x10051188,'mov','word ptr [esp + 0xee], ax'),
    (0x100511d8,'lea','ecx, [esp + 0xac]'),
    (0x100511df,'add','edx, 0x44'),
    (0x10051336,'mov','byte ptr [esp], 0x12'),
    (0x1005133a,'mov','byte ptr [esp + 1], 9'),
    (0x10051343,'mov','dword ptr [esp + 8], 2'),
    (0x10051376,'mov','byte ptr [esp], 0x12'),
    (0x1005137a,'mov','byte ptr [esp + 1], 2'),
    (0x1005137f,'mov','dword ptr [esp + 2], eax'),
    (0x10051387,'mov','dword ptr [esp + 0xc], 6'),
    (0x10051946,'mov','byte ptr [esp], 0x12'),
    (0x1005194a,'mov','byte ptr [esp + 1], 3'),
    (0x10051957,'mov','dword ptr [esp + 0xc], 6'),
    (0x100512f6,'mov','byte ptr [esp], 0x12'),
    (0x100512fa,'mov','byte ptr [esp + 1], 4'),
    (0x10051307,'mov','dword ptr [esp + 0xc], 6'),
    (0x10050b25,'movzx','eax, word ptr [esi + 2]'),
    (0x10050b2a,'lea','ecx, [esi + 4]'),
    (0x102a0037,'mov','cl, 0x1b'),
    (0x1007ad90,'mov','byte ptr [eax], 8'),
    (0x1007ad93,'mov','byte ptr [eax + 1], cl'),
    (0x1029f0bd,'mov','ecx, 2'),
)


def main():
    pe=PeImage(V3_DIR/'EngineCore.dll')
    sha=hashlib.sha256(pe.data).hexdigest()
    assert sha=='38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00'
    md=Cs(CS_ARCH_X86,CS_MODE_32);checks=[]
    for va,mnem,ops in ANCHORS:
        i=next(md.disasm(pe.read(va,15),va))
        ok=i.mnemonic==mnem and i.op_str==ops
        checks.append(dict(va=hex(va),instruction=i.mnemonic+' '+i.op_str,ok=ok,bytes=bytes(i.bytes).hex()))
    routes={str(cmd):hex(struct.unpack('<I',pe.read(0x100837fc+(cmd-6)*4,4))[0]) for cmd in range(6,13)}
    result=dict(dll_sha256=sha,anchors=checks,mail_response_routes=routes,
        list_request='1209 2B',detail_request='1202 6B',delete_request='1203 6B',pickup_request='1204 6B',
        title_list_response='1206 + u16 length + MailTitleList protobuf',
        detail_response='1207 + u16 length + MailDetail protobuf',
        unread_count_response='1208 + u32 count',end_lock_request='081b 2B',
        text_send_request='1201 + recipient UTF8[32] + title UTF8[32] + u16 body_len + UTF8 body with NUL',
        chat_channels=dict(around=5,room=3,team=4,private_unwired=101,paid_horn_unwired=[1,6]),
        scope='Static source input/consumer verification, not native UI acceptance.')
    (ROOT/'artifacts/reports/myhero_mail_runtime_protocol_20261201.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    assert all(c['ok'] for c in checks)
    print('MAIL_RUNTIME_ANCHORS_OK',len(checks))


if __name__=='__main__':main()
