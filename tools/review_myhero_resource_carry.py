"""Independent complete-function correction of the carry-clear consumer."""
from pathlib import Path
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.recover_myhero_prepare_room import PeImage
from capstone import Cs, CS_ARCH_X86, CS_MODE_32


def review():
    path = ROOT/'artifacts/myhero_original_baseline_v3/EngineCore.dll'
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == '38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00'
    pe = PeImage(path)
    anchors = [(0x101e7efe, '8b8254020000'), (0x101e7f04, 'ffd0'),
               (0x101e7f10, '8b82dc010000'), (0x101e7f16, 'ffd0'),
               (0x101e7f1d, 'c20400'), (0x1021c90c, '0fb75102'),
               (0x1021c910, '85d2'), (0x1021c912, '0f841a050000'),
               (0x101e599e, '6a01'), (0x101e59ab, 'e860dbffff'),
               (0x101e36ec, '0fb64d10'), (0x101e36f0, '85c9'),
               (0x101e36f7, 'c6421100')]
    for va, expected in anchors:
        assert pe.read(va, len(bytes.fromhex(expected))) == bytes.fromhex(expected), hex(va)
    assert pe.dword(0x1088df8c+0x254) == 0x1021c710
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    full = list(cs.disasm(pe.read(0x101e7e70, 0xb0), 0x101e7e70))
    assert full[-1].address == 0x101e7f1d and full[-1].mnemonic == 'ret'
    return {'dll_sha256': digest, 'passed': True, 'anchors':len(anchors),
        'carry_clear_function': [{'va':hex(i.address), 'bytes':i.bytes.hex(),
                                 'text':i.mnemonic+' '+i.op_str} for i in full],
        'correction':'04/20 DOES call actor+0x254 (OnCarry) after clearing the descriptor; an earlier review stopped in the middle of the function.',
        'npc_remove_flag':'NPC remove wrapper hardcodes delete_record=1 before calling 101e3510. wire[6] is a different argument (compared with 2 at 101e353d); its semantics are not proven. Keep the default 0 rather than naming wire[6] a delete flag.',
        'bounds':['No harvest-to-yield link recovered from an original server.',
                  'Missing EquipBase/icon proves no normal cosmetic equip path for these rows; it alone does not prove every possible inventory use absent.',
                  'The table-name search is bounded evidence, not proof that all client code or binary data contains no yield rule.'],
        'native_scope':'Kind2 worker requests captured; world material carry/drop visual acceptance pending'}


if __name__ == '__main__':
    result=review()
    out=ROOT/'artifacts/reports/myhero_resource_carry_root_review_20261201.json'
    out.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in result.items() if k not in ('carry_clear_function','bounds')}))
