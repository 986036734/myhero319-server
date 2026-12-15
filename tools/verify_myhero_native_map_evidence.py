"""Independent checks against original archive prefixes, native bytes and live-layout wire."""
from pathlib import Path
import argparse,json,re,hashlib,struct,sys,xml.etree.ElementTree as ET,collections
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from tools.probe_myhero_scene_assets import RawArchive
from tools.recover_myhero_prepare_room import PeImage
from tools.recover_myhero_scene_npc_protocol import verify_dll
from server.myhero_scene_npc_codec import decode_add_scene_npc
from server.myhero_battle_world import BattleWorldLayout
from tools.audit_myhero_native_map_bundle import dump,csvout
P=ROOT/'artifacts/reports/myhero_native_map_bundle_20261202'

def main():
    global P
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--bundle',type=Path,default=P);args=ap.parse_args();P=args.bundle.resolve()
    recs=json.loads((P/'archive_records.json').read_text(encoding='utf-8'));byid={r['record_id']:r for r in recs}
    objs=json.loads((P/'all_scene_objects_with_scope.json').read_text(encoding='utf-8'))
    archive=RawArchive(P/'alternate_sources/myhero_official_sina_extracted/Resource.data')
    checks=[];prefixes={}
    for rid in sorted({o['record_id'] for o in objs}):
        row=byid[rid];k=tuple(int(v,16) for v in row['key'].split(':'));raw=archive.inspect_key(k)['prefix_bytes'];prefixes[rid]=raw
        for group,tag in (('entities','entity'),('helpers','helper')):
            original_nodes=[]
            for block in re.findall(rb'<'+tag.encode()+rb'\b.*?</'+tag.encode()+rb'>',raw,re.S):
                node=ET.fromstring(block.decode('utf-8-sig'));v=node.find('position');q=node.find('rotation')
                original_nodes.append(dict(name=node.get('name'),position=[float(v.get(a,'0')) if v is not None else 0 for a in ('x','y','z')],rotation=[float(q.get(a,str(d))) if q is not None else d for a,d in zip(('x','y','z','w'),(0,0,0,1))]))
            active=[o for o in objs if o['record_id']==rid and o['node_type']==tag]
            for a,b in zip(active,original_nodes):
                assert a['name']==b['name'] and a['position']==b['position'] and a['quaternion_xyzw']==b['rotation'],(rid,a['name'])
            checks.append(dict(record_id=rid,scene=active[0]['scene'] if active else next((o['scene'] for o in objs if o['record_id']==rid),None),scope=active[0]['coordinate_scope'] if active else None,group=group,active_nodes=len(active),complete_original_nodes=len(original_nodes),matching_nodes=min(len(active),len(original_nodes)),unverifiable_trailing_nodes=max(0,len(active)-len(original_nodes)),original_prefix_shortfall=byid[rid]['logical_bytes']-len(raw)))
    dump(P/'original_coordinate_crosscheck.json',checks)
    tables=[]
    for r in recs:
        if r['kind']!='tblx':continue
        logical=(P/r['extracted_file']).read_bytes();end=24+sum(struct.unpack_from('<II',logical,12));k=tuple(int(v,16) for v in r['key'].split(':'));original=archive.inspect_key(k)['prefix_bytes'];assert len(original)>=end and logical[:end]==original[:end]
        tables.append(dict(record_id=r['record_id'],names=r['names'],data_and_string_section_bytes=end,original_data_and_strings_identical=True))
    archive.close();dump(P/'original_table_data_crosscheck.json',tables)
    im=PeImage(P/'source_client_copy/EngineCore.dll');anchors=[(0x101E3040,'d94212','04/05 float at +0x12 is loaded'),(0x101E3043,'d9596c','same float stored into NPC record +0x6c'),(0x101E6D0A,'d94206','NPC scalar update reads float frame+6'),(0x101E6D0D,'d9596c','NPC scalar update stores record+0x6c'),(0x101E6D75,'8b427c','NPC scalar update forwards to actor vtable+0x7c'),(0x1028E1DB,'8b45fc','common setter selects character record'),(0x1028E1E1,'d95860','common setter writes character move speed record+0x60'),(0x1028E1F5,'d9586c','same setter writes NPC record+0x6c'),(0x10221FF7,'d94060','character move-speed getter reads record+0x60')]
    verified=[]
    for va,expected,meaning in anchors:
        actual=im.read(va,len(bytes.fromhex(expected))).hex();verified.append(dict(va=hex(va),expected=expected,actual=actual,meaning=meaning,ok=actual==expected))
    assert all(x['ok'] for x in verified)
    assert im.dword(0x1087e91c+0x7c)==im.dword(0x1087f424+0x7c)==0x1028e180
    assert im.dword(0x1087e91c+0x2f4)==0x10221fe0
    dump(P/'native_scalar_field_correction.json',dict(anchors=verified,vtables=[dict(class_name='Character',vtable='0x1087e91c',setter_slot='0x7c',setter='0x1028e180',getter_slot='0x2f4',getter='0x10221fe0'),dict(class_name='ProfessionBuilding',vtable='0x1087f424',setter_slot='0x7c',setter='0x1028e180')],conclusion='04/05 +0x12 is passed through the same setter that updates movement speed. It is not an orientation channel; never put layout yaw there.',scope='Static native instructions and vtable identity; no new live client experiment',supersedes='Rotation-shaped description and unused encode_npc_rotation name in tools/recover_myhero_npc_runtime_gates.py; old reports remain historical evidence.'))
    layout=BattleWorldLayout.load(ROOT/'artifacts/runtime/myhero_battle_world_layout.v1.json',ROOT/'artifacts/runtime/myhero_battle_map1_collision.json');wire=[]
    for obj in layout.objects:
        packet=decode_add_scene_npc(obj.spawn_frame());assert packet.npc_id==obj.instance_id and packet.base_id==obj.base_id and packet.camp_type==obj.camp
        assert abs(packet.x-obj.position[0])<1e-4 and abs(packet.z-obj.position[2])<1e-4
        wire.append(dict(instance_id=obj.instance_id,base_id=obj.base_id,camp=obj.camp,x=packet.x,stored_y=obj.position[1],z=packet.z,native_frame_length=len(obj.spawn_frame()),frame_hex=obj.spawn_frame().hex(),source_kind=obj.kind))
    dump(P/'current_native_spawn_frames.json',wire)
    # Decode only the known Catalog member of the challenge's OLE thumbnail archive.
    ole=json.loads((P/'ole_streams.json').read_text(encoding='utf-8'));catalog=[]
    for parent in ole:
        for i,entry in enumerate(parent['entries']):
            if entry['name']!='Catalog':continue
            raw=(P/'nested'/f'record_{parent["parent_record_id"]}_ole'/f'stream_{i:02d}.bin').read_bytes();pos=struct.unpack_from('<H',raw)[0];count=struct.unpack_from('<I',raw,4)[0]
            for j in range(count):
                size,idnum,ft=struct.unpack_from('<IIQ',raw,pos);assert 16<=size<=len(raw)-pos
                name=raw[pos+16:pos+size].decode('utf-16le').rstrip('\0');catalog.append(dict(parent_record_id=parent['parent_record_id'],id=idnum,filetime=ft,filename=name));pos+=size
            assert pos<=len(raw)
    dump(P/'ole_thumbnail_catalog.json',catalog)
    critical=[r for r in checks if r['scope']=='map_world'];assert all(r['unverifiable_trailing_nodes']==0 for r in critical)
    result=dict(original_primary_map_transforms_matched=sum(r['matching_nodes'] for r in critical),all_scene_transform_matches=sum(r['matching_nodes'] for r in checks),unverifiable_template_trailing_nodes=sum(r['unverifiable_trailing_nodes'] for r in checks),original_table_data_checks=len(tables),native_scalar_byte_checks=len(verified),native_npc_protocol_checks=json.loads((P/'native_scene_npc_protocol.json').read_text(encoding='utf-8'))['all_checks_passed'],current_spawn_frames=len(wire),all_current_spawn_frames_native_34B=all(r['native_frame_length']==34 for r in wire),ole_thumbnail_names=len(catalog),production_layout_modified=False,client_originals_modified=False)
    dump(P/'verification.json',result);print(json.dumps(result))
if __name__=='__main__':main()
