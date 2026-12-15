"""Second-stage extraction and coordinate-scope binding for the native map bundle."""
from pathlib import Path, PurePosixPath
import argparse,collections,csv,hashlib,io,json,re,struct,sys,zipfile,zlib
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from tools.audit_myhero_native_map_bundle import decode,csvout,dump
P=ROOT/'artifacts/reports/myhero_native_map_bundle_20261202'

def main():
    global P
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--bundle',type=Path,default=P);args=ap.parse_args();P=args.bundle.resolve()
    records=json.loads((P/'archive_records.json').read_text(encoding='utf-8'))
    objects=json.loads((P/'all_scene_objects.json').read_text(encoding='utf-8'))
    scenes=json.loads((P/'scene_inventory.json').read_text(encoding='utf-8'))
    maps=json.loads((P/'game_maps.json').read_text(encoding='utf-8'))
    nested=P/'nested';nested.mkdir(exist_ok=True);members=[];hits=[]
    keywords=re.compile('spawn|point|entity|npc|build|obj|born|res|camp|scene|config',re.I)
    for rec in records:
        if rec['kind']!='xor_f1_zip':continue
        raw=(P/rec['extracted_file']).read_bytes();decoded=bytes(v^0xf1 for v in raw)
        dest=nested/f'record_{rec["record_id"]}_xor_f1.zip';dest.write_bytes(decoded)
        z=zipfile.ZipFile(io.BytesIO(decoded))
        repair=None
        try:assert z.testzip() is None
        except (ValueError,zipfile.BadZipFile):
            eocd=decoded.rfind(b'PK\x05\x06');central=decoded.find(b'PK\x01\x02')
            assert eocd+22==len(decoded) and central>0
            assert struct.unpack_from('<I',decoded,eocd+12)[0]==eocd-central
            fixed=bytearray(decoded);struct.pack_into('<I',fixed,eocd+16,central);struct.pack_into('<H',fixed,eocd+20,0)
            repair=dict(basis='EOCD central-directory length and actual directory boundary; no trailing comment bytes exist',original_eocd_hex=decoded[eocd:].hex(),repaired_eocd_hex=fixed[eocd:].hex(),cause='unproven; do not assume original archive bytes were recovered')
            (nested/f'record_{rec["record_id"]}_xor_f1_metadata_repaired.zip').write_bytes(fixed)
            z=zipfile.ZipFile(io.BytesIO(fixed));assert z.testzip() is None
        (P/'nested_zip_metadata_repair.json').write_text(json.dumps(repair,indent=2),encoding='utf-8')
        for info in z.infolist():
            rel=PurePosixPath(info.filename)
            if rel.is_absolute() or '..' in rel.parts or re.match('^[A-Za-z]:',info.filename):raise ValueError('Unsafe ZIP member')
            target=nested/f'record_{rec["record_id"]}'/Path(*rel.parts)
            if info.is_dir():target.mkdir(parents=True,exist_ok=True);continue
            target.parent.mkdir(parents=True,exist_ok=True);data=z.read(info);assert zlib.crc32(data)&0xffffffff==info.CRC
            target.write_bytes(data);text,enc,escaped=decode(data)
            members.append(dict(parent_record_id=rec['record_id'],member=info.filename,size=len(data),sha256=hashlib.sha256(data).hexdigest(),crc_ok=True,text_encoding=enc))
            if text is not None:
                lines=text.splitlines()
                for i,line in enumerate(lines):
                    terms=sorted(set(m.group(0).lower() for m in keywords.finditer(line)))
                    if terms:hits.append(dict(file=str(target.relative_to(P)),source_encoding=enc,line=i+1,keywords=terms,text=line,context_before=lines[max(0,i-1):i],context_after=lines[i+1:i+2]))
    (P/'nested_archive_members.json').write_text(json.dumps(members,indent=2),encoding='utf-8')
    with (P/'nested_text_matches.jsonl').open('w',encoding='utf-8',newline='\n') as f:
        for row in hits:f.write(json.dumps(row,ensure_ascii=False)+'\n')
    atlases=[]
    for rec in records:
        if rec['kind']!='binary':continue
        raw=(P/rec['extracted_file']).read_bytes();n=struct.unpack_from('<I',raw)[0]
        if not 0<n<=10000 or 4+n*16>len(raw):continue
        rows=[struct.unpack_from('<4I',raw,4+i*16) for i in range(n)]
        if not all(4+16*n<=off and off+size<=len(raw) for _,_,off,size in rows):continue
        d=nested/f'record_{rec["record_id"]}_indexed_images';d.mkdir(exist_ok=True);entries=[]
        for i,(k1,k2,off,size) in enumerate(rows):
            data=raw[off:off+size]
            from tools.extract_myhero_resources import detect_content_type
            from PIL import Image
            kind,ext=detect_content_type(data)
            image=Image.open(io.BytesIO(data))
            (d/f'{i:04d}_{k1:08x}_{k2:08x}{ext}').write_bytes(data)
            entries.append(dict(index=i,key=f'{k1:08x}:{k2:08x}',offset=off,size=size,sha256=hashlib.sha256(data).hexdigest(),magic_hex=data[:8].hex(),kind=kind,width=image.width,height=image.height))
        atlases.append(dict(parent_record_id=rec['record_id'],count=n,format='u32 count + count*<key1,key2,offset,size> + DDS payloads',entries=entries))
    dump(P/'indexed_image_archives.json',atlases)
    # CFB/OLE stream extraction: header DIFAT, FAT and mini-FAT chains; no Office execution.
    ole=[]
    for rec in records:
        if rec['kind']!='ole2':continue
        raw=(P/rec['extracted_file']).read_bytes();ss=1<<struct.unpack_from('<H',raw,30)[0];ms=1<<struct.unpack_from('<H',raw,32)[0]
        def sector(i):
            assert 0<=i<(len(raw)-512)//ss
            return raw[(i+1)*ss:(i+2)*ss]
        difat=list(struct.unpack_from('<109I',raw,76));fatids=[x for x in difat if x<0xfffffffa]
        assert struct.unpack_from('<I',raw,72)[0]==0,'Extended DIFAT not supported'
        fat=[x for sid in fatids for x in struct.unpack('<'+'I'*(ss//4),sector(sid))]
        def chain(start,tab,read):
            chunks=[];seen=set();i=start
            while i<0xfffffffa:
                assert i not in seen and i<len(tab);seen.add(i);chunks.append(read(i));i=tab[i]
            return b''.join(chunks)
        directory=chain(struct.unpack_from('<I',raw,48)[0],fat,sector);entries=[]
        for off in range(0,len(directory),128):
            r=directory[off:off+128];ln=struct.unpack_from('<H',r,64)[0]
            if not ln:continue
            entries.append(dict(name=r[:ln-2].decode('utf-16le'),type=r[66],start=struct.unpack_from('<I',r,116)[0],size=struct.unpack_from('<Q',r,120)[0]))
        root=next(r for r in entries if r['type']==5);mini=chain(root['start'],fat,sector)[:root['size']]
        mfstart=struct.unpack_from('<I',raw,60)[0];mfraw=chain(mfstart,fat,sector) if mfstart<0xfffffffa else b'';mfat=list(struct.unpack('<'+'I'*(len(mfraw)//4),mfraw))
        d=nested/f'record_{rec["record_id"]}_ole';d.mkdir(exist_ok=True)
        for i,r in enumerate(entries):
            if r['type']!=2:continue
            data=chain(r['start'],mfat,lambda x:mini[x*ms:(x+1)*ms]) if r['size']<4096 else chain(r['start'],fat,sector)
            data=data[:r['size']];assert len(data)==r['size'];(d/f'stream_{i:02d}.bin').write_bytes(data)
            r.update(sha256=hashlib.sha256(data).hexdigest(),head_hex=data[:32].hex(),jpeg_marker_offset=data.find(b'\xff\xd8\xff'))
        ole.append(dict(parent_record_id=rec['record_id'],sector_size=ss,mini_sector_size=ms,entries=entries))
    dump(P/'ole_streams.json',ole)
    nt=json.loads(next((P/'searchable_text').glob('*_NpcBase.json')).read_text(encoding='utf-8'))['rows']
    st=json.loads(next((P/'searchable_text').glob('*_SceneObj.json')).read_text(encoding='utf-8'))['rows'];smap={r['id']:r for r in st}
    npc_by_scene=collections.defaultdict(list)
    for r in nt:npc_by_scene[r['OSMfile']].append(r)
    bindings=[];world=[];landmarks=[]
    for obj in objects:
        prototypes=npc_by_scene.get(obj['scene'],[])
        scope='map_world' if obj['map_ids'] else 'hub_world' if obj['scene'] in ('square.osm','renwuxuanze.osm') else 'object_local_or_unbound_scene'
        obj.update(coordinate_scope=scope,npc_templates_using_scene=[r['ID'] for r in prototypes])
        props={k:v for d in obj['properties'] for k,v in d.items()}
        editorid=props.get('ID') if props.get('Type')=='NPC' else None
        editor=smap.get(int(editorid)) if editorid and editorid.isdigit() else None
        if prototypes or editor:
            bindings.append(dict(scene=obj['scene'],record_id=obj['record_id'],xml_path=obj['xml_path'],name=obj['name'],coordinate_scope=scope,property_type=props.get('Type'),point_type=props.get('PointType'),sceneobj_editor_id=int(editorid) if editorid and editorid.isdigit() else None,sceneobj_base_npc_id=editor['baseNpcID'] if editor else None,sceneobj_base_item_id=editor['baseItemID'] if editor else None,npc_templates_using_scene=[r['ID'] for r in prototypes],x=obj['position'][0],y=obj['position'][1],z=obj['position'][2],quaternion=obj['quaternion_xyzw'],sceneobj_lookup_is_semantically_proven=False,evidence='NpcBase.OSMfile exact scene association; XML ID value-match in SceneObj is a candidate cross-reference, not proof of a shared namespace; coordinates remain in original scope'))
        for mid in obj['map_ids']:
            w=dict(map_id=mid,scene=obj['scene'],record_id=obj['record_id'],xml_path=obj['xml_path'],type=props.get('Type'),name=obj['name'],mesh=obj['filename'],template_id=None,x=obj['position'][0],y=obj['position'][1],z=obj['position'][2],rotation_xyzw=obj['quaternion_xyzw'],yaw_y_rad=obj['yaw_about_y_rad'],landmark_classification_inferred=obj['landmark_category_inferred'],source='original_client_static_scene',dynamic_npc_binding=False)
            world.append(w)
            if obj['landmark_category_inferred']:landmarks.append(w)
    dump(P/'coordinate_scope_and_template_bindings.json',bindings)
    csvout(P/'native_template_local_coordinates.csv',bindings,list(bindings[0]))
    csvout(P/'map_world_coordinates.csv',world,list(world[0]));csvout(P/'map_building_coordinates.csv',landmarks,list(world[0]))
    dump(P/'all_scene_objects_with_scope.json',objects)
    produce=[r for r in bindings if r['point_type']=='Produce'];dump(P/'native_building_produce_points.json',produce)
    summaries=[]
    for m in maps:
        ss=next((s for s in scenes if s['scene']==m['strFileName']),None);mo=[o for o in objects if m['ID'] in o['map_ids']]
        summaries.append(dict(map_id=m['ID'],name=m['strName'],scene=m['strFileName'],scene_found=ss is not None,record_id=ss['record_id'] if ss else None,static_entities=len(mo),building_landmarks=sum(bool(o['landmark_category_inferred']) for o in mo),explicit_npc_id_nodes=sum(any(d.get('Type')=='NPC' for d in o['properties']) for o in mo),world_helpers=sum(o['node_type']=='helper' for o in mo),native_static_scene_loaded_by='GameMap.strFileName via native scene loader',original_dynamic_placement='not recovered'))
    dump(P/'per_map_evidence.json',summaries)
    dump(P/'second_stage_summary.json',dict(nested_zip_members=len(members),nested_text_matches=len(hits),indexed_image_members=sum(a['count'] for a in atlases),ole_archives=len(ole),local_binding_rows=len(bindings),map_world_rows=len(world),map_building_rows=len(landmarks),produce_point_rows=len(produce),all_scene_transform_rows=len(objects),primary_map_scenes=len({r['scene'] for r in summaries if r['scene_found']}),primary_map_helper_count=sum(r['world_helpers'] for r in summaries),primary_map_npc_nodes=sum(r['explicit_npc_id_nodes'] for r in summaries)))
    print(json.dumps(json.loads((P/'second_stage_summary.json').read_text(encoding='utf-8')),ensure_ascii=True))
if __name__=='__main__':main()
