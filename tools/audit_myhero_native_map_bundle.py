"""Reproducible client snapshot/archive/map evidence export. Never edits inputs."""
from __future__ import annotations
import argparse, collections, csv, hashlib, json, math, re, struct, sys, zlib
from pathlib import Path
import xml.etree.ElementTree as ET
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive,dual_crc
from tools.extract_myhero_resources import detect_content_type
from tools.audit_myhero_battle_map_inventory import file_refs,TEXT_TYPES
from tools.recover_myhero_level_cap import parse_tblx_rows
from tools.extract_myhero_map_foundations import classify_entity,quat_rotate_vec

def sha(raw):return hashlib.sha256(raw).hexdigest()
def dump(path,data):
    with path.open('x',encoding='utf-8',newline='\n') as f:json.dump(data,f,ensure_ascii=False,indent=2);f.write('\n')
def csvout(path,rows,fields):
    with path.open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for row in rows:w.writerow({k:json.dumps(row.get(k),ensure_ascii=False) if isinstance(row.get(k),(list,dict)) else row.get(k) for k in fields})
def decode(raw,force=False):
    if raw.startswith((b'\xff\xfe',b'\xfe\xff')):
        try:return raw.decode('utf-16'),'utf-16',False
        except UnicodeDecodeError:pass
    if b'\x00' in raw and not force:return None,None,False
    if not force and raw and sum(b<32 and b not in (9,10,13) for b in raw)/len(raw)>.01:return None,None,False
    for enc in ('utf-8-sig','gb18030'):
        try:return raw.decode(enc),enc,False
        except UnicodeDecodeError:pass
    if force:return raw.decode('utf-8',errors='backslashreplace'),'utf-8-backslashreplace',True
    return None,None,False

def vec(el,keys=('x','y','z'),default=(0,0,0)):
    return [float(el.get(k,str(v))) if el is not None else v for k,v in zip(keys,default)]
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--client',type=Path,default=ROOT/'artifacts/myhero_original_baseline_v3')
    ap.add_argument('--output',type=Path,required=True);args=ap.parse_args()
    out=args.output.resolve();src=out/'source_client_copy'
    if not src.is_dir():raise ValueError('Make a full independent source_client_copy first')
    if (out/'summary.json').exists():raise ValueError('Refusing to overwrite completed evidence')
    originals=[];exts=collections.defaultdict(lambda:dict(count=0,bytes=0,max_bytes=0));tree=[]
    for p in sorted(args.client.rglob('*')):
        rel=p.relative_to(args.client);tree.append('  '*len(rel.parts[:-1])+p.name+('/' if p.is_dir() else f' ({p.stat().st_size} B)'))
        if not p.is_file():continue
        raw=p.read_bytes();copy=(src/rel).read_bytes()
        if raw!=copy:raise ValueError('Original/snapshot differs: '+str(rel))
        ext=p.suffix.lower() or '[no extension]';s=exts[ext];s['count']+=1;s['bytes']+=len(raw);s['max_bytes']=max(s['max_bytes'],len(raw))
        originals.append(dict(path=str(rel),extension=ext,bytes=len(raw),sha256=sha(raw),copy_sha256=sha(copy),head_hex=raw[:32].hex(),tail_hex=raw[-16:].hex()))
    (out/'directory_tree.txt').write_text('\n'.join(tree)+'\n',encoding='utf-8')
    csvout(out/'client_files.csv',originals,list(originals[0]))
    csvout(out/'extension_stats.csv',[dict(extension=k,**v) for k,v in sorted(exts.items(),key=lambda kv:-kv[1]['bytes'])],['extension','count','bytes','max_bytes'])
    dump(out/'source_manifest.json',dict(client=str(args.client.resolve()),copy=str(src),files=originals))
    inv=json.loads((ROOT/'artifacts/reports/myhero_battle_map_inventory_20261130_v2.json').read_text(encoding='utf-8'))
    assert inv['resource_sha256']==sha((src/'Resource.data').read_bytes())
    assert inv['data_index_sha256']==sha((src/'Data.index.txt').read_bytes())
    a=PairedArchive(src/'Resource.data',src/'Data.index.txt')
    rawdir=out/'extracted_records';rawdir.mkdir(exist_ok=True)
    textdir=out/'searchable_text';textdir.mkdir(exist_ok=True)
    names=collections.defaultdict(set)
    for rid,ns in inv['verified_resource_names'].items():
        r=a.records[int(rid)]
        for n in ns:
            if dual_crc(n)==(r.c0_key_hi,r.c1_key_lo):names[int(rid)].add(n)
    hints={r['record_id']:r['content_type_hint'] for r in inv['records']}
    records=[];tables=[];xmls=[];texts=[];errors=[]
    for r,e in zip(a.records,a.entries):
        a.fh.seek(r.c5_payload_offset);disk=a.fh.read(r.disk_payload_size)
        assert len(disk)==r.disk_payload_size and zlib.crc32(disk)&0xffffffff==r.c2_crc32
        raw=a.read_record(r,e)
        assert len(raw)==r.c3_uncompressed_size
        kind,ext=detect_content_type(raw)
        for n in file_refs(raw):
            for candidate in (n,n.rsplit('/',1)[-1]):
                match=a.by_key.get(dual_crc(candidate))
                if match:names[match[0].record_id].add(candidate)
        row=dict(record_id=r.record_id,key=f'{r.c0_key_hi:08x}:{r.c1_key_lo:08x}',offset=r.c5_payload_offset,stored_bytes=r.disk_payload_size,logical_bytes=len(raw),crc32_ok=True,sha256=sha(raw),head_hex=raw[:32].hex(),compressed=r.is_compressed,compression='LZMA1 raw with 5B properties + manifest tail4' if r.is_compressed else 'stored + manifest tail4',kind=kind,prior_hint=hints.get(r.record_id),names=[])
        recordpath=rawdir/f'{r.record_id:04d}{ext if ext.startswith(".") else "."+ext}'
        with recordpath.open('xb') as f:f.write(raw)
        row['extracted_file']=str(recordpath.relative_to(out))
        if raw.startswith(b'tblx'):
            t=parse_tblx_rows(raw);t.update(record_id=r.record_id,sha256=sha(raw));tables.append(t)
            code=t['root_attributes'].get('code',str(r.record_id));dump(textdir/f'{r.record_id:04d}_{code}.json',t)
            texts.append((str((textdir/f'{r.record_id:04d}_{code}.json').relative_to(out)),json.dumps(t,ensure_ascii=False,indent=2),'tblx-schema-and-strings-utf8',False,r.record_id))
            csvout(textdir/f'{r.record_id:04d}_{code}.csv',t['rows'],[f['code'] for f in t['fields']])
        else:
            force=kind in TEXT_TYPES or hints.get(r.record_id) in TEXT_TYPES
            text,encoding,escaped=decode(raw,force=force)
            if text is not None:
                tp=textdir/f'{r.record_id:04d}.txt';tp.write_text(text,encoding='utf-8',newline='')
                texts.append((str(tp.relative_to(out)),text,encoding,escaped,r.record_id))
                if text.lstrip('\ufeff \t\r\n').startswith('<'):
                    try:xmls.append((r.record_id,ET.fromstring(text),raw))
                    except ET.ParseError as ex:errors.append(dict(record_id=r.record_id,error=str(ex),kind='xml_parse'))
        records.append(row)
        if r.record_id%1000==0:print(json.dumps({'archive_progress':r.record_id}),flush=True)
    for r in records:r['names']=sorted(names[r['record_id']])
    dump(out/'archive_records.json',records)
    csvout(out/'archive_records.csv',records,list(records[0]))
    maps=next(t for t in tables if t['root_attributes'].get('code')=='GameMap')['rows']
    scene_map=collections.defaultdict(list)
    for row in maps:scene_map[row['strFileName']].append(dict(map_id=row['ID'],name=row['strName'],mode=row['ModeType'],map_size=row['MapSize']))
    dump(out/'game_maps.json',maps)
    for p in sorted(src.rglob('*')):
        if not p.is_file():continue
        raw=p.read_bytes();text,encoding,escaped=decode(raw)
        if text is not None:texts.append((str(p.relative_to(out)),text,encoding,escaped,None))
    keywords=re.compile('spawn|point|entity|npc|build|obj|born|res|camp|scene|config',re.I)
    mapnames=[r['strFileName'] for r in maps]+[r['strName'] for r in maps if r['strName']]
    map_re=re.compile('|'.join(re.escape(s) for s in sorted(set(mapnames),key=len,reverse=True)),re.I)
    id_re=re.compile(r'(?<![\d.])(?:'+'|'.join(str(r['ID']) for r in maps)+r')(?![\d.])')
    hitcounts=collections.Counter();filehit=collections.Counter();text_inventory=[]
    with (out/'text_matches.jsonl').open('x',encoding='utf-8',newline='\n') as f:
        for path,text,enc,escaped,rid in texts:
            lines=text.splitlines();hits=0
            for i,line in enumerate(lines):
                terms=sorted({m.group(0).lower() for m in keywords.finditer(line)})
                matches=sorted({m.group(0) for m in map_re.finditer(line)})
                mids=sorted({m.group(0) for m in id_re.finditer(line)},key=int)
                if not (terms or matches or mids):continue
                f.write(json.dumps(dict(file=path,record_id=rid,source_names=sorted(names[rid]) if rid is not None else [],source_encoding=enc,line=i+1,keywords=terms,map_names=matches,map_number_candidates=mids,context_before=lines[max(0,i-1):i],text=line,context_after=lines[i+1:i+2]),ensure_ascii=False)+'\n')
                hits+=1;hitcounts.update(terms)
            if hits:filehit[path]=hits
            text_inventory.append(dict(file=path,record_id=rid,encoding=enc,escaped_invalid_bytes=escaped,lines=len(lines),matching_lines=hits))
    csvout(out/'searched_text_files.csv',text_inventory,list(text_inventory[0]))
    objects=[];splines=[];effects=[];scenes=[]
    for rid,root,raw in xmls:
        if root.tag!='oe_scene':continue
        ns=sorted(names[rid]);scene=next((n for n in ns if n.lower().endswith('.osm')),ns[0] if ns else f'record_{rid}')
        smaps=scene_map.get(scene,[])
        for group in ('entities','helpers'):
            parent=root.find(group)
            if parent is None:continue
            for i,node in enumerate(parent):
                position=vec(node.find('position'));q=vec(node.find('rotation'),('x','y','z','w'),(0,0,0,1));scale=vec(node.find('scale'),default=(1,1,1));props=[dict(v.attrib) for v in node.findall('properties/property')]
                category=classify_entity(node.get('name',''),node.get('filename',''))
                explicit_ids={k:v for d in [dict(node.attrib),*props] for k,v in d.items() if re.search(r'^(?:id|npcid|basenpcid|templateid|sceneobjid|camp|camptype)$',k,re.I)}
                objects.append(dict(scene=scene,map_ids=[r['map_id'] for r in smaps],record_id=rid,scene_sha256=sha(raw),xml_path=f'{group}/{node.tag}[{i+1}]',node_type=node.tag,name=node.get('name'),filename=node.get('filename'),position=position,quaternion_xyzw=q,yaw_about_y_rad=math.atan2(2*(q[3]*q[1]+q[0]*q[2]),1-2*(q[1]**2+q[2]**2)),scale=scale,properties=props,explicit_ids=explicit_ids,base_npc_id=None,landmark_category_inferred=category,placement_evidence='original_static_scene_transform',dynamic_npc_binding_proven=False))
        for i,node in enumerate(root.findall('shapes/shape')):
            p=vec(node.find('position'));q=vec(node.find('rotation'),('x','y','z','w'),(0,0,0,1));s=vec(node.find('scale'),default=(1,1,1));local=[vec(pt) for pt in node.findall('.//point')]
            world=[]
            for pt in local:
                r=quat_rotate_vec(tuple(q),tuple(pt[j]*s[j] for j in range(3)));world.append([p[j]+r[j] for j in range(3)])
            splines.append(dict(scene=scene,map_ids=[r['map_id'] for r in smaps],record_id=rid,xml_path=f'shapes/shape[{i+1}]',name=node.get('name'),attributes=dict(node.attrib),origin=p,rotation=q,scale=s,local_points=local,world_points=world))
        for i,node in enumerate(root.findall('Effects/*')):effects.append(dict(scene=scene,record_id=rid,xml_path=f'Effects/{node.tag}[{i+1}]',name=node.get('name'),position=vec(node.find('position')),attributes=dict(node.attrib)))
        scenes.append(dict(scene=scene,record_id=rid,maps=smaps,entities=len(root.findall('entities/entity')),helpers=len(root.findall('helpers/*')),shapes=len(root.findall('shapes/shape')),effects=len(root.findall('Effects/*'))))
    dump(out/'all_scene_objects.json',objects)
    csvout(out/'all_scene_objects.csv',objects,list(objects[0]))
    landmarks=[r for r in objects if r['landmark_category_inferred']]
    csvout(out/'building_landmark_coordinates.csv',landmarks,list(objects[0]))
    dump(out/'all_scene_splines.json',splines);dump(out/'all_scene_effects.json',effects)
    dump(out/'scene_inventory.json',scenes)
    table_candidates=[dict(record_id=t['record_id'],code=t['root_attributes'].get('code'),fields=[f['code'] for f in t['fields']],rows=len(t['rows'])) for t in tables if any(re.search('pos|coord|spawn|born|map|scene|npc|build|camp',f['code'],re.I) for f in t['fields'])]
    dump(out/'placement_table_candidates.json',table_candidates)
    dump(out/'parse_errors.json',errors)
    summary=dict(source_files=len(originals),source_bytes=sum(x['bytes'] for x in originals),directories=sum(p.is_dir() for p in args.client.rglob('*')),archive_records=len(records),archive_crc_checks_passed=len(records),archive_decoded_length_checks_passed=len(records),archive_logical_bytes=sum(r['logical_bytes'] for r in records),archive_compressed_records=sum(r['compressed'] for r in records),archive_unnamed_records=sum(not r['names'] for r in records),tables=len(tables),text_documents=len(texts),text_matching_files=len(filehit),text_matching_lines=sum(filehit.values()),keyword_counts=dict(hitcounts),xml_documents=len(xmls),parse_errors=errors,game_map_rows=len(maps),scenes=len(scenes),scene_objects=len(objects),building_landmark_candidates=len(landmarks),scene_shapes=len(splines),scene_effects=len(effects),scene_helper_count=sum(r['helpers'] for r in scenes),explicit_object_id_count=sum(bool(o['explicit_ids']) for o in objects),missing_map_scenes=[r for r in maps if not any(s['scene']==r['strFileName'] for s in scenes)],limitations=['Numeric map-id search produces candidates and may also match unrelated literals.','Landmark name classification does not establish NPC type, camp, count, spawn pivot or yaw.','Static scene geometry is loaded by the native client; sending duplicate NPCs at those positions may duplicate scenery.','No original dynamic NPC placement is proven by a name or by symmetric coordinates.','Unknown binary payloads remain available in extracted_records with signatures; successful decompression does not imply their semantics are understood.'])
    dump(out/'summary.json',summary);a.close();print(json.dumps(summary,ensure_ascii=True),flush=True)
if __name__=='__main__':main()
