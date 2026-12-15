"""Offline preview of the shipped MyHero square.osm geometry and base textures.

Reads the original archive; never loads EngineCore or changes the client. This is
an asset reconstruction, not a running-game screenshot. Missing mesh bytes,
unsupported material effects and omitted scene elements remain in the report.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.extract_myhero_resources import parse_archive_index, read_and_inspect_record
from tools.repack_myhero_resources import prepare_logical_payload, read_disk_payload


def key(name):
    name=name.encode('utf-8')
    return zlib.crc32(name.lower()),zlib.crc32(name.upper())


def chunks(data,start,end):
    """Yield only byte-backed chunks; preserve a truncated final chunk's boundary."""
    while start+6<=min(end,len(data)):
        tag,size=struct.unpack_from('<HI',data,start)
        if size<6: raise ValueError(f'invalid chunk size at {start}')
        yield tag,start+6,min(start+size,end,len(data))
        start+=size


def geometry(data,start,end):
    count=struct.unpack_from('<I',data,start)[0]
    elements=[];buffers={}
    for tag,a,b in chunks(data,start+4,end):
        if tag==0x5100:
            for etag,ea,eb in chunks(data,a,b):
                if etag==0x5110 and eb-ea>=10: elements.append(struct.unpack_from('<5H',data,ea))
        elif tag==0x5200 and b-a>=4:
            binding,stride=struct.unpack_from('<HH',data,a)
            for btag,ba,bb in chunks(data,a+4,b):
                if btag==0x5210: buffers[binding]=(stride,data[ba:bb])
    result={'declared_vertices':count}
    for binding,typ,semantic,offset,index in elements:
        if binding not in buffers or typ not in (0,1,2,3):continue
        stride,raw=buffers[binding];width=typ+1
        usable=min(count,len(raw)//stride)
        if not usable or offset+width*4>stride:continue
        values=np.ndarray((usable,width),dtype='<f4',buffer=raw,strides=(stride,4),offset=offset).copy()
        if semantic==1 and width>=3:result['position']=values[:,:3]
        elif semantic==7 and index==0 and width>=2:result['uv']=values[:,:2]
    return result


def mesh(data):
    if data[:2]!=b'\x00\x10':raise ValueError('not an Ogre serialized mesh')
    version_end=data.index(b'\n',2)+1
    shared=None;submeshes=[]
    for tag,a,b in chunks(data,version_end,len(data)):
        if tag!=0x3000:continue
        for mtag,ma,mb in chunks(data,a+1,b):
            if mtag==0x5000:shared=geometry(data,ma,mb)
            elif mtag==0x4000:
                end_name=data.index(b'\n',ma,mb)
                material=data[ma:end_name].decode('utf-8','replace')
                pos=end_name+1
                use_shared=data[pos]!=0;num=struct.unpack_from('<I',data,pos+1)[0]
                wide=data[pos+5]!=0;size=4 if wide else 2;pos+=6
                actual=min(num,(mb-pos)//size)
                if actual<num:continue
                indices=np.frombuffer(data,dtype='<u4' if wide else '<u2',count=num,offset=pos).astype(np.int32)
                pos+=num*size;geom=None;operation=4
                for stag,sa,sb in chunks(data,pos,mb):
                    if stag==0x5000:geom=geometry(data,sa,sb)
                    elif stag==0x4010 and sb-sa>=2:operation=struct.unpack_from('<H',data,sa)[0]
                submeshes.append({'material':material,'shared':use_shared,'geometry':geom,'indices':indices,'operation':operation})
    for sub in submeshes:
        if sub['shared']:sub['geometry']=shared
    return submeshes


def parse_materials(data):
    result={}
    for match in re.finditer(rb'(?m)^\s*material\s+(\S+)(?:\s*:\s*\S+)?\s*\{',data):
        start=match.end();level=1;pos=start
        while pos<len(data) and level:
            if data[pos]==123:level+=1
            elif data[pos]==125:level-=1
            pos+=1
        body=data[start:pos]
        textures=re.findall(rb'(?m)^\s*texture\s+(?:"([^"]+)"|([^\s{}]+))',body)
        texture=next(((a or b).decode('utf-8','replace') for a,b in textures),None)
        result[match.group(1).decode('utf-8','replace')]={'texture':texture,'alpha_reject':b'alpha_rejection' in body,'blend':b'scene_blend alpha_blend' in body}
    return result


def vector(element,default):
    if element is None:return np.array(default,dtype=np.float64)
    return np.array([float(element.get(k,default[i])) for i,k in enumerate('xyz')])


def rotation(element):
    if element is None:return np.eye(3)
    x,y,z,w=[float(element.get(k,0 if k!='w' else 1)) for k in 'xyzw']
    norm=math.sqrt(x*x+y*y+z*z+w*w);x/=norm;y/=norm;z/=norm;w/=norm
    return np.array([[1-2*(y*y+z*z),2*(x*y-z*w),2*(x*z+y*w)],
                     [2*(x*y+z*w),1-2*(x*x+z*z),2*(y*z-x*w)],
                     [2*(x*z-y*w),2*(y*z+x*w),1-2*(x*x+y*y)]])


def rasterize(color,depth,screen,dist,uv,faces,texture,material):
    height,width=depth.shape;triangles=0
    for ids in faces:
        xyz=screen[ids];z=dist[ids]
        if np.any(z<=0.1) or not np.all(np.isfinite(xyz)):continue
        lo=np.maximum(np.floor(xyz.min(axis=0)).astype(int),(0,0))
        hi=np.minimum(np.ceil(xyz.max(axis=0)).astype(int),(width-1,height-1))
        x0,y0=lo;x1,y1=hi
        if x0>x1 or y0>y1:continue
        p0,p1,p2=xyz;den=(p1[1]-p2[1])*(p0[0]-p2[0])+(p2[0]-p1[0])*(p0[1]-p2[1])
        if abs(den)<1e-8:continue
        xx,yy=np.meshgrid(np.arange(x0,x1+1)+0.5,np.arange(y0,y1+1)+0.5)
        a=((p1[1]-p2[1])*(xx-p2[0])+(p2[0]-p1[0])*(yy-p2[1]))/den
        b=((p2[1]-p0[1])*(xx-p2[0])+(p0[0]-p2[0])*(yy-p2[1]))/den
        c=1-a-b;inv=a/z[0]+b/z[1]+c/z[2]
        inside=(a>=-1e-7)&(b>=-1e-7)&(c>=-1e-7)&(inv>0)
        zd=np.divide(1,inv,out=np.full_like(inv,np.inf),where=inv>0)
        region=depth[y0:y1+1,x0:x1+1];inside&=zd<region
        if not np.any(inside):continue
        if texture is not None and uv is not None:
            tuv=uv[ids]/z[:,None]
            u=(a*tuv[0,0]+b*tuv[1,0]+c*tuv[2,0])/inv
            v=(a*tuv[0,1]+b*tuv[1,1]+c*tuv[2,1])/inv
            th,tw=texture.shape[:2]
            tx=(np.floor(u*tw).astype(int)%tw);ty=(np.floor(v*th).astype(int)%th)
            pixels=texture[ty,tx]
        else:
            pixels=np.empty((*a.shape,4),dtype=np.uint8);pixels[:]=(170,165,155,255)
        if material.get('alpha_reject'):inside&=pixels[:,:,3]>=100
        elif material.get('blend'):inside&=pixels[:,:,3]>=30
        else:inside&=pixels[:,:,3]>5
        if not np.any(inside):continue
        dest=color[y0:y1+1,x0:x1+1]
        if material.get('blend'):
            alpha=pixels[:,:,3:4].astype(float)/255
            merged=pixels[:,:,:3]*alpha+dest*(1-alpha)
            dest[inside]=merged[inside].astype(np.uint8)
        else:dest[inside]=pixels[inside,:3]
        region[inside]=zd[inside];triangles+=1
    return triangles


def main_toolbar(layout,skins,texture_loader):
    """Normal-state sprites from MainOption.layout, with original local positions."""
    canvas=Image.new('RGBA',(690,100))
    root=layout.find('Widget')
    loaded={};used=[]
    def paint(widget,px=0,py=0):
        props={p.get('key'):p.get('value') for p in widget.findall('Property')}
        if props.get('Visible','true').lower()=='false':return
        x,y,w,h=[int(v) for v in widget.get('position','0 0 0 0').split()]
        if widget is root:x=y=0
        x+=px;y+=py
        skin=skins.get(widget.get('skin'))
        if skin is not None and skin.get('texture'):
            name=skin.get('texture')
            if name not in loaded:
                try:loaded[name]=texture_loader(name)
                except Exception:loaded[name]=None
            texture=loaded[name]
            if texture is not None:
                if name not in used:used.append(name)
                sw,sh=[int(v) for v in skin.get('size','0 0').split()]
                for basis in skin.findall('BasisSkin'):
                    state=next((s for s in basis.findall('State') if s.get('name')=='normal' and 'offset' in s.attrib),None)
                    if state is None or basis.get('type')=='SimpleText':continue
                    bx,by,bw,bh=[int(v) for v in basis.get('offset','0 0 0 0').split()];align=basis.get('align','')
                    if 'HStretch' in align or re.search(r'\bStretch\b',align):bw+=w-sw
                    elif 'Right' in align:bx+=w-sw
                    if 'VStretch' in align or re.search(r'\bStretch\b',align):bh+=h-sh
                    elif 'Bottom' in align:by+=h-sh
                    tx,ty,tw,th=[int(v) for v in state.get('offset').split()]
                    if min(bw,bh,tw,th)>0:
                        piece=texture.crop((tx,ty,tx+tw,ty+th)).resize((bw,bh))
                        canvas.alpha_composite(piece,(x+bx,y+by))
        for child in widget.findall('Widget'):paint(child,x,y)
    paint(root)
    return canvas,used


def run(source,output,width,height):
    output.mkdir(exist_ok=False)
    report={'source':str(source),'kind':'offline_scene_asset_preview','live_game_screenshot':False,'omitted':['animated effects','shadows and engine lighting','characters and NPC runtime state','live UI data'],'unsupported_materials':[],'missing_uv_meshes':[],'mesh_coverage':{},'missing_textures':[],'texture_tail_padding':[],'errors':[]}
    with source.open('rb') as fh:
        info,records,_=parse_archive_index(fh,source);index={(r.c0_key_hi,r.c1_key_lo):r for r in records};cache={}
        def get(name):
            if name not in cache:
                rec=index.get(key(name))
                if rec is None:raise KeyError(name)
                inspection,decoded,disk=read_and_inspect_record(fh,rec,info.index_offset)
                cache[name]=decoded if decoded is not None else disk
            return cache[name]
        scene_record=index[key('square.osm')]
        scene_bytes=prepare_logical_payload(scene_record,read_disk_payload(fh,scene_record,info.index_offset)).data
        scene=ET.fromstring(scene_bytes);(output/'square.osm.xml').write_bytes(scene_bytes)
        report['scene_record']=scene_record.record_id;report['scene_key']=[f'{v:08x}' for v in key('square.osm')]
        materials={}
        for rec in records:
            inspection,decoded,disk=read_and_inspect_record(fh,rec,info.index_offset)
            data=decoded if decoded is not None else disk
            if b'material ' in data[:300] and b'{' in data[:1000]:materials.update(parse_materials(data))
        cameras=scene.find('cameras');camera=cameras[0]
        eye=vector(camera.find('position'),(0,100,100));target=vector(camera.find('target/position'),(0,0,0))
        camera_track=next((s for s in scene.findall('shapes/shape') if s.get('name')=='CameraTrack'),None)
        point=camera_track.find('points/point') if camera_track is not None else None
        if point is not None:
            eye=vector(point,(0,100,100))
            q=ET.Element('rotation',{k:point.get('r'+k,'1' if k=='w' else '0') for k in 'xyzw'})
            rot=rotation(q);forward=rot@np.array((0.,0.,-1.));right=rot@np.array((1.,0.,0.));up=rot@np.array((0.,1.,0.));target=eye+forward*100
        else:
            forward=target-eye;forward/=np.linalg.norm(forward);right=np.cross(forward,[0,1,0]);right/=np.linalg.norm(right);up=np.cross(right,forward)
        fov=float(camera.get('FOV','0.785398'));focal=height/(2*math.tan(fov/2))
        report['camera']={'eye':eye.tolist(),'target':target.tolist(),'fov':fov,'interpretation':'CameraTrack first point position/quaternion, scene-saved vertical FOV; engine runtime projection unverified'}
        depth=np.full((height,width),np.inf);color=np.full((height,width,3),(70,90,110),dtype=np.uint8)
        model_cache={};texture_cache={};entity_count=0;drawn=0
        entities=list(scene.find('entities'))
        for entity in entities:
            name=entity.get('filename');kind=entity.find('properties/property')
            if not name or 'collision' in name.lower() or entity.get('hidden')=='true':continue
            if name not in model_cache:
                try:model_cache[name]=mesh(get(name))
                except Exception as error:report['errors'].append(f'{name}: {error}');model_cache[name]=[]
            pos=vector(entity.find('position'),(0,0,0));scale=vector(entity.find('scale'),(1,1,1));rot=rotation(entity.find('rotation'))
            for sub in model_cache[name]:
                geo=sub['geometry']
                if not geo or 'position' not in geo:continue
                if 'uv' not in geo:
                    omitted={'mesh':name,'material':sub['material'],'reason':'texture-coordinate buffer unavailable in recovered bytes'}
                    if omitted not in report['missing_uv_meshes']:report['missing_uv_meshes'].append(omitted)
                    continue
                verts=geo['position'];indices=sub['indices'];faces=indices[:len(indices)//3*3].reshape(-1,3)
                if sub['operation']!=4:
                    report['errors'].append(f'{name}: unsupported operation {sub["operation"]}');continue
                valid=np.all(faces<len(verts),axis=1);faces=faces[valid]
                coverage={'declared_vertices':geo['declared_vertices'],'available_vertices':len(verts),'faces':len(faces),'dropped_faces':int((~valid).sum())}
                report['mesh_coverage'].setdefault(name,[])
                if coverage not in report['mesh_coverage'][name]:report['mesh_coverage'][name].append(coverage)
                world=(verts*scale)@rot.T+pos;delta=world-eye;dist=delta@forward
                screen=np.column_stack((width/2+(delta@right)*focal/np.maximum(dist,0.001),height/2-(delta@up)*focal/np.maximum(dist,0.001)))
                mat=materials.get(sub['material'],{});texname=mat.get('texture');texture=None
                if not texname and sub['material'].lower()=='effect_scene_ld_shuimian':
                    omitted={'mesh':name,'material':sub['material'],'reason':'shader/compositor water surface has no static base texture'}
                    if omitted not in report['unsupported_materials']:report['unsupported_materials'].append(omitted)
                    continue
                if texname:
                    if texname not in texture_cache:
                        try:
                            raw=get(texname)
                            try:
                                image=Image.open(io.BytesIO(raw));image.load()
                            except OSError:
                                rec=index[key(texname)];missing=rec.c3_uncompressed_size-len(raw)
                                if not raw.startswith(b'DDS ') or missing<=0:raise
                                # Same declared-size approximation as the experimental client.
                                # Keep this explicit: the final DDS block pixels are not authenticated.
                                image=Image.open(io.BytesIO(raw+b'\0'*missing));image.load()
                                report['texture_tail_padding'].append({'name':texname,'missing_bytes_zero_filled':missing})
                            texture_cache[texname]=np.asarray(image.convert('RGBA'))
                        except Exception as error:
                            texture_cache[texname]=None;report['missing_textures'].append({'name':texname,'reason':str(error),'material':sub['material']})
                    texture=texture_cache[texname]
                drawn+=rasterize(color,depth,screen,dist,geo.get('uv'),faces,texture,mat)
            entity_count+=1
            if entity_count%25==0:print(f'rendered {entity_count}/{len(entities)} entities',flush=True)
        img=Image.fromarray(color).convert('RGBA')
        toolbar_record=index[key('MainOption.layout')]
        toolbar_layout=ET.fromstring(prepare_logical_payload(toolbar_record,read_disk_payload(fh,toolbar_record,info.index_offset)).data)
        skin_record=records[701]
        skin_root=ET.fromstring(prepare_logical_payload(skin_record,read_disk_payload(fh,skin_record,info.index_offset)).data)
        skins={s.get('name'):s for s in skin_root.findall('Resource')}
        def ui_texture(name):
            image=Image.open(io.BytesIO(get(name)));image.load();return image.convert('RGBA')
        toolbar,used=main_toolbar(toolbar_layout,skins,ui_texture)
        img.alpha_composite(toolbar,(width-toolbar.width-8,height-toolbar.height-6))
        report['ui']={'layout':'MainOption.layout','record':toolbar_record.record_id,'textures':used,'placement':'bottom right; original local widget positions; live values omitted'}
        frame=Image.new('RGB',(width,height+58),'#20232b');frame.paste(img,(0,29));draw=ImageDraw.Draw(frame)
        font=ImageFont.truetype('C:/Windows/Fonts/msyh.ttc',14)
        draw.text((10,5),'本地主界面素材离线预览：square.osm + MainOption.layout（非实机画面）',font=font,fill='white')
        draw.text((10,height+33),'原始场景与按钮；角色、缺失UV模型、水面效果与运行时UI信息未恢复。',font=font,fill='white')
        frame.save(output/'Square_scene_asset_preview.png')
        report.update({'entities_rendered':entity_count,'triangles_rasterized':drawn,'materials':len(materials),'textures_loaded':sum(t is not None for t in texture_cache.values()),'pixel_coverage':float(np.isfinite(depth).mean())})
        (output/'preview_report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({k:report[k] for k in ('entities_rendered','triangles_rasterized','textures_loaded','pixel_coverage')},indent=2))


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--width',type=int,default=1280);ap.add_argument('--height',type=int,default=720)
    a=ap.parse_args();run(a.source,a.output,a.width,a.height)
