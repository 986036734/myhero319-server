"""Decode local MyHero UI textures and render recovered MyGUI RoomList layout.

This is an offline asset preview, never a screenshot of a running client.
Source Resource.data is read-only; output must be a new directory.
"""
from __future__ import annotations

import argparse
import io
import json
import re
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.extract_myhero_resources import parse_archive_index, read_and_inspect_record
from tools.repack_myhero_resources import prepare_logical_payload, read_disk_payload


def extract(source: Path, output: Path) -> None:
    output.mkdir(exist_ok=False)
    tiles = []
    inventory = []
    with source.open('rb') as fh:
        info, records, _ = parse_archive_index(fh, source)
        for rec in records:
            inspection, decoded, disk = read_and_inspect_record(fh, rec, info.index_offset)
            if inspection.detected_type != 'tga':
                continue
            prefix = decoded if decoded is not None else disk
            try:
                # Missing footer bytes do not affect decoded pixels; refuse partial raster data.
                texture = Image.open(io.BytesIO(prefix))
                texture.load()
                texture = texture.convert('RGBA')
            except Exception as error:
                inventory.append({'record': rec.record_id, 'error': str(error)})
                continue
            path = output / f'texture_{rec.record_id:05d}.png'
            texture.save(path)
            inventory.append({'record': rec.record_id, 'key': f'{rec.c0_key_hi:08x}{rec.c1_key_lo:08x}',
                              'width': texture.width, 'height': texture.height, 'path': path.name})
            tile = Image.new('RGB', (170, 192), '#c6c6cc')
            preview = texture.copy()
            preview.thumbnail((166, 166))
            tile.paste(preview, ((170-preview.width)//2, 0), preview)
            ImageDraw.Draw(tile).text((4, 172), f'{rec.record_id} ({texture.width}x{texture.height})', fill='black')
            tiles.append(tile)
        for record_id, filename in [(4774, 'RoomList.layout.xml'), (701, 'MyGUI.skins.xml')]:
            rec = records[record_id]
            disk = read_disk_payload(fh, rec, info.index_offset)
            logical = prepare_logical_payload(rec, disk)
            (output / filename).write_bytes(logical.data)
    for page in range(0, len(tiles), 40):
        group = tiles[page:page+40]
        sheet = Image.new('RGB', (850, ((len(group)+4)//5)*192), 'white')
        for i, tile in enumerate(group):
            sheet.paste(tile, ((i%5)*170, (i//5)*192))
        sheet.save(output / f'texture_contact_{page//40+1}.png')
    (output / 'inventory.json').write_text(json.dumps(inventory, indent=2), encoding='utf-8')
    print(json.dumps({'textures':len(tiles), 'output':str(output)}, indent=2))


def render(directory: Path) -> Path:
    """Render actual normal-state texture slices at the recovered layout coordinates."""
    skins = {s.get('name'): s for s in ET.fromstring((directory/'MyGUI.skins.xml').read_bytes()).findall('Resource')}
    layout = ET.fromstring((directory/'RoomList.layout.xml').read_bytes())
    root = next(w for w in layout.iter('Widget') if w.get('name') == 'RoomList')
    mapping = {'New_RoomList.tga':4625, 'New_RoomListBtn.tga':6029, 'New_caozuobtn.tga':2671}
    inventory = {x['record']:x for x in json.loads((directory/'inventory.json').read_text(encoding='utf-8')) if 'key' in x}
    for name, record in mapping.items():
        raw=name.encode('ascii')
        key=f'{zlib.crc32(raw.lower()):08x}{zlib.crc32(raw.upper()):08x}'
        if inventory[record]['key'] != key:
            raise ValueError(f'Texture name/key mismatch: {name} record {record}')
    textures = {name:Image.open(directory/f'texture_{record:05d}.png').convert('RGBA') for name,record in mapping.items()}
    canvas = Image.new('RGBA', (955,485), '#30323a')
    font = ImageFont.truetype('C:/Windows/Fonts/msyh.ttc', 12)
    def ints(value): return tuple(int(v) for v in value.split())
    def paint(widget, parent_x=0, parent_y=0):
        props = {p.get('key'):p.get('value') for p in widget.findall('Property')}
        if props.get('Visible','true').lower() == 'false': return
        wx,wy,width,height = ints(widget.get('position','0 0 0 0'))
        if widget is root: wx=wy=0
        x,y=parent_x+wx,parent_y+wy
        if x>=955 or y>=485 or x+width<=0 or y+height<=0: return
        skin = skins.get(widget.get('skin'))
        if skin is not None and skin.get('texture') in textures:
            texture = textures[skin.get('texture')]
            sw,sh = ints(skin.get('size','0 0'))
            for basis in skin.findall('BasisSkin'):
                states = basis.findall('State')
                state = next((s for s in states if s.get('name')=='normal'), None)
                if state is None or 'offset' not in state.attrib or basis.get('type')=='SimpleText': continue
                bx,by,bw,bh = ints(basis.get('offset','0 0 0 0'))
                align = basis.get('align','')
                stretch_x = 'HStretch' in align or re.search(r'\bStretch\b',align)
                stretch_y = 'VStretch' in align or re.search(r'\bStretch\b',align)
                if stretch_x: bw+=width-sw
                elif 'Right' in align: bx+=width-sw
                elif 'HCenter' in align: bx+=(width-sw)//2
                if stretch_y: bh+=height-sh
                elif 'Bottom' in align: by+=height-sh
                elif 'VCenter' in align: by+=(height-sh)//2
                tx,ty,tw,th = ints(state.get('offset'))
                if min(bw,bh,tw,th)<=0: continue
                patch = texture.crop((tx,ty,tx+tw,ty+th)).resize((bw,bh))
                canvas.alpha_composite(patch,(x+bx,y+by))
        caption=props.get('Caption','')
        if caption and not caption.startswith('#{'):
            caption=re.sub(r'#[0-9A-Fa-f]{6}','',caption)
            draw=ImageDraw.Draw(canvas)
            color=props.get('TextColour','0.18 0.14 0.08').split()
            color=tuple(max(0,min(255,int(float(v)*255))) for v in color[:3])
            text_width=draw.textlength(caption,font=font)
            tx=x+max(0,(width-text_width)/2) if 'Center' in props.get('TextAlign','') else x+2
            draw.text((tx,y+max(0,(height-16)/2)),caption,font=font,fill=color)
        for child in widget.findall('Widget'): paint(child,x,y)
    paint(root)
    result=Image.new('RGB',(955,555),'#20232b')
    result.paste(canvas,(0,35),canvas)
    draw=ImageDraw.Draw(result)
    draw.text((12,8),'本地 Resource.data 提取：RoomList 大厅静态布局预览',font=font,fill='white')
    draw.text((12,529),'原始布局与纹理组合；角色、场景、语言占位及实时房间数据尚未渲染。',font=font,fill='#ddd')
    path=directory/'RoomList_static_preview.png'
    if path.exists(): raise FileExistsError(path)
    result.save(path)
    (directory/'preview_provenance.json').write_text(json.dumps({'kind':'offline_asset_layout_preview','layout_record':4774,'skin_record':701,'texture_records':mapping,'live_game_screenshot':False,'missing':['3D scene and character','runtime language substitutions','dynamic room and player data']},indent=2),encoding='utf-8')
    print(path)
    return path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--render-existing', action='store_true')
    args = parser.parse_args()
    if args.render_existing: render(args.output)
    else:
        if args.source is None: parser.error('--source is required for extraction')
        extract(args.source, args.output)
