"""Write the reviewable Chinese report from retained native map evidence."""
from pathlib import Path
import csv,hashlib,json,sys
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from server.myhero_ground import BattleGround
P=ROOT/'artifacts/reports/myhero_native_map_bundle_20261202'
def load(name):return json.loads((P/name).read_text(encoding='utf-8'))
def link(label,name):return f'[{label}]({(P/name).as_posix()})'
def main():
    s=load('summary.json');v=load('verification.json');ss=load('second_stage_summary.json');maps=load('per_map_evidence.json')
    objects=load('all_scene_objects_with_scope.json');scenes=load('scene_inventory.json');records=load('archive_records.json');bindings=load('coordinate_scope_and_template_bindings.json')
    catalog=dict(schema_version=1,kind='original_native_scene_coordinate_catalog',coordinate_system='Ogre world XYZ, Y up; sub-scenes have local XYZ',dynamic_original_npc_layout_available=False,maps={},scenes={},npc_template_points={})
    for m in maps:catalog['maps'][str(m['map_id'])]=dict(name=m['name'],scene=m['scene'],scene_found=m['scene_found'],original_dynamic_npc_instances=None)
    for scene in scenes:
        if not scene['maps'] and scene['scene'] not in ('square.osm','renwuxuanze.osm'):continue
        catalog['scenes'][scene['scene']]=dict(record_id=scene['record_id'],scene_sha256=records[scene['record_id']]['sha256'],source_archive_sha256='9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e',original_transform_crosscheck='original_coordinate_crosscheck.json',objects=[{k:o[k] for k in ('name','filename','node_type','xml_path','position','quaternion_xyzw','scale','properties')} for o in objects if o['record_id']==scene['record_id']])
    for b in bindings:
        if not b['point_type']:continue
        for nid in b['npc_templates_using_scene']:catalog['npc_template_points'].setdefault(str(nid),[]).append({k:b[k] for k in ('scene','record_id','xml_path','name','point_type','x','y','z','quaternion')})
    (P/'native_map_coordinate_catalog.v1.json').write_text(json.dumps(catalog,ensure_ascii=False,indent=2),encoding='utf-8')

    world=json.loads((ROOT/'artifacts/runtime/myhero_battle_world_layout.v1.json').read_text(encoding='utf-8'))
    g=BattleGround.load(ROOT/'artifacts/runtime/myhero_battle_map1_collision.json',map_id=1,actor_height_offset=0)
    support=[]
    for o in world['objects']:
        x,y,z=o['position'];floor=g.height_at(x,z,y,vertical_window=.05)
        support.append(dict(instance_id=o['instance_id'],base_id=o['base_npc_id'],position=o['position'],collision_floor=floor,within_5cm=floor is not None and abs(floor-y)<=.05))
    (P/'current_layout_terrain_support.json').write_text(json.dumps(support,indent=2),encoding='utf-8')
    manifest=load('source_manifest.json');changed=[]
    for row in manifest['files']:
        if hashlib.sha256((Path(manifest['client'])/row['path']).read_bytes()).hexdigest()!=row['sha256']:changed.append(row['path'])
    (P/'original_files_postcheck.json').write_text(json.dumps(dict(checked=len(manifest['files']),unchanged=not changed,changed_files=changed),indent=2),encoding='utf-8')
    names={r['record_id']:r['names'] for r in load('archive_records.json')}
    with (P/'searched_text_files.csv').open(encoding='utf-8-sig',newline='') as f:rows=list(csv.DictReader(f))
    with (P/'matching_files_index.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['file','verified_archive_names','encoding','matching_lines'])
        for r in rows:
            if int(r['matching_lines']):w.writerow([r['file'],';'.join(names.get(int(r['record_id']),[])) if r['record_id'] else '',r['encoding'],r['matching_lines']])
    lines=['# 客户端原生地图与建筑坐标审计（2026-12-02）','',
    '第四波修复已重载：网关由 PID 1776 切换为 8424，7002/7003 心跳回显通过；HTTP PID 13016 保留，存档原有 16 张表逐表内容不变。'+f"[部署证据]({(ROOT/'artifacts/reports/myhero_native_parity_wave4_deployment_20261202.json').as_posix()})。",'',
    '**已完成客户端盘点、解包、检索、原始坐标导出和原生指令核验。静态地图建筑已整理为坐标配置；职业工厂、树矿等动态 NPC 的原服逐地图布点尚未恢复，因此不能称为全地图动态建筑部署完成。** 当前客户端已经原生加载 OSM 静态建筑；本轮未按猜测重复生成 NPC。','',
    '## 1. 目录、扩展名与大小','',
    f"客户端共 {s['source_files']} 个文件、{s['directories']} 个子目录、{s['source_bytes']:,} 字节。完整副本在 source_client_copy/，每份文件记录原件/副本哈希。结束时再次检查 {len(manifest['files'])} 份原件：{'全部未变' if not changed else '存在外部变化，见 postcheck'}。",'',
    '| 扩展名 | 数量 | 总字节数 |','|---|---:|---:|']
    with (P/'extension_stats.csv').open(encoding='utf-8-sig',newline='') as f:
        for r in csv.DictReader(f):lines.append(f"| `{r['extension']}` | {r['count']} | {int(r['bytes']):,} |")
    lines+=['',link('完整目录树','directory_tree.txt')+' · '+link('文件大小/魔数/哈希','client_files.csv')+' · '+link('扩展名统计 CSV','extension_stats.csv')+' · '+link('原件最终检查','original_files_postcheck.json'),'',
    '优先配置/打包资源是 Resource.data、Data.index.txt、resource/OgreCore.dat、resources.cfg、config.ini，以及 .skill/.effect/.material。JSON、日志与恢复记录已列出，但不当成原服地图配置。','',
    '## 2. 全文检索及上下文','',
    f"主检索覆盖 {s['text_documents']} 份散文件/解包文本视图，命中 {s['text_matching_files']} 份文件、{s['text_matching_lines']:,} 行。额外检索了嵌套 ZIP 的 22 份文本（216 行命中），并导出 OLE Catalog 的 53 个文件名。用户没有填写特定地图，故检索 GameMap 的全部 29 个 ID、名字、OSM 名称，以及 spawn、point、entity、npc、build、obj、born、res、camp、scene、config。每行保留前后各一行上下文与原始编码；spawn 在主检索中为 0。数字 ID 和 res 等短词可能匹配无关值，不能据命中直接认定布点。",'',
    link('命中文件索引','matching_files_index.csv')+' · '+link('完整上下文（约 205 MB）','text_matches.jsonl')+' · '+link('嵌套包上下文','nested_text_matches.jsonl')+' · '+link('编码和覆盖清单','searched_text_files.csv'),'',
    '## 3. 二进制、压缩与解包依据','',
    '- Resource.data 是 PF01：尾标记 10PF，块标记 eyuq；索引和多数资源使用带 5 字节属性的 LZMA1。它不是靠扩展名判断。逻辑块尾字节需当前配套 Data.index.txt，外部恢复清单不等于原包内的数据。',
    f"- {s['archive_records']} 条记录的磁盘 payload CRC 全部与索引一致，按当前配套清单恢复后的长度全部匹配；{s['archive_compressed_records']} 条压缩，逻辑数据共 {s['archive_logical_bytes']:,} 字节。全部保存于 extracted_records/。资源名按双 CRC 文件名键匹配，仍有 {s['archive_unnamed_records']} 条未命名。",
    '- 记录 2899 为 XOR 0xf1 包裹的 ZIP，共 37 个文件，以 Ogre 着色器、字体、覆盖层为主。直接解码后 EOCD 两字段不合法；原解码件保留，仅在派生 ZIP 中按实际中央目录边界/文件尾重建偏移及注释长度，37 个成员 CRC 全部通过。损坏原因未定，未声称恢复了坏尾部原字节。',
    '- 记录 3852 是 1,676 项带键值/偏移/大小的图片集合：1,393 DDS、146 PNG、118 TGA、19 JPEG；已分离全部项目，并读取图像尺寸。',
    '- 记录 1793 为 OLE，通过 FAT/mini-FAT 完整遍历得到 54 个流（53 个 JPEG 缩略图与 Catalog），不是坐标数据库。其余记录为 mesh/skeleton、音频、Lua、TBLX、XML、效果、PE 等。17 份 XML/片段严格解析报错，保留错误和原文；全部 168 个 oe_scene 的坐标导出不受影响。','',
    link('全部归档记录','archive_records.json')+' · '+link('ZIP 修复依据','nested_zip_metadata_repair.json')+' · '+link('嵌套成员','nested_archive_members.json')+' · '+link('图片集合','indexed_image_archives.json')+' · '+link('OLE 流','ole_streams.json')+' · '+link('XML 错误','parse_errors.json'),'',
    '另复制检查了工程内旧版 5,787 条记录包和新浪 6,426 条记录包。旧包仅有 7 个当前包没有的键，内容是图片、音频和 UI/Lua 文档，未补出地图布点。没有配套尾字节清单的原包只作可恢复前缀分析，未部署不完整文件。'+link('原包对照边界','alternate_source_summary.json'),'',
    '## 4. 类型、ID、位置、朝向与坐标系','',
    '- 共 168 个 oe_scene，11,061 个 entity/helper 变换、183 条 shape、164 个特效点。GameMap 共 29 行，引用 19 个不同主场景，实存 18 个、覆盖 28 行；map904 的 miwusenlinceshi.osm 缺失。另有广场、选角与建筑/武器子场景。',
    '- 主场景静态对象去重为 9,117 个，按 MapID 展开为 15,180 行。基于名称分类的建筑地标为主场景去重 299 个，展开为 581 行；类别是名称推断，不证明动态 NPC 类型。',
    '- 全部 11,061 个位置与四元数逐项对回原始新浪包前缀，一致；60 张 TBLX 的数据区和字符串区也一致。当前恢复包 XML 尾部有闭合/填充修复，本轮独立核对了原档坐标，未只信旧报告。',
    '- 原生坐标为 XYZ，Y 向上。主场景 entity 的变换在地图世界坐标中；子场景的 helper/mesh 在父对象局部坐标中。shape 控制点按缩放→四元数旋转→原点平移还原。父建筑世界布点未定时，不能把局部点当地图建筑坐标。',
    '- NpcBase.OSMfile 可严格关联模板与子场景。XML Type/ID 原值保留，SceneObj 同值查询仅作候选；不同子系统不一定共用 ID 命名空间。无依据的原服实例 ID/template ID 保持 null。',
    '- 全部 10 类职业建筑的 11 个 Produce 点（投弹手含两个），以及 Place/Boom/Center/AddPoint 点已导出。主地图里没有 NPC/BornPoint 节点；这些局部点不能替代原服逐图布点。',
    '- 原生 S2C 04/05 是 34 B，读取实例 ID、NpcBase ID、阵营与 X/Z，Y 与完整四元数不在此帧中。地面和模型变换由客户端其他逻辑处理。mesh 原点/AABB 中心也不等同于 NPC 建造点。','',
    link('原生场景坐标配置 JSON','native_map_coordinate_catalog.v1.json')+' · '+link('所有地图对象 X/Y/Z 和旋转 CSV','map_world_coordinates.csv')+' · '+link('地图建筑候选 CSV','map_building_coordinates.csv')+' · '+link('模板局部点 CSV','native_template_local_coordinates.csv')+' · '+link('职业出产点','native_building_produce_points.json')+' · '+link('原档逐项核对','original_coordinate_crosscheck.json'),'',
    '| MapID | 名称 | 原始场景 | 静态对象 | 建筑候选 | 原服动态布点 |','|---|---|---|---:|---:|---|']
    for m in sorted(maps,key=lambda r:r['map_id']):lines.append(f"| {m['map_id']} | {m['name']} | `{m['scene']}` | {m['static_entities']} | {m['building_landmarks']} | {'未找到' if m['scene_found'] else '场景缺失'} |")
    lines+=['','## 5. 原生核验与实际配置状态','',
    '- DLL 的 48 处 NPC 指令、6 处字符串、虚表和跳转表核对全部通过。另从 Ghidra 工程副本以 readOnly/noanalysis 导出加载、创建、挂接函数，输出包含程序 SHA256。均属静态证据，本轮未启动新客户端或声称进行了实机视觉验收。',
    '- 新增 9 处字节锚点纠正旧分析：04/05 +0x12 → stNpcData+0x6c 经虚表 +0x7c 进入与 Character 移动速度共用的 setter。旧工具 encode_npc_rotation 的名称不能当朝向证据，不能把 yaw 填入该字段。没有据猜测修改协议。',
    f"- 现有 39 个动态对象（19 职业建筑、4 哨塔、8 矿、8 树）的原生帧 ID/类型/阵营/XZ 回读全部通过；其中 {sum(r['within_5cm'] for r in support)}/39 个存储 Y 在现用碰撞地面 5 cm 内。这只证明现有本地布局的帧和地面支持，不证明它是原服布点。",
    '- 本轮未将现有 39 个点复制到其他地图，也未按镜像/地标名猜原始资源位置。静态建筑继续由原生 OSM 加载。若要完全恢复原服动态布局，仍缺原服务端地图摆放文件或原服初始化 NPC 抓包。此缺口尚未解决。','',
    link('原生 NPC 验证','native_scene_npc_protocol.json')+' · '+link('字段纠正证据','native_scalar_field_correction.json')+' · '+link('原生函数反编译','native_npc_init_and_weapon.c')+' · '+link('39 个原生帧','current_native_spawn_frames.json')+' · '+link('地面支持检查','current_layout_terrain_support.json')+' · '+link('验证汇总','verification.json'),'',
    '## 复现与保留','',
    '使用新 bundle 目录，先复制整个客户端为 source_client_copy，再执行 tools/audit_myhero_native_map_bundle.py --output <bundle>、tools/finish_myhero_native_map_bundle.py --bundle <bundle>。原档对照还需按 alternate_source_summary 复制对应原包至 alternate_sources，运行 recover_myhero_scene_npc_protocol.py 生成 native_scene_npc_protocol.json，最后执行 verify_myhero_native_map_evidence.py --bundle <bundle>。所有工具只读客户端输入。','',
    '原件、副本、解包件、EOCD 修复派生件分别保留。本轮没有改生产代码或动态布局，因此没有另报一轮 1063 项回归；已重载的第四波沿用现成 1063/1063 回归，本轮新增验证是原档/坐标/原生字节/帧检查。']
    (P/'MAP_NATIVE_AUDIT.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
    print(json.dumps(dict(report=str(P/'MAP_NATIVE_AUDIT.md'),unchanged=not changed,terrain_supported=sum(r['within_5cm'] for r in support))))
if __name__=='__main__':main()
