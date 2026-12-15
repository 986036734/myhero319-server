// One transient, protocol-shaped NPC probe, executed on the game's Tick thread.
// No server/save changes. It removes its own NPC after the observation window.
'use strict';
const moduleInfo = Process.getModuleByName('EngineCore.dll');
const b = moduleInfo.base;
const npcId = 0x6000ff01;
const frameHex = '04050001ff0060f82a01fb13a3c2e32822c200000000000000000000000000000000';
const hpHex = '090001ff006064000000';
const removeHex = '040601ff006000';
let stage = 0, began = 0, record = null, actor = null, samples = 0;
function bytes(hex) {
    const data = hex.match(/../g).map(s => parseInt(s, 16));
    const p = Memory.alloc(data.length); p.writeByteArray(data);
    return { p, length: data.length };
}
const spawn = bytes(frameHex), hp = bytes(hpHex), remove = bytes(removeHex);
const family04 = new NativeFunction(b.add(0x82140), 'uint8', ['pointer', 'pointer', 'uint32'], 'thiscall');
const lookupData = new NativeFunction(b.add(0x1e3720), 'pointer', ['pointer', 'uint32', 'uint32'], 'thiscall');
function snapshot() {
    const manager=b.add(0x9cabb4).readPointer();
    const r=lookupData(manager,npcId,2);
    const som=new NativeFunction(b.add(0x1ff360),'pointer',[])();
    const object=new NativeFunction(som.readPointer().add(4).readPointer(),'pointer',
        ['pointer','uint32','uint32'],'thiscall')(som,npcId,2);
    const values={kind:'npc_snapshot',record:r.toString(),object:object.toString(),
        focus:[manager.add(0x34).readFloat(),manager.add(0x38).readFloat(),manager.add(0x3c).readFloat()],
        radius:manager.add(0xc).readFloat(),extra_radius:manager.add(0x10).readFloat()};
    if(!r.isNull()) {
        record=r;
        values.record_key=[r.add(8).readU32(),r.add(0xc).readU8()];
        values.record_flags=[0xc,0x10,0x11,0x12,0x24,0x27,0x5c,0x60].map(o=>[o,r.add(o).readU8()]);
        values.position_cache=[r.add(0x50).readFloat(),r.add(0x54).readFloat(),r.add(0x58).readFloat()];
        values.wire_position=[r.add(0x64).readFloat(),r.add(0x68).readFloat()];
    }
    if(!object.isNull()){actor=object;values.position=position(object);}
    send(values);
}
function pro() { return b.add(0x9cab98).readPointer(); }
function active() { const p = pro(); return !p.isNull() && p.readPointer().sub(b).toUInt32() === 0x861ccc; }
function position(obj) {
    const out = Memory.alloc(12);
    new NativeFunction(obj.readPointer().add(0x10).readPointer(), 'void', ['pointer', 'pointer'], 'thiscall')(obj, out);
    return [out.readFloat(), out.add(4).readFloat(), out.add(8).readFloat()];
}
Interceptor.attach(b.add(0x1e4d50), {
    onEnter(args) {
        this.target = false;
        try {
            const r = args[0];
            this.target = r.add(0xc).readU8() === 2 && r.add(8).readU32() === npcId;
            if (this.target) { record = r; send({ kind: 'npc_create_begin', record: r.toString(), wire_x: r.add(0x64).readFloat(), wire_z: r.add(0x68).readFloat() }); }
        } catch (e) { send({ kind: 'create_observer_error', error: String(e) }); }
    },
    onLeave(result) {
        if (!this.target) return;
        if (result.isNull()) { send({ kind: 'npc_create_failed' }); return; }
        actor = result;
        try {
            const vt = actor.readPointer();
            send({ kind: 'npc_created', actor: actor.toString(), position: position(actor),
                vtable: vt.sub(b).toString(),
                set_position: vt.add(0x14).readPointer().sub(b).toString(),
                slot_15c: vt.add(0x15c).readPointer().sub(b).toString(),
                slot_17c: vt.add(0x17c).readPointer().sub(b).toString() });
        } catch (e) { send({ kind: 'created_observer_error', error: String(e) }); }
    }
});
Interceptor.attach(b.add(0x1e3780), {
    onLeave() {
        if (stage === 3 || !active()) return;
        try {
            if (stage === 0) {
                stage = 1; began = Date.now();
                const som=new NativeFunction(b.add(0x1ff360),'pointer',[])();
                const main=new NativeFunction(som.readPointer().add(4).readPointer(),'pointer',
                    ['pointer','uint32','uint32'],'thiscall')(som,1,1);
                if(main.isNull()) {stage=3;send({kind:'main_missing'});return;}
                const mainPosition=position(main);
                spawn.p.add(10).writeFloat(mainPosition[0]+4);
                spawn.p.add(14).writeFloat(mainPosition[2]+2);
                family04(pro(), spawn.p, spawn.length);
                const p = pro();
                new NativeFunction(p.readPointer().add(0x38).readPointer(), 'uint8',
                    ['pointer', 'pointer', 'uint32'], 'thiscall')(p, hp.p, hp.length);
                send({ kind: 'spawn_issued', id: npcId, base_id: 11000,
                    x:spawn.p.add(10).readFloat(),z:spawn.p.add(14).readFloat(),main_position:mainPosition,
                    thread: Process.getCurrentThreadId() });
                snapshot();
            }
            const age = Date.now() - began;
            if (samples < 2 && age >= (samples + 1) * 500) {
                samples++;
                snapshot();
                send({ kind: 'npc_after_tick', age_ms: age, position: actor === null ? null : position(actor),
                    record_position: record === null ? null :
                        [record.add(0x50).readFloat(), record.add(0x54).readFloat(), record.add(0x58).readFloat()],
                    position_cached: record === null ? null : record.add(0x5c).readU8() });
            }
            if (age >= 1800) {
                stage = 3;
                family04(pro(), remove.p, remove.length);
                send({ kind: 'probe_removed', id: npcId, observed_creations: actor === null ? 0 : 1 });
            }
        } catch (e) {
            send({ kind: 'probe_error', stage, error: String(e) });
            stage = 3;
        }
    }
});
send({ kind: 'probe_ready', module: moduleInfo.path, base: b.toString(), npc_id: npcId });
