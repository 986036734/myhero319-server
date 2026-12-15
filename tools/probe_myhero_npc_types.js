// Main-thread protocol probes, scoped to three transient local NPC ids.
'use strict';
const b=Process.getModuleByName('EngineCore.dll').base;
const types=[{id:0x6000ff10,base:12000,dx:8,dz:0},
             {id:0x6000ff11,base:20002,dx:-8,dz:0},
             {id:0x6000ff12,base:20000,dx:0,dz:8}];
const process04=new NativeFunction(b.add(0x82140),'uint8',['pointer','pointer','uint32'],'thiscall');
const findData=new NativeFunction(b.add(0x1e3720),'pointer',['pointer','uint32','uint32'],'thiscall');
let stage=0,began=0,sampled=false;
const held=[];
function pro(){return b.add(0x9cab98).readPointer();}
function manager(){return new NativeFunction(b.add(0x1ff360),'pointer',[])();}
function find(id,kind){const m=manager();return new NativeFunction(m.readPointer().add(4).readPointer(),
    'pointer',['pointer','uint32','uint32'],'thiscall')(m,id,kind);}
function pos(actor){const p=Memory.alloc(12);new NativeFunction(actor.readPointer().add(0x10).readPointer(),
    'void',['pointer','pointer'],'thiscall')(actor,p);return[p.readFloat(),p.add(4).readFloat(),p.add(8).readFloat()];}
function alloc(size){const p=Memory.alloc(size);p.writeByteArray(new Uint8Array(size));held.push(p);return p;}
function removeAll(){for(const t of types){const p=alloc(7);p.writeU8(4);p.add(1).writeU8(6);p.add(2).writeU32(t.id);process04(pro(),p,7);}send({kind:'probes_removed',ids:types.map(t=>t.id)});stage=3;}
Interceptor.attach(b.add(0x1e4d50),{
    onEnter(args){const r=args[0];this.id=r.add(8).readU32();this.target=r.add(0xc).readU8()===2&&types.some(t=>t.id===this.id);},
    onLeave(result){if(!this.target)return;send({kind:'npc_created',id:this.id,actor:result.toString(),
        position:result.isNull()?null:pos(result),vtable:result.isNull()?null:result.readPointer().sub(b).toString()});}
});
Interceptor.attach(b.add(0x1e3780),{onLeave(){
    if(stage===3)return;
    try{
        const p=pro();
        if(p.isNull())return;
        if(p.readPointer().sub(b).toUInt32()!==0x861ccc){if(stage===1)removeAll();return;}
        if(stage===0){
            stage=1;began=Date.now();
            const main=find(1,1);if(main.isNull()){stage=3;send({kind:'main_missing'});return;}
            const origin=pos(main);
            const process09=new NativeFunction(p.readPointer().add(0x38).readPointer(),
                'uint8',['pointer','pointer','uint32'],'thiscall');
            for(const t of types){
                const frame=alloc(34);frame.writeU8(4);frame.add(1).writeU8(5);frame.add(3).writeU32(t.id);
                frame.add(7).writeU16(t.base);frame.add(9).writeU8(1);
                frame.add(10).writeFloat(origin[0]+t.dx);frame.add(14).writeFloat(origin[2]+t.dz);
                process04(p,frame,34);
                const hp=alloc(10);hp.writeU8(9);hp.add(2).writeU32(t.id);hp.add(6).writeU32(100);process09(p,hp,10);
                send({kind:'spawn_issued',id:t.id,base_id:t.base,x:origin[0]+t.dx,z:origin[2]+t.dz,main_position:origin});
            }
        }
        if(!sampled&&Date.now()-began>=800){
            sampled=true;
            for(const t of types){
                const actor=find(t.id,2),record=findData(b.add(0x9cabb4).readPointer(),t.id,2);
                send({kind:'npc_after_tick',id:t.id,base_id:t.base,object:actor.toString(),
                    position:actor.isNull()?null:pos(actor),record:record.toString(),
                    hp_cached:record.isNull()?null:record.add(0x70).readU32()});
            }
        }
        if(Date.now()-began>=2000)removeAll();
    }catch(e){send({kind:'probe_error',stage,error:String(e)});try{removeAll();}catch(cleanup){send({kind:'cleanup_error',error:String(cleanup)});stage=3;}}
}});
send({kind:'probe_ready',ids:types.map(t=>t.id)});
