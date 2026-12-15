// Controlled local-game experiment: override only the [render]/merge value at
// its scene-entity reader. Original files and all other config values stay intact.
// Removing this Frida script restores the native reader's behaviour.
'use strict';
const engine = Process.getModuleByName('EngineCore.dll');
const site = engine.base.add(0x16e05e);
const expected = [0x8b, 0x4f, 0x18, 0x85, 0xc0];
const actual = new Uint8Array(site.readByteArray(expected.length));
if (!expected.every((v, i) => v === actual[i])) throw Error('scene merge config-reader anchor mismatch');
let count = 0;
Interceptor.attach(site, {
  onEnter() {
    const previous = this.context.eax.toInt32();
    this.context.eax = ptr(0);
    if (count++ < 8) send({event:'scene_merge_overridden',previous,chosen:0,reader_rva:'0x16e05e'});
  }
});
send({event:'scene_merge_bypass_armed',pid:Process.id,scope:'current process [render]/merge reader only'});
