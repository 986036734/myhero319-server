// Observe the selected game's texture uploads. No return values or arguments
// are changed, no files/network are accessed, and capture is bounded.
'use strict';
const engine = Process.getModuleByName('EngineCore.dll');
const d3dx = Process.getModuleByName('d3dx9_43.dll');
const target = d3dx.getExportByName('D3DXLoadSurfaceFromMemory');
let failures = 0;
let samples = 0;
const textureContext = new Map();
function stdString(p) {
  // This Ogre string includes a 4-byte iterator proxy. The layout is proved by
  // 10028b3a (size +0x14), 10028bf5 (capacity +0x18), 10028bfb/10028c05 (data +4).
  const size = p.add(20).readU32();
  const capacity = p.add(24).readU32();
  if (size > 512 || capacity < size) return '<invalid string layout>';
  return (capacity < 16 ? p.add(4) : p.add(4).readPointer()).readUtf8String(size);
}
function pixelBox(p) {
  return { box: [0, 4, 8, 12, 16, 20].map(o => p.add(o).readU32()),
           format: p.add(28).readU32(), row_pitch: p.add(32).readU32(),
           slice_pitch: p.add(36).readU32() };
}
const imageContext = new Map();
Interceptor.attach(engine.base.add(0x700950), {
  onEnter(args) {
    this.tid = Process.getCurrentThreadId();
    try {
      const image = args[0].add(12).readPointer().readPointer();
      imageContext.set(this.tid, {
        texture_name: stdString(this.context.ecx.add(0x28)),
        image_metadata: {field_04:image.add(4).readU32(),field_08:image.add(8).readU32(),
          field_0c:image.add(12).readU32(),mipmaps:image.add(20).readU32(),
          flags:image.add(24).readU32(),format:image.add(28).readU32()},
        image_data_null: image.add(36).readPointer().isNull()
      });
    } catch (e) { imageContext.set(this.tid,{error:String(e)}); }
  },
  onLeave() { imageContext.delete(this.tid); textureContext.delete(this.tid); }
});
// Texture::_loadImages, normal-gamma branch, immediately before obtaining the
// destination buffer and blitting the source PixelBox. Legacy byte anchor:
// 10701242 8b4424188b4c2414. EBP owns Texture; name is its std::string at +0x28
// (lea ecx,[ebp+0x28] at 10700cad in the Texture: logging expression).
const contextSite = engine.base.add(0x701242);
const expected = [0x8b, 0x44, 0x24, 0x18, 0x8b, 0x4c, 0x24, 0x14];
const actual = new Uint8Array(contextSite.readByteArray(expected.length));
if (!expected.every((v, i) => v === actual[i])) throw Error('legacy texture context anchor mismatch');
Interceptor.attach(contextSite, {
  onEnter() {
    if (failures >= 16) return;
    try {
      textureContext.set(Process.getCurrentThreadId(), {
        image_context: imageContext.get(Process.getCurrentThreadId()) || null,
        texture_name: stdString(this.context.ebp.add(0x28)),
        mip: this.context.esp.add(0x18).readU32(),
        face: this.context.esp.add(0x14).readU32(),
        source_pixel_box: pixelBox(this.context.esp.add(0x50))
      });
    } catch (e) { send({ event: 'texture_context_error', error: String(e) }); }
  }
});
function rect(p) {
  if (p.isNull()) return null;
  return [0, 4, 8, 12].map(o => p.add(o).readS32());
}
function desc(surface) {
  const fn = surface.readPointer().add(12 * Process.pointerSize).readPointer();
  const data = Memory.alloc(32);
  const hr = new NativeFunction(fn, 'int', ['pointer', 'pointer'], 'stdcall')(surface, data);
  if (hr !== 0) return { hresult: hr };
  return { format: data.readU32(), pool: data.add(12).readU32(),
           width: data.add(24).readU32(), height: data.add(28).readU32() };
}
Interceptor.attach(target, {
  onEnter(args) {
    this.event = null;
    if (failures >= 16) return;
    try {
      this.surface = args[0];
      this.event = { event: 'd3dx_surface_upload', thread_id: Process.getCurrentThreadId(),
        src_format: args[4].toUInt32(), src_pitch: args[5].toUInt32(),
        src_rect: rect(args[7]), dest_rect: rect(args[2]),
        filter: args[8].toUInt32(),
        texture_context: textureContext.get(Process.getCurrentThreadId()) || null,
        return_address: this.returnAddress.toString(),
        engine_return_rva: this.returnAddress.sub(engine.base).toString() };
    } catch (e) { send({ event: 'capture_error', error: String(e) }); }
  },
  onLeave(retval) {
    if (this.event === null) return;
    const hr = retval.toInt32();
    if (hr < 0) {
      failures++;
      this.event.hresult = '0x' + retval.toUInt32().toString(16);
      try { this.event.surface = desc(this.surface); } catch (e) { this.event.surface_error = String(e); }
      try {
        this.event.backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE)
          .slice(0, 12).map(p => {
            const m = Process.findModuleByAddress(p);
            return m ? m.name + '+' + p.sub(m.base).toString() : p.toString();
          });
      } catch (e) { this.event.backtrace_error = String(e); }
      send(this.event);
    } else if (samples++ < 2) {
      this.event.hresult = '0x' + retval.toUInt32().toString(16);
      send(this.event);
    }
  }
});
send({ event: 'texture_trace_armed', pid: Process.id, engine_base: engine.base.toString(),
       function_address: target.toString(), max_failed_uploads: 16 });
