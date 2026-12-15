"""Replay the real material second-E branch from original PE bytes and logs.

Static read only: does not load/execute the PE or access production SQLite.
The earlier REA/Ghidra function-analysis import timed out; this focused replay
uses the existing PE mapper and Capstone against the pinned original SHA256.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from tools.recover_myhero_prepare_room import PeImage

DLL_SHA256 = '38031b8ffcf62a5c3deb32e07ecbe07e8206886fb70483d5917a4c48810d3e00'
ANCHORS = (
    (0x10296dff, 'e87c15f9ff', 'E tests actual carried descriptor before assist branch'),
    (0x10228397, '0fb78006010000', 'ordinary carry reads u16 sod+0x106 base_id'),
    (0x1022839e, 'f7d81bc0f7d8', 'base_id != 0 becomes true'),
    (0x10296e25, 'e806440000', 'already carrying -> ordinary put-down sender'),
    (0x1029b27d, 'e84e000000', 'construct 043d frame'),
    (0x1029b2da, 'e8914a0000', 'constructor -> header writer'),
    (0x1029fd77, 'b13d', 'C2S command is 0x3d'),
    (0x1029b295, 'e8264afcff', 'read normalized facing, not world coordinates'),
    (0x1025fcfd, 'd9eed95df8', 'facing Y is zero'),
    (0x1025fd05, 'e8f695e7ff', 'normalize facing vector'),
    (0x1029b29a, 'd945e4d95df6', 'direction X -> wire+2'),
    (0x1029b2a0, 'd945ecd95dfa', 'direction Z -> wire+6'),
    (0x1029b2a6, 'b90a000000', 'C2S exact length 10'),
    (0x1029b2ae, 'e8fd42d8ff', 'send C2S frame'),
    (0x1029b2b6, 'c681f505000001', 'set MainPlayer pending action latch +0x5f5'),
    (0x1029e521, '0fb682f5050000', 'CanAct gate reads same pending latch'),
    (0x100823ab, '8b82a0000000', 'S2C 043f base dispatch -> SODM+0xa0'),
    (0x101e804e, '8b4802', 'S2C carrier u32@2'),
    (0x101e8089, 'd94106', 'S2C direction X f32@6'),
    (0x101e8097, 'd9420a', 'S2C direction Z f32@10'),
    (0x101e80b2, '8b825c020000', 'call actor+0x25c before clearing descriptor'),
    (0x1029fb9c, 'c680f505000000', 'MainPlayer 043f callback resets pending latch'),
    (0x1029fbb3, 'e828e3f7ff', 'MainPlayer calls Character put-down action'),
    (0x101e80df, '8b55f0c6820401000000', 'after callback clear carried kind'),
    (0x101e80fb, '66898a06010000', 'after callback clear carried base_id'),
    (0x10296efc, 'e87fe0ffff', 'later E branch reads controller assist-carry flag'),
    (0x1029d808, '0fb75106', 'OnStatusChange reads status_id, not an animation event'),
    (0x1029d8ee, 'e86d76ffff', 'status 13 toggles MainPlayerCtlManager assist flag'),
    (0x1025e2b2, 'b9f8e59c10', 'controller singleton lives at 0x109ce5f8'),
    (0x10294f6d, '8888fc010000', 'setter writes controller+0x1fc'),
    (0x101e7e47, '6a01', '041f itself restores the pickup gate with true'),
    (0x101e7e51, '8b82f4040000', '041f calls MainPlayer+0x4f4 without 042e'),
    (0x10082398, '6a1f', '042e additionally plays effect 31; not a clean success ACK'),
    (0x102904aa, 'e8d1000000', 'physics sender constructs 0451'),
    (0x1029058a, 'e8b1060000', '0451 wrapper -> opcode writer'),
    (0x10290c47, 'b151', 'resource physics command 0x51'),
    (0x102904c2, '89851effffff', 'resource physics obj_id -> wire+2'),
    (0x102904cb, 'd99d22ffffff', 'resource physics horizontal X -> wire+6'),
    (0x102904d4, 'd99d26ffffff', 'resource physics horizontal Z -> wire+10'),
    (0x10290534, 'b936000000', 'resource physics exact wire length 54'),
    (0x101e5608, '8b4202', '045e confirmation reads object u32@2'),
    (0x101e560e, 'c645f003', '045e confirmation selects non-character kind 3'),
    (0x101e5618, 'd9410a', '045e confirmed horizontal X f32@10'),
    (0x101e5624, 'd9420e', '045e confirmed horizontal Z f32@14'),
    (0x101e56b9, 'd94036', '045e final quaternion component f32@54 requires 58B'),
    (0x101e56cb, 'd9422a', '045e quaternion component f32@42'),
    (0x101e56dd, 'd9412e', '045e quaternion component f32@46'),
    (0x101e56ef, 'd94032', '045e quaternion component f32@50'),
    (0x101e9581, 'd95a64', 'kind 3 confirmed position writes cached X+0x64'),
    (0x101e958a, 'd95868', 'kind 3 confirmed position writes cached Z+0x68'),
    (0x100499e3, '8b5f06', '045e physical replay reads reporting character u32@6'),
    (0x100499ed, '3bd80f84d6030000', 'same reporter skips physics replay but not SODM cache update'),
    (0x1029021f, '8b45c4d94064', 'WuQi tick reads cached X separately from physical position'),
    (0x1029022b, 'd94168', 'WuQi tick reads cached Z'),
    (0x10290265, 'dc1d40ad8910', 'WuQi tick compares drift with original 7m constant'),
    (0x102902a0, 'dc1d40b08910', 'WuQi tick compares physical speed with 0.05 constant'),
    (0x10290378, '8b4214', 'slow drifting WuQi snaps physical position to old cached X/Z'),
    (0x1029fd17, 'b111', 'attack while carrying constructs C2S 0411 throw'),
    (0x1029b394, 'b916000000', 'C2S material throw exact length 22'),
    (0x1029b3a4, 'c680f505000001', 'throw sender sets same pending action latch'),
    (0x101e7f75, 'd94106', 'S2C 0412 direction X@6'),
    (0x101e7f83, 'd9420a', 'S2C 0412 direction Z@10'),
    (0x101e7f8c, 'd9400e', 'S2C 0412 origin X@14'),
    (0x101e7f95, 'd94112', 'S2C 0412 origin Y@18'),
    (0x101e7f9e, 'd94216', 'S2C 0412 origin Z@22'),
    (0x101e7fa7, '0fb6481a', 'S2C 0412 optional target kind@26'),
    (0x101e7faf, '8b4a1b', 'S2C 0412 optional target id@27 requires 31B'),
    (0x101e7fe6, '8b8258020000', 'S2C throw calls actor+0x258 before clearing carry descriptor'),
    (0x1029fb4c, 'c680f505000000', 'MainPlayer throw response releases pending latch'),
    (0x1029fb78, 'e8d3d4f7ff', 'MainPlayer delegates native material throw animation'),
    (0x1029fb86, 'c22000', 'throw callback consumes facing/origin/optional target'),
)


def verify_native_contract(dll: Path | None = None):
    dll = dll or ROOT/'artifacts/myhero_original_baseline_v3/EngineCore.dll'
    pe = PeImage(dll)
    digest = hashlib.sha256(pe.data).hexdigest()
    if digest != DLL_SHA256:
        raise ValueError('original DLL identity mismatch: '+digest)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    anchors = []
    for va, expected, claim in ANCHORS:
        raw = pe.read(va, len(bytes.fromhex(expected)))
        if raw.hex() != expected:
            raise AssertionError(f'{va:#x}: {raw.hex()} != {expected}')
        anchors.append(dict(va=hex(va), file_offset=pe.offset(va), bytes_hex=expected,
                            claim=claim, disassembly=[i.mnemonic+' '+i.op_str
                                                     for i in md.disasm(raw, va)]))
    def base_case(cmd):
        index = pe.read(0x100827a8+cmd-1, 1)[0]
        return pe.dword(0x10082748+4*index)
    def main_case(cmd):
        index = pe.read(0x100b7290+cmd-0x0c, 1)[0]
        return pe.dword(0x100b71e4+4*index)
    assert base_case(0x3f) == 0x100823a3
    assert base_case(0x5e) == 0x100822a6
    assert main_case(0x3f) == 0x100b71ae
    assert main_case(0x5e) == 0x100b71ae
    assert pe.dword(0x1087e664+0xa0) == 0x101e8040
    assert pe.dword(0x1088df8c+0x25c) == 0x1029fb90
    assert pe.dword(0x1088df8c+0x258) == 0x1029fb40
    assert pe.dword(0x1087e664+0xa4) == 0x101e7f20
    assert base_case(0x12) == 0x100823cf
    assert main_case(0x12) == 0x100b71ae
    assert pe.dword(0x1088df8c+0x29c) == 0x10228380
    assert pe.dword(0x1088df8c+0x384) == 0x1029d7f0
    assert pe.dword(0x1087e664+0x40) == 0x101e4de0
    assert pe.dword(0x1087e664+0x18c) == 0x101e9460
    assert pe.dword(0x101e5890+4*pe.read(0x101e58cc+0x5e-4, 1)[0]) == 0x101e55f9
    assert pe.dword(0x10049dd8+4*pe.read(0x10049e10+0x5e-4, 1)[0]) == 0x1004999b
    assert struct.unpack('<d', pe.read(0x1089ad40, 8))[0] == 7.
    assert struct.unpack('<d', pe.read(0x1089b040, 8))[0] == .05
    assert pe.dword(0x1029dbbc+4*pe.read(0x1029dbd0+13-5, 1)[0]) == 0x1029d8df
    return dict(dll_path=str(dll), dll_sha256=digest, anchors=anchors,
                c2s_command=0x3d, c2s_length=10, c2s_direction_offsets=[2, 6],
                s2c_command=0x3f, s2c_length=14, s2c_carrier_offset=2,
                s2c_direction_offsets=[6, 10], pending_latch_offset=0x5f5,
                ordinary_carry_base_offset=0x106, assist_status_id=13,
                assist_flag_owner='MainPlayerCtlManager', assist_flag_offset=0x1fc,
                material_motion_command=0x51, material_motion_length=54,
                material_motion_object_offset=2, material_motion_xz_offsets=[6, 10],
                success_041f_restores_pickup_gate=True, reply_042e_effect_id=31,
                material_confirmation_command=0x5e, material_confirmation_length=58,
                material_confirmation_object_offset=2, material_confirmation_reporter_offset=6,
                material_confirmation_xz_offsets=[10, 14],
                material_confirmation_quaternion_offsets=[42, 46, 50, 54],
                native_snapback_distance=7., native_snapback_speed=.05,
                material_throw_c2s_length=22, material_throw_s2c_length=31,
                material_throw_s2c_direction_offsets=[6,10],
                material_throw_s2c_origin_offsets=[14,18,22],
                material_throw_s2c_target_offsets=[26,27],
                dispatch='Main default -> GameProcedure 100823a3 -> SODM+a0 -> 101e8040 -> MainPlayer 1029fb90')


def captured_flow(log: Path):
    raw = log.read_bytes()
    text = raw.decode('utf-8', errors='replace')
    attached = {}
    flows = []
    for line_no, line in enumerate(text.splitlines(), 1):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        h = row.get('payload_hex', '')
        conn = row.get('conn_id')
        if row.get('event') == 'tx_frame' and h.startswith('041f'):
            attached[conn] = dict(line=line_no, ts=row['ts'], payload_hex=h)
        if row.get('event') == 'rx_frame' and h.startswith('043d'):
            packet = bytes.fromhex(h)
            x, z = struct.unpack_from('<ff', packet, 2)
            prior = attached.get(conn)
            flows.append(dict(line=line_no, conn_id=conn, ts=row['ts'], payload_hex=h,
                              direction=[x, z], direction_length=(x*x+z*z)**.5,
                              preceding_041f=prior,
                              seconds_after_attach=row['ts']-prior['ts'] if prior else None))
    return dict(path=str(log), sha256=hashlib.sha256(raw).hexdigest(),
                utf8_replacement_characters=text.count('\ufffd'), native_putdown_frames=flows)


def captured_material_motion(log: Path):
    """Read original frames directly, without asking our codec to validate itself."""
    raw = log.read_bytes()
    drops = {}
    counts = dict(putdown_043d=0, response_043f=0, material_0451=0,
                  carry_041f=0, pickup_failure_042e=0)
    largest_roll = None
    for line_no, line in enumerate(raw.decode('utf-8', errors='replace').splitlines(), 1):
        try:
            row = json.loads(line)
            packet = bytes.fromhex(row.get('payload_hex', ''))
        except ValueError:
            continue
        event, conn = row.get('event'), row.get('conn_id')
        if event == 'rx_frame' and packet[:2] == b'\x04\x3d':
            counts['putdown_043d'] += 1
        if event == 'tx_frame':
            for header, key in ((b'\x04\x3f', 'response_043f'),
                                (b'\x04\x1f', 'carry_041f'),
                                (b'\x04\x2e', 'pickup_failure_042e')):
                if packet[:2] == header:
                    counts[key] += 1
            if packet[:2] == b'\x04\x18' and len(packet) == 19:
                obj, item, x, z = struct.unpack_from('<IHff', packet, 3)
                if item == 8:
                    drops[(conn, obj)] = dict(line=line_no, x=x, z=z, packet=packet.hex())
        if event != 'rx_frame' or packet[:2] != b'\x04\x51' or len(packet) != 54:
            continue
        obj, x, z = struct.unpack_from('<Iff', packet, 2)
        prior = drops.get((conn, obj))
        if prior is None:
            continue
        counts['material_0451'] += 1
        drift = math.hypot(x-prior['x'], z-prior['z'])
        if largest_roll is None or drift > largest_roll['distance_from_0418']:
            largest_roll = dict(line=line_no, conn_id=conn, object_id=obj,
                                payload_hex=packet.hex(), x=x, z=z,
                                distance_from_0418=drift, preceding_0418=prior)
    return dict(path=str(log), sha256=hashlib.sha256(raw).hexdigest(),
                counts=counts, largest_roll=largest_roll)


def captured_missing_confirmation(log: Path):
    """Find stopped-player failures consistent with the pinned native snap branch.

    This is an inference from packet/cache values, not a live-memory read.
    Only use stopped movement frames, avoiding interpolation assumptions.
    """
    raw = log.read_bytes()
    spawns, motions, actors, candidates = {}, {}, {}, {}
    for line_no, line in enumerate(raw.decode('utf-8', errors='replace').splitlines(), 1):
        try:
            row = json.loads(line)
            packet = bytes.fromhex(row.get('payload_hex', ''))
        except ValueError:
            continue
        event, conn = row.get('event'), row.get('conn_id')
        if event == 'experimental_movement_reply':
            actors[conn] = row
        if event == 'tx_frame' and packet[:2] == b'\x04\x18' and len(packet) == 19:
            obj, item, x, z = struct.unpack_from('<IHff', packet, 3)
            if item == 8:
                spawns[(conn, obj)] = dict(line=line_no, x=x, z=z, payload_hex=packet.hex())
                motions.pop((conn, obj), None)
        if event == 'rx_frame' and packet[:2] == b'\x04\x51' and len(packet) == 54:
            obj, x, z, vx, vy, vz = struct.unpack_from('<I5f', packet, 2)
            motions[(conn, obj)] = dict(line=line_no, x=x, z=z,
                                       speed=math.sqrt(vx*vx+vy*vy+vz*vz),
                                       payload_hex=packet.hex())
        if event != 'battle_pickup_rejected':
            continue
        key = conn, row.get('obj_id')
        spawn, motion, actor = spawns.get(key), motions.get(key), actors.get(conn)
        if not spawn or not motion or not actor or actor['start_position'] != actor['target_position']:
            continue
        x, _, z = actor['start_position']
        drift = math.hypot(spawn['x']-motion['x'], spawn['z']-motion['z'])
        cached_distance = math.hypot(spawn['x']-x, spawn['z']-z)
        server_distance = math.hypot(motion['x']-x, motion['z']-z)
        if drift > 7. and motion['speed'] < .05 and cached_distance <= 4. < server_distance:
            candidates[key] = dict(failure_line=line_no, conn_id=conn, object_id=key[1],
                                   cached_0418=spawn, final_0451=motion,
                                   stopped_actor_position=actor['start_position'],
                                   native_cache_drift=drift, distance_to_cached_point=cached_distance,
                                   distance_to_server_motion_point=server_distance)
    return dict(path=str(log), sha256=hashlib.sha256(raw).hexdigest(),
                inference_not_live_memory=True, failures_consistent_with_snapback=list(candidates.values()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write-report', action='store_true')
    args = parser.parse_args()
    contract = verify_native_contract()
    log = ROOT/'artifacts/runtime/myhero_gateway.oneclick_20261201_124834_262434.stderr.log'
    report = dict(generated_at=datetime.now(timezone.utc).isoformat(),
                  executed_original_binary=False, native_contract=contract,
                  old_native_capture=captured_flow(log),
                  original_client_1614_capture=captured_material_motion(
                      ROOT/'artifacts/runtime/myhero_gateway.oneclick_20261201_161407_918067.stderr.log'),
                  original_client_1627_residual=captured_missing_confirmation(
                      ROOT/'artifacts/runtime/myhero_gateway.oneclick_20261201_162733_091043.stderr.log'),
                  finding='041f already puts native client into carry state; real second E emits 043d, which old gateway ignored. 043f is required to reset its pending-action latch.',
                  corrections=['0443/status13/controller+1fc are assist-carry, not ordinary material put-down.',
                               'variant=0 already produced real 043d requests; variant=1 is not the demonstrated fix.',
                               'The old synthetic test injected 0443 and missed the actual client branch.',
                               'Successful 041f restores the pickup gate; additional 042e plays effect 31.',
                               'Dropped ore rolls and reports 0451; ignoring it leaves server pickup coordinates stale.',
                               '0451 also needs native 045e confirmation. Server-only position updates leave the client cache stale and can trigger its >7m / speed<0.05 snap-back branch.'],
                  limitations=['Static bytes plus historical original-client traffic, not a new visual test.',
                               'Ground placement remains the existing local policy at the actor position.',
                               'Native put-down animation/temporary object and 0418 visual coexistence require client verification.'])
    if args.write_report:
        out = ROOT/'artifacts/reports/myhero_native_putdown_recovery_20261201.json'
        out.write_text(json.dumps(report, indent=2, ensure_ascii=True)+'\n', encoding='utf-8')
        print(out)
    print(json.dumps(dict(anchors=len(contract['anchors']),
                          real_043d=len(report['old_native_capture']['native_putdown_frames']),
                          all_checks_passed=True)))


if __name__ == '__main__':
    main()
