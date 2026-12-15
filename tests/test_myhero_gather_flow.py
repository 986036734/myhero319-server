"""One closed vanilla gather loop: worker + axe -> node HP -> one produce.

The frames are decoded with the already-verified scene-NPC, combat, and
inventory codecs, so a wrong family/command/width cannot pass silently.
"""
import unittest

from server.myhero_combat_codec import ACTOR_KIND_NPC
from server.myhero_gather_codec import (
    GATHER_NODE_SPECS,
    ITEM_MUSHROOM_WOOD,
    ITEM_ORE,
    ITEM_PALM_WOOD,
    ITEM_WOOD,
    OBJECT_KIND_NPC,
    GatherRequest,
    GatherTarget,
    GatherWireError,
    decode_gather_request,
    encode_gather_node_hp,
    encode_gather_node_remove,
    encode_gather_node_spawn,
    encode_gather_produce_grant,
    encode_gather_stump_spawn,
    produce_item_for,
    stump_base_for,
)
from server.myhero_gather_service import (
    GatherActor,
    GatherPolicy,
    GatherService,
    GatherServiceError,
)
from server.myhero_inventory_codec import decode_add_item
from server.myhero_scene_npc_codec import (
    NpcHpUpdate,
    decode_add_scene_npc,
    decode_remove_scene_npc,
)

NODE = 0x70000001
ORE_NODE = 0x70000009
WORKER_SKILLS = (13, 14, 15)


def worker(x=-12.5, z=4.5):
    return GatherActor(1, 2, 10, WORKER_SKILLS, x, z)


def request(skill_id=13, node_id=NODE, kind=OBJECT_KIND_NPC, targets=1, x=-12.5, z=4.5):
    entries = tuple(GatherTarget(node_id + i, kind) for i in range(targets))
    return GatherRequest(skill_id=skill_id, skill_level=1, origin_x=x, origin_z=z, targets=entries)


def service_with_tree(policy=None, actor=None):
    service = GatherService(policy)
    service.add_node(NODE, 20000, -12.0, 4.0)
    service.attach_actor(actor or worker())
    return service


class CodecTests(unittest.TestCase):
    def test_node_spawn_is_the_34_byte_scene_npc_frame(self):
        frame = encode_gather_node_spawn(NODE, 20000, -12.5, 33.25)
        self.assertEqual(len(frame), 34)
        self.assertEqual(frame[0:2], b'\x04\x05')
        parsed = decode_add_scene_npc(frame)
        self.assertEqual((parsed.npc_id, parsed.base_id), (NODE, 20000))
        self.assertEqual((parsed.x, parsed.z), (-12.5, 33.25))

    def test_node_hp_is_the_10_byte_family_09_frame(self):
        frame = encode_gather_node_hp(NODE, 120)
        self.assertEqual(frame.hex(), '0900' + '01000070' + '78000000')
        self.assertEqual(NpcHpUpdate.decode(frame).hp, 120)
        self.assertEqual(NpcHpUpdate.decode(encode_gather_node_hp(NODE, 0)).hp, 0)

    def test_node_remove_is_the_7_byte_scene_npc_frame(self):
        frame = encode_gather_node_remove(NODE)
        self.assertEqual(frame.hex(), '0406' + '01000070' + '00')
        self.assertEqual(decode_remove_scene_npc(frame).npc_id, NODE)

    def test_produce_grant_is_add_one_item(self):
        frame = encode_gather_produce_grant(ITEM_WOOD, instance_id=0x0BADF00D, slot=3)
        self.assertEqual(frame[0:2], b'\x06\x01')
        item = decode_add_item(frame)
        self.assertEqual(item.item_base_id, ITEM_WOOD)
        self.assertEqual(item.instance_id, 0x0BADF00D)
        self.assertEqual(item.slot, 3)

    def test_stump_spawn_uses_the_species_stump_row(self):
        self.assertEqual(decode_add_scene_npc(encode_gather_stump_spawn(NODE, 20000, 1.0, 2.0)).base_id, 20001)
        self.assertEqual(decode_add_scene_npc(encode_gather_stump_spawn(NODE, 20006, 1.0, 2.0)).base_id, 20007)
        self.assertEqual(decode_add_scene_npc(encode_gather_stump_spawn(NODE, 20008, 1.0, 2.0)).base_id, 20009)
        with self.assertRaises(GatherWireError):
            encode_gather_stump_spawn(NODE, 20002, 1.0, 2.0)

    def test_only_verified_bases_are_gatherable(self):
        for base_id in (20000, 20002, 20003, 20004, 20005, 20006, 20008):
            self.assertIn(base_id, GATHER_NODE_SPECS)
            self.assertEqual(encode_gather_node_spawn(NODE, base_id, 0.0, 0.0)[0:2], b'\x04\x05')
        for base_id in (20001, 20007, 20009, 11000, 12000, 16007, 0):
            with self.assertRaises(GatherWireError):
                encode_gather_node_spawn(NODE, base_id, 0.0, 0.0)

    def test_produce_mapping_is_the_naming_correlated_one(self):
        self.assertEqual(produce_item_for(20000), ITEM_WOOD)
        self.assertEqual(produce_item_for(20006), ITEM_PALM_WOOD)
        self.assertEqual(produce_item_for(20008), ITEM_MUSHROOM_WOOD)
        for base_id in (20002, 20003, 20004, 20005):
            self.assertEqual(produce_item_for(base_id), ITEM_ORE)
        self.assertIsNone(stump_base_for(20002))

    def test_request_round_trip_and_kind(self):
        original = request()
        frame = original.encode()
        self.assertEqual(len(frame), 19)
        self.assertEqual(frame[0:2], b'\x08\x01')
        decoded = decode_gather_request(frame)
        self.assertEqual(decoded, original)
        self.assertEqual(decoded.targets[0].kind, ACTOR_KIND_NPC)
        self.assertEqual(decoded.node_targets[0].node_id, NODE)

    def test_malformed_request_frames_are_refused(self):
        good = request().encode()
        for bad in (good[:-1], good + b'\x00', b'\x04\x10' + good[2:], b''):
            with self.assertRaises(GatherWireError):
                decode_gather_request(bad)

    def test_spawn_and_hp_validate_their_inputs(self):
        for node_id, hp in ((0, 10), (True, 10), (NODE, -1), (NODE, 0x1_0000_0000)):
            with self.assertRaises(GatherWireError):
                encode_gather_node_hp(node_id, hp)


class ClosedLoopTests(unittest.TestCase):
    def test_two_hits_deplete_once_and_produce_once(self):
        service = service_with_tree()
        first = service.handle_frame(request().encode(), now_s=100.0)
        self.assertTrue(first.accepted)
        self.assertEqual((first.hp_before, first.hp_after), (240, 120))
        self.assertFalse(first.depleted)
        self.assertEqual(first.produce, ())
        self.assertEqual(len(first.frames), 1)
        self.assertEqual(NpcHpUpdate.decode(first.frames[0]).hp, 120)

        second = service.handle_frame(request().encode(), now_s=100.6)
        self.assertTrue(second.accepted)
        self.assertTrue(second.depleted)
        self.assertEqual(second.hp_after, 0)
        self.assertEqual(len(second.produce), 1)
        award = second.produce[0]
        self.assertEqual((award.item_base_id, award.count), (ITEM_WOOD, 1))
        self.assertEqual(len(second.frames), 4)
        self.assertEqual(NpcHpUpdate.decode(second.frames[0]).hp, 0)
        self.assertEqual(decode_remove_scene_npc(second.frames[1]).npc_id, NODE)
        self.assertEqual(decode_add_scene_npc(second.frames[2]).base_id, 20001)
        self.assertEqual(decode_add_item(second.frames[3]).item_base_id, ITEM_WOOD)

        node = service.node(NODE)
        self.assertEqual((node.state, node.hp, node.produced, node.hits), ('depleted', 0, 1, 2))
        self.assertIsNotNone(node.stump_node_id)

    def test_depleted_node_never_produces_again(self):
        service = service_with_tree()
        service.handle_frame(request().encode(), now_s=1.0)
        service.handle_frame(request().encode(), now_s=1.6)
        for now in (2.0, 500.0, 5000.0):
            outcome = service.handle_frame(request().encode(), now_s=now)
            self.assertFalse(outcome.accepted)
            self.assertEqual(outcome.reason_code, 'node_depleted')
            self.assertEqual(outcome.frames, ())
            self.assertEqual(outcome.produce, ())
        self.assertEqual(service.node(NODE).produced, 1)

    def test_ore_heap_depletes_without_a_stump(self):
        service = GatherService()
        service.add_node(ORE_NODE, 20002, 0.0, 0.0)
        service.attach_actor(worker(0.5, 0.5))
        payload = request(skill_id=14, node_id=ORE_NODE, x=0.5, z=0.5).encode()
        service.handle_frame(payload, now_s=5.0)
        depleted = service.handle_frame(payload, now_s=5.6)
        self.assertTrue(depleted.depleted)
        self.assertEqual(len(depleted.frames), 3)
        self.assertEqual(depleted.produce[0].item_base_id, ITEM_ORE)
        self.assertIsNone(service.node(ORE_NODE).stump_node_id)

    def test_respawn_restores_the_node_and_allows_one_more_produce(self):
        policy = GatherPolicy()
        service = service_with_tree(policy)
        service.handle_frame(request().encode(), now_s=10.0)
        depleted = service.handle_frame(request().encode(), now_s=10.0 + policy.cooldown_s)
        stump_id = service.node(NODE).stump_node_id

        self.assertEqual(service.tick(10.0 + policy.cooldown_s), ())
        frames = service.tick(10.0 + policy.cooldown_s * 2 + policy.respawn_s)
        self.assertEqual(len(frames), 3)
        self.assertEqual(decode_remove_scene_npc(frames[0]).npc_id, stump_id)
        self.assertEqual(decode_add_scene_npc(frames[1]).base_id, 20000)
        self.assertEqual(NpcHpUpdate.decode(frames[2]).hp, policy.node_max_hp)

        node = service.node(NODE)
        self.assertEqual((node.state, node.hp), ('alive', policy.node_max_hp))
        again = service.handle_frame(
            request().encode(), now_s=10.0 + policy.cooldown_s * 3 + policy.respawn_s
        )
        self.assertTrue(again.accepted)
        self.assertFalse(again.produce)


class RefusalTests(unittest.TestCase):
    def refusal(self, service, payload, now_s=10.0):
        outcome = service.handle_frame(payload, now_s=now_s)
        self.assertFalse(outcome.accepted)
        self.assertEqual(outcome.frames, ())
        self.assertEqual(outcome.produce, ())
        return outcome

    def test_target_kind_must_be_two(self):
        service = service_with_tree()
        for kind in (0, 1, 3, 4):
            outcome = self.refusal(service, request(kind=kind).encode())
            self.assertEqual(outcome.reason_code, 'target_not_npc')

    def test_unknown_node_id(self):
        service = service_with_tree()
        outcome = self.refusal(service, request(node_id=0x7FFFFF00).encode())
        self.assertEqual(outcome.reason_code, 'unknown_node')
        self.assertEqual(outcome.node_id, 0x7FFFFF00)

    def test_non_worker_and_missing_axe(self):
        warrior = GatherActor(2, 3, 11, (3, 4), -12.5, 4.5)
        outcome = self.refusal(service_with_tree(actor=warrior), request().encode())
        self.assertEqual(outcome.reason_code, 'profession_not_worker')

        unarmed = GatherActor(3, 2, 0, WORKER_SKILLS, -12.5, 4.5)
        outcome = self.refusal(service_with_tree(actor=unarmed), request().encode())
        self.assertEqual(outcome.reason_code, 'weapon_not_axe')

    def test_other_skill_ids_are_not_gathers(self):
        service = service_with_tree()
        for skill_id in (3, 4, 15, 2):
            outcome = self.refusal(service, request(skill_id=skill_id).encode())
            self.assertEqual(outcome.reason_code, 'skill_not_gather')
        unlearned = GatherActor(4, 2, 10, (13,), -12.5, 4.5)
        outcome = self.refusal(service_with_tree(actor=unlearned), request(skill_id=14).encode())
        self.assertEqual(outcome.reason_code, 'skill_not_learned')

    def test_target_count_must_be_one(self):
        service = service_with_tree()
        self.assertEqual(self.refusal(service, request(targets=0).encode()).reason_code, 'target_count')
        self.assertEqual(self.refusal(service, request(targets=2).encode()).reason_code, 'target_count')

    def test_out_of_range_keeps_the_node_untouched(self):
        service = GatherService()
        service.add_node(NODE, 20000, 40.0, 40.0)
        service.attach_actor(worker())
        outcome = self.refusal(service, request().encode())
        self.assertEqual(outcome.reason_code, 'out_of_range')
        self.assertGreater(outcome.client_origin_distance, service.policy.reach)
        self.assertEqual(service.node(NODE).hp, service.policy.node_max_hp)

    def test_cooldown_then_accept(self):
        service = service_with_tree()
        self.assertTrue(service.handle_frame(request().encode(), now_s=1.0).accepted)
        blocked = self.refusal(service, request().encode(), now_s=1.0 + service.policy.cooldown_s / 2)
        self.assertEqual(blocked.reason_code, 'cooldown')
        self.assertAlmostEqual(blocked.next_allowed_at, 1.0 + service.policy.cooldown_s)
        allowed = service.handle_frame(request().encode(), now_s=1.0 + service.policy.cooldown_s)
        self.assertTrue(allowed.accepted)

    def test_dead_or_busy_actor(self):
        dead = GatherActor(5, 2, 10, WORKER_SKILLS, -12.5, 4.5, alive=False)
        self.assertEqual(self.refusal(service_with_tree(actor=dead), request().encode()).reason_code, 'actor_dead')
        busy = GatherActor(6, 2, 10, WORKER_SKILLS, -12.5, 4.5, busy=True)
        self.assertEqual(self.refusal(service_with_tree(actor=busy), request().encode()).reason_code, 'actor_busy')

    def test_missing_actor_fails_closed(self):
        service = GatherService()
        service.add_node(NODE, 20000, -12.0, 4.0)
        self.assertEqual(self.refusal(service, request().encode()).reason_code, 'actor_missing')

    def test_garbage_frames_are_refused_without_side_effects(self):
        service = service_with_tree()
        for payload in (b'', b'\x04\x10', b'\x08\x01\x00', request().encode()[:-1]):
            outcome = self.refusal(service, payload)
            self.assertEqual(outcome.reason_code, 'malformed_frame')
        self.assertEqual(service.node(NODE).hits, 0)


class ServiceApiTests(unittest.TestCase):
    def test_policy_labels_table_derived_and_local_values(self):
        labels = GatherPolicy().to_dict()
        self.assertEqual(labels['reach']['source'], 'table_derived(SkillBase.attackRadius)')
        self.assertEqual(labels['cooldown_s']['source'], 'table_derived(SkillBase.coldTimeInMsc)')
        for key in ('node_max_hp', 'damage_skill_13', 'damage_skill_14', 'respawn_s', 'produce_count'):
            self.assertEqual(labels[key]['source'], 'local_policy')

    def test_policy_and_actor_validation(self):
        for kwargs in (
            {'node_max_hp': 0},
            {'node_max_hp': 100, 'damage_skill_13': 200},
            {'reach': -1.0},
            {'cooldown_s': float('inf')},
            {'produce_count': 0},
        ):
            with self.assertRaises(GatherServiceError):
                GatherPolicy(**kwargs)
        with self.assertRaises(GatherServiceError):
            GatherActor(0, 2, 10, (13,), 0.0, 0.0)
        with self.assertRaises(GatherServiceError):
            GatherActor(1, 2, 10, (13,), float('nan'), 0.0)

    def test_duplicate_and_non_gatherable_nodes_are_refused(self):
        service = service_with_tree()
        with self.assertRaises(GatherServiceError):
            service.add_node(NODE, 20000, 0.0, 0.0)
        for base_id in (20001, 11000, 12000):
            with self.assertRaises(GatherServiceError):
                service.add_node(0x7000FF00 + base_id, base_id, 0.0, 0.0)

    def test_attach_actor_accepts_a_plain_sequence_and_can_move(self):
        service = GatherService()
        service.add_node(NODE, 20000, 0.0, 0.0)
        service.attach_actor((9, 2, 10, (13, 14), 0.5, 0.5))
        self.assertEqual(service.actor.actor_id, 9)
        self.assertTrue(service.handle_frame(request(x=0.5, z=0.5).encode(), now_s=1.0).accepted)
        service.attach_actor(service.actor.moved_to(50.0, 50.0))
        outcome = service.handle_frame(request(x=0.5, z=0.5).encode(), now_s=5.0)
        self.assertEqual(outcome.reason_code, 'out_of_range')

    def test_spawn_frames_cover_every_node_with_an_initial_hp(self):
        service = GatherService()
        service.add_node(NODE, 20000, 1.0, 2.0)
        service.add_node(ORE_NODE, 20002, 3.0, 4.0)
        frames = service.spawn_frames()
        self.assertEqual(len(frames), 4)
        self.assertEqual(decode_add_scene_npc(frames[0]).base_id, 20000)
        self.assertEqual(NpcHpUpdate.decode(frames[1]).hp, service.policy.node_max_hp)
        self.assertEqual(decode_add_scene_npc(frames[2]).base_id, 20002)
        self.assertEqual(len(service.spawn_frames(initial_hp=False)), 2)

    def test_snapshot_reports_node_state(self):
        service = service_with_tree()
        service.handle_frame(request().encode(), now_s=3.0)
        snapshot = service.snapshot()
        self.assertEqual(snapshot['nodes'][0]['hp'], 120)
        self.assertEqual(snapshot['actor']['profession_id'], 2)
        self.assertEqual(snapshot['policy']['node_max_hp']['value'], 240)

    def test_actor_can_be_built_from_main_loadout(self):
        loadout = {'profession_id': 2, 'weapon_item_id': 10, 'skill_ids': (13, 14, 15)}
        actor = GatherActor.from_loadout(7, loadout, -12.5, 4.5)
        self.assertEqual((actor.profession_id, actor.weapon_item_id, actor.skill_ids), (2, 10, (13, 14, 15)))
        self.assertTrue(actor.is_worker_with_axe)
        service = service_with_tree(actor=actor)
        self.assertTrue(service.handle_frame(request().encode(), now_s=1.0).accepted)

        class Loadout:
            profession_id = 2
            weapon_item_id = 10
            skill_ids = (13, 14)

        self.assertEqual(GatherActor.from_loadout(8, Loadout(), 0.0, 0.0).skill_ids, (13, 14))
        for broken in (
            {'profession_id': 2, 'weapon_item_id': 10},
            {'profession_id': 2, 'weapon_item_id': 10, 'skill_ids': 13},
            object(),
        ):
            with self.assertRaises(GatherServiceError):
                GatherActor.from_loadout(9, broken, 0.0, 0.0)


if __name__ == '__main__':
    unittest.main()
