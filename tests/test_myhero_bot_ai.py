import unittest

from server.myhero_bot_ai import BotPolicy, ServerBot


class BotDecisionTests(unittest.TestCase):
    def bot(self, position=(10., 4., 0.)):
        return ServerBot(70001, position, BotPolicy(6., 2., 800))

    def tick(self, bot, now, position=(0., 4., 0.), *, alive=True, floor=None):
        return bot.step(now, target_id=1, target_position=position,
                        target_alive=alive,
                        walk_step=floor or (lambda old, x, z: old[1]))

    def test_chases_then_stops_and_attacks_with_cooldown(self):
        bot = self.bot()
        self.assertEqual(self.tick(bot, 1000), ())
        attacked = []
        stopped = []
        for now in range(1100, 4001, 100):
            for action in self.tick(bot, now):
                if action.kind == 'attack': attacked.append(now)
                if action.kind == 'stop': stopped.append(now)
        self.assertAlmostEqual(bot.position[0], 2)
        self.assertEqual(len(stopped), 1)
        self.assertGreaterEqual(len(attacked), 2)
        self.assertTrue(all(b - a >= 800 for a, b in zip(attacked, attacked[1:])))

    def test_retargets_after_player_moves_and_uses_bounded_steps_after_stall(self):
        bot = self.bot()
        self.tick(bot, 1000)
        first, = self.tick(bot, 1100)
        self.assertLess(first.target[0], first.start[0])
        second, = self.tick(bot, 100000, (20., 4., 0.))
        self.assertGreater(second.target[0], second.start[0])
        self.assertLessEqual(second.target[0] - second.start[0], 1.200001)

    def test_collision_blocks_walk_and_steering_can_choose_clear_side(self):
        bot = self.bot()
        self.tick(bot, 1000)
        self.assertEqual(self.tick(bot, 1100, floor=lambda *args: None), ())
        move, = self.tick(bot, 1200, floor=lambda old, x, z: 4. if z > .1 else None)
        self.assertEqual(move.kind, 'move')
        self.assertGreater(move.target[2], .1)
        stop, = self.tick(bot, 1300, floor=lambda *args: None)
        self.assertEqual(stop.kind, 'stop')

    def test_no_attack_on_dead_or_vertically_separated_player(self):
        bot = self.bot((1., 4., 0.))
        self.tick(bot, 1000)
        self.assertEqual(self.tick(bot, 1100, (0., 20., 0.)), ())
        self.assertEqual(self.tick(bot, 1200, alive=False), ())
        bot.alive = False
        self.assertEqual(self.tick(bot, 1300), ())

    def test_melee_attack_does_not_cross_a_wall(self):
        bot = self.bot((1., 4., 0.))
        self.tick(bot, 1000)
        self.assertEqual(self.tick(bot, 1100, floor=lambda *args: None), ())
        self.assertEqual(self.tick(bot, 1200)[0].kind, 'attack')

    def test_dead_target_stops_movement_once(self):
        bot = self.bot()
        self.tick(bot, 1000)
        self.tick(bot, 1100)
        self.assertEqual(self.tick(bot, 1200, alive=False)[0].kind, 'stop')
        self.assertEqual(self.tick(bot, 1300, alive=False), ())

    def test_bad_clock_coordinates_and_collision_data_do_not_make_commands(self):
        with self.assertRaises(ValueError): BotPolicy(0, 2, 800)
        with self.assertRaises(ValueError): self.bot((float('nan'), 0, 0))
        bot = self.bot()
        self.tick(bot, 1000)
        with self.assertRaises(ValueError): self.tick(bot, 999)
        with self.assertRaises(ValueError): self.tick(bot, 1100, floor=lambda *args: float('nan'))


if __name__ == '__main__':
    unittest.main()
