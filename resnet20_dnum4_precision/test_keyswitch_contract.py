import unittest
from validate_results import validate_keyswitch_contract


class KeyswitchContractTests(unittest.TestCase):
    def fixed(self):
        shapes = ' '.join(f'q{q}:p{(q+3)//4}:d4' for q in range(19, 0, -1))
        return 'keyswitch_mode=fixed_dnum_dynamic_p configured_dnum=4 level_shapes= ' + shapes

    def test_all_levels_and_empty_digit_slots(self):
        shapes = validate_keyswitch_contract(self.fixed(), 'fixed_dnum_dynamic_p')
        self.assertEqual(shapes[0], (19, 5, 4))
        self.assertEqual(shapes[3], (16, 4, 4))
        self.assertEqual(shapes[7], (12, 3, 4))
        self.assertEqual(shapes[-1], (1, 1, 4))

    def test_initial_dnum_does_not_prove_constant_dnum(self):
        with self.assertRaises(ValueError):
            validate_keyswitch_contract(self.fixed().replace('q12:p3:d4', 'q12:p5:d3'), 'fixed_dnum_dynamic_p')

    def test_wrong_active_p(self):
        with self.assertRaises(ValueError):
            validate_keyswitch_contract(self.fixed().replace('q4:p1:d4', 'q4:p5:d4'), 'fixed_dnum_dynamic_p')

    def test_dnum_stays_fixed_when_q_is_smaller(self):
        with self.assertRaises(ValueError):
            validate_keyswitch_contract(self.fixed().replace('q1:p1:d4', 'q1:p1:d1'), 'fixed_dnum_dynamic_p')

    def test_missing_level(self):
        with self.assertRaises(ValueError):
            validate_keyswitch_contract(self.fixed().replace(' q7:p2:d4', ''), 'fixed_dnum_dynamic_p')

    def test_wrong_configured_dnum(self):
        with self.assertRaises(ValueError):
            validate_keyswitch_contract(self.fixed().replace('configured_dnum=4', 'configured_dnum=0'), 'fixed_dnum_dynamic_p')

    def test_missing_metadata_cannot_claim_dynamic(self):
        with self.assertRaises(ValueError):
            validate_keyswitch_contract('Q_primes: 1 2 3', 'fixed_dnum_dynamic_p')

    def test_explicit_legacy_schedule(self):
        text = 'keyswitch_mode=legacy_fixed_p configured_dnum=0 level_shapes= '
        text += ' '.join(f'q{q}:p5:d{(q+4)//5}' for q in range(19, 0, -1))
        shapes = validate_keyswitch_contract(text, 'legacy_fixed_p')
        self.assertEqual(shapes[-1], (1, 5, 1))
        with self.assertRaises(ValueError):
            validate_keyswitch_contract(text, 'fixed_dnum_dynamic_p')

    def test_historical_legacy_requires_explicit_mode(self):
        self.assertEqual(validate_keyswitch_contract('historical trace', 'legacy_fixed_p'), [])

    def adaptive(self):
        shapes = [(q, (q + (q+4)//5 - 1) // ((q+4)//5), (q+4)//5) for q in range(19, 0, -1)]
        return 'keyswitch_mode=adaptive_dnum_dynamic_p configured_dnum=4 level_shapes= ' + ' '.join(
            f'q{q}:p{p}:d{d}' for q, p, d in shapes)

    def test_adaptive_changes_dnum_and_allows_p_growth(self):
        shapes = validate_keyswitch_contract(self.adaptive(), 'adaptive_dnum_dynamic_p')
        self.assertIn((16, 4, 4), shapes)
        self.assertIn((15, 5, 3), shapes)
        self.assertIn((10, 5, 2), shapes)
        self.assertIn((5, 5, 1), shapes)
        self.assertEqual(shapes[-1], (1, 1, 1))

    def test_adaptive_cannot_use_fixed_schedule(self):
        with self.assertRaises(ValueError):
            validate_keyswitch_contract(self.fixed().replace('fixed_dnum_dynamic_p', 'adaptive_dnum_dynamic_p'),
                                        'adaptive_dnum_dynamic_p')

    def test_adaptive_rejects_infeasible_or_trailing_tokens(self):
        for text in (self.adaptive().replace('q15:p5:d3', 'q15:p5:d2'), self.adaptive() + ' junk'):
            with self.assertRaises(ValueError):
                validate_keyswitch_contract(text, 'adaptive_dnum_dynamic_p')


if __name__ == '__main__':
    unittest.main()
