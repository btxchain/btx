import os
import unittest
from unittest.mock import patch

from btx_cryptocore.recovery import RecoveryError, inspect_operation
from policy_fixtures import Fixture


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.close)
        self.f.policy.reserve(self.f.request(), actor_id='agent1')
        self.args = {'operation_id': 'operation1', 'actor_id': 'agent1'}

    def inspect(self, **changes):
        return inspect_operation(str(self.f.path / 'policy.sqlite'), **{**self.args, **changes})

    def test_provider_outage_preserves_signed_record_and_budget(self):
        self.f.approve_all()
        self.f.policy.begin_sign('operation1', actor_id='agent1')
        self.f.policy.complete_sign('operation1', actor_id='agent1',
                                   result={'operation_id': 'operation1', 'hex': '00', 'broadcast': False})
        previous = self.f.policy.status('operation1', actor_id='agent1')
        with patch.object(self.f.backend, 'service_evidence', side_effect=RuntimeError('provider down')):
            result = self.inspect()
        self.assertEqual(result['state'], 'SIGNED')
        self.assertEqual(result['stored_result']['hex'], '00')
        self.assertEqual(result['verification'], 'UNVERIFIED_STORED_COPY')
        self.assertFalse(result['state_modified'])
        self.assertEqual(previous, self.f.policy.status('operation1', actor_id='agent1'))

    def test_unknown_outcome_does_not_become_retryable(self):
        self.f.approve_all()
        self.f.policy.begin_sign('operation1', actor_id='agent1')
        self.f.policy.mark_unknown('operation1', actor_id='agent1')
        result = self.inspect()
        self.assertEqual(result['state'], 'UNKNOWN')
        self.assertIsNone(result['stored_result'])
        self.assertFalse(result['new_authorization'])

    def test_actor_mismatch_and_unsafe_database_rejected(self):
        with self.assertRaises(RecoveryError):
            self.inspect(actor_id='other')
        os.chmod(self.f.path / 'policy.sqlite', 0o644)
        with self.assertRaises(RecoveryError):
            self.inspect()
        os.chmod(self.f.path / 'policy.sqlite', 0o600)


if __name__ == '__main__':
    unittest.main()
