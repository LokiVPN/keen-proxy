"""CI-only behavioral contracts for admission and native package invocation."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import migrate
import verify_payload as verify


class MigrationContracts(unittest.TestCase):
    def test_missing_official_inputs_block_before_verification_or_vm(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root/'inputs.json'
            inputs.write_text(json.dumps({'release_run_id': None}))
            with patch.object(verify, 'admission'), patch.object(verify, 'verify', side_effect=AssertionError('verification must not run')), \
                 patch.dict(os.environ, GITHUB_OUTPUT=str(root/'outputs'), GITHUB_STEP_SUMMARY=str(root/'summary')), \
                 patch.object(sys, 'argv', ['verify_payload.py', '--inputs', str(inputs), '--work', str(root/'work')]):
                verify.main()
            self.assertIn('ready=false', (root/'outputs').read_text())
            self.assertFalse((root/'work/vm').exists())
            self.assertFalse((root/'work/payload').exists())
            self.assertFalse(json.loads((root/'work/evidence/blocked.json').read_text())['vm_started'])

    def test_old_or_invalid_candidate_identity_is_not_admitted(self):
        valid = {'source': 'a'*40, 'tag_object': 'b'*40, 'draft_release_id': 123}
        self.assertEqual(verify.candidate_identity(valid), ('a'*40, 'b'*40, 123))
        for key, value in [('source', 'dec54b40de04790aefb36494e8cd32578fa58059'),
                           ('tag_object', 'd983590a2781c6427eb46b1c1f80cf2633aec911'),
                           ('source', None), ('tag_object', 'invalid'), ('draft_release_id', True)]:
            with self.assertRaises(verify.Rejected):
                verify.candidate_identity({**valid, key: value})

    def test_official_package_inventory_includes_both_formats(self):
        names = verify.expected_assets()
        self.assertEqual(len(names), 38)
        for fmt in ('ipk', 'apk'):
            self.assertIn('keenproxy_0.18.0_arm64.'+fmt, names)
            self.assertIn('keenproxy_0.17.0_arm64.'+fmt, verify.OLD_FILES)

    def test_native_installers_receive_exact_local_packages(self):
        self.assertEqual(migrate.package_command('ipk', '/verified/candidate.ipk'),
                         'opkg install /verified/candidate.ipk')
        self.assertEqual(migrate.package_command('ipk', '/verified/previous.ipk', True),
                         'opkg --force-downgrade install /verified/previous.ipk')
        self.assertEqual(migrate.package_command('apk', '/verified/candidate.apk'),
                         'apk add --allow-untrusted /verified/candidate.apk')
        for fmt, path in [('unknown', '/verified/file'), ('ipk', 'relative.ipk')]:
            with self.assertRaises(verify.Rejected):
                migrate.package_command(fmt, path)


if __name__ == '__main__':
    unittest.main()
