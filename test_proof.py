import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class ProofCLI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.out = self.base / 'export'
        self.out.mkdir()
        self.policy = self.base / 'policy.json'

    def write_policy(self, allow=None, remove=None):
        self.policy.write_text(json.dumps({'allow': allow or {}, 'remove': remove or {}}))

    def run_cli(self, policy=None, path=None):
        return subprocess.run([sys.executable, str(HERE / 'proof.py'),
                               str(policy or self.policy), str(path or self.out)],
                              text=True, capture_output=True, timeout=5)

    def issues(self, result, status=1):
        self.assertEqual(result.returncode, status, result.stderr)
        return {(row['code'], row['path']) for row in json.loads(result.stdout)['issues']}

    def test_shipped_examples(self):
        policy = HERE / 'examples' / 'policy.json'
        clean = self.run_cli(policy, HERE / 'examples' / 'clean')
        self.assertEqual(self.issues(clean, 0), set())
        broken = self.run_cli(policy, HERE / 'examples' / 'broken')
        self.assertEqual(self.issues(broken), {
            ('missing_allowed_file', 'images/card.txt'),
            ('removed_content_present', 'renamed-original.txt'),
            ('unexpected_file', 'renamed-original.txt'),
            ('checksum_mismatch', 'summary.txt'),
        })

    def test_catches_old_bytes_even_under_allowed_filename(self):
        self.write_policy({'fixed.txt': sha('sanitized')}, {'original.txt': sha('original')})
        (self.out / 'fixed.txt').write_text('original')
        self.assertEqual(self.issues(self.run_cli()), {
            ('checksum_mismatch', 'fixed.txt'), ('removed_content_present', 'fixed.txt'),
        })

    def test_removed_name_fails_even_with_changed_bytes(self):
        self.write_policy(remove={'retired.txt': sha('original')})
        p = self.out / 'retired.txt'
        p.write_text('different')
        self.assertEqual(self.issues(self.run_cli()), {('removed_path_present', 'retired.txt')})
        self.assertEqual(p.read_text(), 'different')

    def test_empty_policy_does_not_allow_hidden_extras(self):
        self.write_policy()
        (self.out / '.hidden').write_text('leftover')
        self.assertEqual(self.issues(self.run_cli()), {('unexpected_file', '.hidden')})

    def test_required_file_cannot_be_a_directory(self):
        self.write_policy({'wanted': sha('')})
        (self.out / 'wanted').mkdir()
        self.assertEqual(self.issues(self.run_cli()), {('missing_allowed_file', 'wanted')})

    def test_symlink_subtree_is_not_visited(self):
        self.write_policy()
        (self.base / 'do-not-read').mkdir()
        (self.base / 'do-not-read' / 'outside.txt').write_text('outside')
        try:
            (self.out / 'linked').symlink_to(self.base / 'do-not-read', target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        self.assertEqual(self.issues(self.run_cli()), {('unsupported_link', 'linked')})

    def test_symlink_as_root_is_refused(self):
        self.write_policy()
        other = self.base / 'linked-root'
        try:
            other.symlink_to(self.out, target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        result = self.run_cli(path=other)
        self.assertEqual(result.returncode, 2)
        self.assertIn('real directory', json.loads(result.stderr)['error'])

    def test_manifest_errors(self):
        for allow in [{'../outside': sha('')}, {'nested//typo': sha('')},
                      {'bad': 'not-a-hash'}, {'x': sha(''), 'x/child': sha('')}]:
            with self.subTest(allow=allow):
                self.write_policy(allow)
                result = self.run_cli()
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, '')
                self.assertIn('error', json.loads(result.stderr))

    def test_duplicate_json_keys_cannot_override_reviewed_policy(self):
        self.policy.write_text('{"allow":{},"allow":{},"remove":{}}')
        result = self.run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn('duplicate key', json.loads(result.stderr)['error'])

    def test_issue_order_is_independent_of_directory_creation_order(self):
        self.write_policy({'q': sha(''), 'b': sha('')})
        for name in ('z', 'a'):
            (self.out / name).touch()
        result = self.run_cli()
        self.assertEqual(result.returncode, 1)
        self.assertEqual([x['path'] for x in json.loads(result.stdout)['issues']], ['a', 'b', 'q', 'z'])


if __name__ == '__main__':
    unittest.main()
