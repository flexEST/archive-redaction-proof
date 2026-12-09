# Archive Redaction Proof

A read-only release gate for staged exports after a redaction pass. Use it when you have reviewed the intended replacement files and want to catch packaging mistakes, such as shipping an old copy under a new filename or forgetting to include a replacement. It runs locally with Python 3.9+ and uses only the standard library.

## Try the synthetic demo

```sh
python3 proof.py examples/policy.json examples/clean
python3 proof.py examples/policy.json examples/broken
```

The first command checks two files and passes. The second reports four findings: a missing replacement, a changed summary, and a single extra file that also matches the bytes of an excluded source file. All sample content is fabricated.

## Prepare a release

1. Stage an unpacked export in a separate directory, with no concurrent writers.
2. Outside it, write a UTF-8 JSON manifest with exactly two objects:
   - `allow`: map each expected export path to its lowercase SHA-256, calculated from an independently reviewed file. Every listed file is required; extras are rejected even if hidden.
   - `remove`: map each retired export path to the SHA-256 of the original bytes. Both the path and exact original bytes are rejected. Use a distinct retired path for an original replaced in-place; the original hash is checked anywhere in the tree.
3. Run `python3 proof.py manifest.json path/to/staged-export` before publishing. Paths use forward slashes relative to the root. Inspect the JSON `issues` array rather than inferring pass from the count of files.

For example, the digest of an empty file (available from `sha256sum` or `shasum -a 256`) can be pinned like this:

```json
{
  "allow": {"empty.txt": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
  "remove": {}
}
```

Exit codes: **0** passed, **1** findings, **2** invalid manifest or failed read. Symlinks and special entries are findings and are never treated as export files. Empty directories are otherwise allowed. Do not publish the private manifest; issue reports can contain filenames and hashes.

This checks exact bytes and declared paths, not whether something is genuinely anonymized. It cannot detect edited copies of originals by similarity, unknown sensitive content, or sensitive information encoded inside approved files. Keep the staging directory stable and trusted during the check.

## Test

```sh
python3 -B -m unittest -v
```
