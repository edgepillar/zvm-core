#!/usr/bin/env python3
"""Explicit test-only consumer override; never a production dependency update."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess

NODE = '86a254841276ede899b22379a9cdea4f9632465a'
BASE = '29e6d9b30be94de3772c850c7a1e9811585a8833'
PACKAGE = 'github.com/Zenoglyphs-VM/zvm-node/orderbook'
RECOVERY_TEST = 'TestCoreChunkReadFullClientRecovery'
REQUIRED_TESTS = {
    'TestFullClientDefaultPersistenceRecovery',
    'TestFullClientDefaultPersistenceRecovery/shipped-empty-message-passer-accepted',
    'TestFullClientSignedOrderRecovery',
    'TestFullClientSignedWriteBoundaryRecovery',
    'TestFullClientSignedRewindRecovery',
    RECOVERY_TEST,
    *(f'{RECOVERY_TEST}/{fault}' for fault in ('invalid-author', 'invalid-momentum', 'missing-table')),
}
MAX_RESULT_BYTES = 8 << 20
HELPER = 'orderbook/full_client_recovery_export_test.go'
WRAPPER = 'orderbook/full_client_recovery_test.go'
FIXTURES = ['core_chunk_read_export_test.go', 'core_chunk_read_recovery_test.go', 'core_empty_root_consumer_test.go']
BEFORE = b'\tstarted = true\n\tfmt.Println("owned_full_client_started " + fullClientDefaultsProfile)'
AFTER = b'\tstarted = true\n\tstartCoreChunkReadObserver(t, f, directory)\n\tfmt.Println("owned_full_client_started " + fullClientDefaultsProfile)'
REPLACE = b'replace github.com/Zenoglyphs-VM/zvm-core => ./zvm-core'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], timeout=20)


def changed_helper(raw):
    require(raw.count(BEFORE) == 1 and AFTER not in raw, 'Original helper insertion is not unique')
    raw = raw.replace(BEFORE, AFTER, 1)
    legacy = b'// AssertFullClientEmptyMessagePasserRefused freezes the real pinned-client\n'
    following = b'\n}\n\n// OwnedFullClientCLIArgs'
    require(raw.count(legacy) == 1 and raw.count(following) == 1, 'Compatibility helper boundaries changed')
    start = raw.index(legacy)
    end = raw.index(following, start)
    helper = raw[start:end]
    signature = b'func AssertFullClientEmptyMessagePasserRefused'
    observation = b'\tenvelope, err := e.GetPayload(ctx, *built.PayloadID)'
    require(helper.count(signature) == 1 and helper.count(observation) == 1, 'Compatibility helper changed')
    setup = helper[helper.index(signature):helper.index(observation)]
    setup = setup.replace(signature, b'func AssertCoreFullClientEmptyMessagePasserAccepted', 1)
    return (raw[:start] + b'// AssertCoreFullClientEmptyMessagePasserAccepted exercises the combined Core and owned Engine.\n'
            + setup + b'\tassertCoreFullClientEmptyMessagePasserAccepted(t, ctx, f, e, *built.PayloadID, hash, root)'
            + raw[end:])


def changed_wrapper(raw):
    before = (b'// shipped empty genesis remains a required separate compatibility refusal.\n'
              b'func TestFullClientDefaultPersistenceRecovery(t *testing.T) {\n'
              b'\tt.Run("shipped-empty-message-passer-refusal", orderbook.AssertFullClientEmptyMessagePasserRefused)')
    after = (b'// the separate empty MessagePasser case verifies accepted canonical execution.\n'
             b'func TestFullClientDefaultPersistenceRecovery(t *testing.T) {\n'
             b'\tt.Run("shipped-empty-message-passer-accepted", orderbook.AssertCoreFullClientEmptyMessagePasserAccepted)')
    require(raw.count(before) == 1, 'Default recovery compatibility case changed')
    return raw.replace(before, after, 1)


def module_override(raw, root):
    require(raw.count(REPLACE) == 1, 'Original module override differs')
    encoded = json.dumps(str(root.resolve())).encode('ascii')
    return raw.replace(REPLACE, b'replace github.com/Zenoglyphs-VM/zvm-core => ' + encoded, 1)


def check_results(path):
    with path.open('rb') as handle:
        raw = handle.read(MAX_RESULT_BYTES + 1)
    require(len(raw) <= MAX_RESULT_BYTES, 'Oversized candidate results')
    events = [json.loads(line) for line in raw.splitlines() if line.strip()]
    require(events and all(isinstance(event, dict) and event.get('Package') == PACKAGE for event in events),
            'Unexpected candidate result package')
    require(not any(event.get('Action') in ('fail', 'skip') for event in events),
            'A candidate recovery control failed or was skipped')
    completed = Counter(event.get('Test') for event in events if event.get('Action') == 'pass')
    started = Counter(event.get('Test') for event in events if event.get('Action') == 'run')
    require(completed[None] == 1, 'Missing unique candidate package pass')
    missing = sorted(name for name in REQUIRED_TESTS if started[name] != 1 or completed[name] != 1)
    require(not missing, 'Missing or repeated required recovery tests: ' + ', '.join(missing))
    print(json.dumps({'package': PACKAGE, 'verified_tests': sorted(REQUIRED_TESTS)}, sort_keys=True))


def prepare(core, node, output):
    core, node, output = [p.resolve(strict=True) for p in (core, node, output)]
    require(not any(output.iterdir()), 'Candidate output directory must be empty')
    require(git(node, 'rev-parse', 'HEAD').decode().strip() == NODE, 'Node source changed')
    gitlink = git(node, 'ls-tree', NODE, 'zvm-core').decode().strip()
    require(gitlink == '160000 commit '+BASE+'\tzvm-core', 'Actual production Core gitlink differs')
    require(not git(node, 'status', '--porcelain', '--untracked-files=all'), 'Node fixture checkout was already dirty')
    require(not git(core, 'status', '--porcelain', '--untracked-files=all'), 'Core candidate checkout was already dirty')
    original = {path: git(node, 'show', NODE+':'+path) for path in (HELPER, WRAPPER)}
    require(all((node/path).read_bytes() == raw for path, raw in original.items()),
            'Original consumer fixture changed before insertion')
    candidate = {HELPER: changed_helper(original[HELPER]), WRAPPER: changed_wrapper(original[WRAPPER])}
    pins = {}
    for path, raw in candidate.items():
        (node/path).write_bytes(raw)
        pins[path] = digest(raw)
    for name in FIXTURES:
        target = node/'orderbook'/name
        require(not target.exists(), 'Consumer fixture already exists')
        raw = (core/'scripts/core-consumer-fixtures'/name).read_bytes()
        with target.open('xb') as handle: handle.write(raw)
        pins['orderbook/'+name] = digest(raw)
    original_module = git(node, 'show', NODE+':go.mod')
    original_sum = git(node, 'show', NODE+':go.sum')
    with (output/'candidate.mod').open('xb') as handle:
        handle.write(module_override(original_module, core))
    with (output/'candidate.sum').open('xb') as handle:
        handle.write(original_sum)
    manifest = dict(schema=1, node=NODE, core=git(core,'rev-parse','HEAD').decode().strip(),
                    core_tree=git(core,'rev-parse','HEAD^{tree}').decode().strip(),
                    original_source_pins={path: digest(raw) for path, raw in original.items()},
                    source_pins=pins, test_only_override=True, production_gitlink_modified=False,
                    full_C02_N04_acceptance=False)
    with (output/'manifest.json').open('x') as handle: json.dump(manifest, handle, sort_keys=True, indent=2); handle.write('\n')
    verify(core, node, output)
    print(json.dumps(manifest, sort_keys=True))


def verify(core, node, output):
    core, node, output = [p.resolve(strict=True) for p in (core, node, output)]
    manifest = json.loads((output/'manifest.json').read_bytes())
    require(git(node,'rev-parse','HEAD').decode().strip() == manifest['node'] == NODE, 'Node source changed')
    require(git(core,'rev-parse','HEAD').decode().strip() == manifest['core'], 'Candidate source changed')
    require(git(core,'rev-parse','HEAD^{tree}').decode().strip() == manifest['core_tree'], 'Candidate tree changed')
    require(not git(core, 'status', '--porcelain', '--untracked-files=all'), 'Core candidate changed')
    require(git(node,'diff','--name-only').decode().splitlines() == sorted((HELPER, WRAPPER)),
            'Undeclared tracked consumer modification')
    require(git(node,'ls-files','--others','--exclude-standard').decode().splitlines() == sorted('orderbook/'+name for name in FIXTURES), 'Undeclared new consumer files')
    for path, change in ((HELPER, changed_helper), (WRAPPER, changed_wrapper)):
        original = git(node, 'show', NODE+':'+path)
        require((node/path).read_bytes() == change(original), 'Consumer source delta differs')
        require(digest(original) == manifest['original_source_pins'][path], 'Original consumer proof differs')
    for name in FIXTURES:
        require((node/'orderbook'/name).read_bytes() == (core/'scripts/core-consumer-fixtures'/name).read_bytes(), 'Copied consumer test differs')
    for name, value in manifest['source_pins'].items(): require(digest((node/name).read_bytes()) == value, 'Consumer source digest differs')
    original_module = git(node, 'show', NODE+':go.mod')
    original_sum = git(node, 'show', NODE+':go.sum')
    require((node/'go.mod').read_bytes() == original_module and (node/'go.sum').read_bytes() == original_sum, 'Production modules changed')
    require((output/'candidate.mod').read_bytes() == module_override(original_module, core),
            'Test module override differs')
    require((output/'candidate.sum').read_bytes() == original_sum, 'Pinned test module sums changed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'verify', 'check-results'])
    parser.add_argument('--core', type=Path)
    parser.add_argument('--node', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--log', type=Path)
    args = parser.parse_args()
    if args.mode == 'check-results':
        require(args.log is not None, 'Missing candidate result log')
        check_results(args.log)
    else:
        require(all(value is not None for value in (args.core, args.node, args.output)),
                'Missing explicit consumer root')
        function = prepare if args.mode == 'prepare' else verify
        function(args.core, args.node, args.output)


if __name__ == '__main__':
    main()
