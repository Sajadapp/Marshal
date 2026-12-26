"""Offline guest runner tests using synthetic records only."""
import unittest
import uuid
import validate_symlink_vm as vm


class GuestTests(unittest.TestCase):
    def test_guest_binding(self):
        machine = uuid.UUID(int=42)
        info = dict(id=str(machine), sid='test', model='Virtual Machine', product=1,
                    x64=True, admin=False, caption='Microsoft Windows 11 Pro')
        vm.check_guest(info, machine, 'test')
        for key, value in dict(id=str(uuid.UUID(int=41)), sid='other', model='PC', product=3,
                               x64=False, admin=True, caption='Windows Server').items():
            with self.assertRaises(RuntimeError):
                vm.check_guest({**info, key: value}, machine, 'test')

    def test_exact_execution_required(self):
        for case in vm.CASES:
            name = vm.PREFIX + case
            output = 'test ' + name + ' ... ' + chr(10).join(vm.MARKERS) + chr(10) + (
                'test result: ok. 1 passed; 0 failed; 0 ignored; 100 filtered out;')
            self.assertEqual(vm.classify(name, 0, output), 'passed')
            self.assertEqual(vm.classify(name, 101, 'FIXTURE_ERROR Some(1314)'), 'blocked-1314')
            for code, text in [(101, output), (0, ''), (0, output.replace(name, 'other')),
                               (0, output * 2), (0, output.replace('1 passed', '0 passed')),
                               (0, output.replace(vm.MARKERS[0], '') + vm.MARKERS[0]),
                               *((0, output.replace(m, '')) for m in vm.MARKERS)]:
                self.assertEqual(vm.classify(name, code, text), 'failed')
