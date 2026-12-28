"""No Switch, network or debugger access. Exercise the lab helper with a fake client."""
import unittest
from unittest.mock import patch

import trial_1mbps as lab


class Fake:
    def __init__(self):
        self.code = bytes(12)+lab.NORMAL+bytes(48)
        self.build = lab.BUILD
        self.commands = []
        self.clicked = False
        self.active = '0'
        self.fail_response = False
        self.fail_click = False
        self.unreachable = 0

    def process_list(self):
        if self.unreachable:
            self.unreachable -= 1
            raise TimeoutError
        return {'processes': '1:NA,4:'+lab.WLAN}

    def command(self, cmd):
        if cmd == 'debug modules 0x4 2':
            return {'modules':'0=0x200000+0x52E000:build='+self.build}
        if cmd.endswith('-status'):
            return {'active':self.active}
        _, _, addr, old, new, pid = cmd.split()
        assert int(addr,16) == 0x200000+lab.WINDOW+12 and pid=='pid=0x4'
        assert self.code[12:16].hex() == old
        self.commands.append(new)
        self.code=self.code[:12]+bytes.fromhex(new)+self.code[16:]
        if self.fail_response:
            self.fail_response=False
            raise TimeoutError
        return {'ok':'OK'}

    def debug_read(self, pid, address, length):
        assert (pid,address,length) == (4,0x200000+lab.WINDOW,64)
        return self.code

    def click(self, button):
        assert button == 'A' and self.code[12:16] == lab.TRIAL
        self.clicked=True
        self.unreachable=2
        if self.fail_click:
            raise TimeoutError

    def close(self):
        pass


class RateTests(unittest.TestCase):
    def setUp(self):
        self.client=Fake()
        for p in (patch.object(lab, 'ORIGINAL', lab.sha256(self.client.code).hexdigest()),
                  patch.object(lab.time, 'sleep')):
            p.start()
            self.addCleanup(p.stop)

    def test_check_only(self):
        lab.run(self.client,'check')
        self.assertFalse(self.client.commands or self.client.clicked)

    def test_preconditions(self):
        for attr, value in [('build','0'*64),('active','1'),('code',bytes(64))]:
            c=Fake()
            setattr(c,attr,value)
            with self.assertRaises(RuntimeError):
                lab.run(c,'trial')
            self.assertFalse(c.commands or c.clicked)

    def test_one_window(self):
        lab.run(self.client,'trial')
        self.assertTrue(self.client.clicked)
        self.assertEqual(self.client.commands,[lab.TRIAL.hex(),lab.NORMAL.hex()])

    def test_local_and_join_windows(self):
        for action, delay in [('local',20),('join',36)]:
            c=Fake()
            lab.time.sleep.reset_mock()
            lab.run(c, action)
            self.assertTrue(c.clicked)
            self.assertEqual(c.commands,[lab.TRIAL.hex(),lab.NORMAL.hex()])
            self.assertEqual(lab.time.sleep.call_args_list[0].args, (delay,))

    def test_lost_reply_and_click_error(self):
        for attr in ('fail_response','fail_click'):
            c=Fake()
            setattr(c,attr,True)
            with self.assertRaises(TimeoutError):
                lab.run(c,'trial')
            self.assertEqual(c.commands,[lab.TRIAL.hex(),lab.NORMAL.hex()])

    def test_restore_only(self):
        lab.run(self.client,'restore')
        self.assertFalse(self.client.commands)
        self.client.code=bytes(12)+lab.TRIAL+bytes(48)
        lab.run(self.client,'restore')
        self.assertEqual(self.client.commands,[lab.NORMAL.hex()])
        self.assertFalse(self.client.clicked)

    def test_lost_connection(self):
        target=lab.locate(self.client)
        self.client.unreachable=100
        with self.assertRaisesRegex(RuntimeError,'RESTORE UNVERIFIED'):
            lab.restore_normal(self.client,target)


if __name__ == '__main__':
    unittest.main()
