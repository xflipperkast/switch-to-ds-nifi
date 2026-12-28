"""Opt-in, one-window NiFiTest lab control. Requires the existing sys-agent client.

Only the tested 22.1.0 WLAN build is supported. Stock is the default.
Start only from the corresponding NiFiTest or NiFiLocal confirmation screen.
If recovery cannot be verified, completely reboot the Switch before another trial.
"""
import argparse
from hashlib import sha256
import re
import time

WLAN = '0100000000000016'
BUILD = '366230C679A905171D2FF4AB6FD016F83B78A7B4' + '0'*24
WINDOW = 0x6a96c
ORIGINAL = '3e5e2016dc2500076056d6500f1e3554163e1156408d9ac3631cff4c63dca55f'
# One 2.4 GHz AP beacon-rate constant, in half-Mbps units. No other rates.
NORMAL, TRIAL = [(0x5280000a | (rate << 5)).to_bytes(4, 'little') for rate in (22, 2)]
WINDOWS = {
    'trial': ('numbered test', 20),
    'join': ('NiFiTest7, NiFiTest8 or NiFiTest9 30 s', 36),
    'local': ('NiFiLocal N9 open comparison 15 s', 20),
}


def locate(client):
    entries = client.process_list()['processes'].split(',')
    pids = [int(p, 16) for p, _, title in (row.partition(':') for row in entries)
            if title == WLAN]
    if len(pids) != 1:
        raise RuntimeError('Expected exactly one WLAN service')
    pid = pids[0]
    modules = client.command(f'debug modules 0x{pid:X} 2')['modules']
    match = re.fullmatch(r'0=(0x[0-9A-Fa-f]+)\+0x52E000:build=' + BUILD, modules)
    if not match:
        raise RuntimeError('Unsupported WLAN build')
    return pid, int(match[1], 16) + WINDOW


def check(client, target):
    if locate(client) != target:
        raise RuntimeError('WLAN service changed')
    buf = client.debug_read(*target, 64)
    if (buf[12:16] not in (NORMAL, TRIAL)
            or sha256(buf[:12]+NORMAL+buf[16:]).hexdigest() != ORIGINAL):
        raise RuntimeError('Unrecognized WLAN rate selection code')
    return buf[12:16]


def select_rate(client, target, *, restore):
    old, new = (TRIAL, NORMAL) if restore else (NORMAL, TRIAL)
    if check(client, target) != old:
        raise RuntimeError('Unexpected current rate')
    pid, start = target
    # sys-agent checks the existing word and thread positions before the
    # transaction. Never retry a write based on a missing response alone.
    result = client.command(f'debug patch-code 0x{start+12:X} {old.hex()} {new.hex()} pid=0x{pid:X}')
    if result.get('ok') != 'OK' or check(client, target) != new:
        raise RuntimeError('Rate verification failed')


def restore_normal(client, target):
    client.close()
    for attempt in range(10):
        try:
            if check(client, target) == TRIAL:
                select_rate(client, target, restore=True)
            if check(client, target) == NORMAL:
                return
        except (OSError, RuntimeError, KeyError):
            client.close()
            time.sleep(1.5)
    raise RuntimeError('RESTORE UNVERIFIED. Fully reboot the Switch before further use.')


def run(client, action):
    target = locate(client)
    if action == 'restore':
        restore_normal(client, target)
        return
    if check(client, target) != NORMAL:
        raise RuntimeError('Not at stock rate. Use restore or reboot.')
    if action == 'check':
        return
    if action not in WINDOWS:
        raise ValueError('Unknown action')
    for status in ('trace-status', 'watch-status'):
        if client.command('debug '+status).get('active') != '0':
            raise RuntimeError('Active debugger. Skipping trial.')
    try:
        select_rate(client, target, restore=False)
        print('1 Mbps selector verified. Starting one window. Keep this program open.', flush=True)
        client.click('A')
        client.close()
        time.sleep(WINDOWS[action][1])
    finally:
        restore_normal(client, target)


if __name__ == '__main__':
    from sysagent import SysAgentClient
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', help='Your Switch IP on the private development network')
    parser.add_argument('action', nargs='?', choices=['check', *WINDOWS, 'restore'], default='check')
    args = parser.parse_args()
    if args.action in WINDOWS:
        print('Temporary WLAN rate change in RAM. Wi-Fi will disconnect. A reboot may be needed.')
        label = WINDOWS[args.action][0]
        if args.action == 'local':
            print('Open radio test. Nearby devices may join and reach console services.')
        if input(f'Confirm the {label} prompt is visible. Type START to send A: ') != 'START':
            raise SystemExit('Cancelled')
    with SysAgentClient(args.host, timeout=3, retries=0) as client:
        run(client, args.action)
    print('Original WLAN rate selector verified.')
