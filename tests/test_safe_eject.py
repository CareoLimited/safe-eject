#!/usr/bin/env python3
"""
SafeEject unit and integration tests
"""

import unittest
import json
import io
import os
import plistlib
import signal
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock, patch

import safe_eject


class IsolatedTestCase(unittest.TestCase):
    """No test may run a real command, send a signal or read real disk info."""

    def setUp(self):
        for target in ('subprocess.run', 'subprocess.Popen', 'os.kill', 'os.statvfs', 'os.listdir', 'os.path.exists', 'os.path.ismount'):
            patcher = patch('safe_eject.' + target, side_effect=AssertionError('Real call blocked: ' + target))
            mock = patcher.start()
            self.addCleanup(patcher.stop)
            setattr(self, target.replace('.', '_'), mock)
        patcher = patch('safe_eject.os.path.realpath', side_effect=lambda path: path)
        patcher.start()
        self.addCleanup(patcher.stop)


class TestProcessClassification(IsolatedTestCase):
    def test_ai_processes(self):
        cat_id, label, is_sys = safe_eject.classify_process("Claude", 2048)
        self.assertEqual(cat_id, "ai")
        self.assertFalse(is_sys)

        cat_id, _, _ = safe_eject.classify_process("cursor-agent", 3000)
        self.assertEqual(cat_id, "ai")

        cat_id, _, _ = safe_eject.classify_process("SkyComputerUseService", 4000)
        self.assertEqual(cat_id, "ai")

    def test_dev_processes(self):
        cat_id, _, is_sys = safe_eject.classify_process("node", 1234)
        self.assertEqual(cat_id, "dev")
        self.assertFalse(is_sys)

        cat_id, _, _ = safe_eject.classify_process("python3", 5678)
        self.assertEqual(cat_id, "dev")

        cat_id, _, _ = safe_eject.classify_process("git", 9999)
        self.assertEqual(cat_id, "dev")

    def test_terminal_processes(self):
        cat_id, _, _ = safe_eject.classify_process("zsh", 4321)
        self.assertEqual(cat_id, "terminal")

        cat_id, _, _ = safe_eject.classify_process("bash", 4322)
        self.assertEqual(cat_id, "terminal")

    def test_system_processes(self):
        cat_id, _, is_sys = safe_eject.classify_process("mds", 88)
        self.assertEqual(cat_id, "system")
        self.assertTrue(is_sys)

        cat_id, _, is_sys = safe_eject.classify_process("fseventsd", 99)
        self.assertTrue(is_sys)

        # PID <= 100 always counts as a system process
        cat_id, _, is_sys = safe_eject.classify_process("unknown_daemon", 12)
        self.assertTrue(is_sys)

    def test_short_keywords_do_not_match_inside_words(self):
        cases = {"Google Chrome": "app", "Photoshop": "app", "Safari": "app",
                 "Cursor Helper (Renderer)": "ai", "LM Studio": "ai", "zsh": "terminal",
                 "python3.12": "dev", "com.docker.backend": "dev", "git-remote-https": "dev",
                 "QuickLookUIService": "system"}
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(safe_eject.classify_process(name, 5000)[0], expected)


    def test_only_programs_that_come_with_macos_count_as_macos(self):
        cases = {'/Applications/Path Finder.app/Contents/MacOS/Path Finder': False,
                 '/Applications/Foo.app/Contents/PlugIns/QuickLook.appex/Contents/MacOS/QuickLook': False,
                 '/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder': True,
                 '/usr/libexec/securityd': True, '/sbin/launchd': True, 'mds_stores': True}
        for executable, expected in cases.items():
            with self.subTest(executable=executable):
                name = safe_eject.display_name(executable)
                self.assertEqual(safe_eject.classify_process(name, 5000, executable)[2], expected)
        self.assertFalse(safe_eject.classify_process('agent', 90, '/Library/Vendor/agent')[2])


    def test_background_parts_of_macos_are_recognized_by_their_place(self):
        cases = {'/System/Library/PrivateFrameworks/PhotoLibraryServices.framework/Versions/A/Support/photolibraryd': 'system',
                 '/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/'
                 'Contents/MacOS/com.apple.WebKit.WebContent': 'system',
                 '/usr/libexec/mediaanalysisd': 'system', '/usr/libexec/sftp-server': 'copy',
                 '/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/bin/ruby': 'dev',
                 '/System/Library/CoreServices/Applications/Keychain Access.app/Contents/MacOS/Keychain Access': 'app',
                 '/System/Applications/Preview.app/Contents/MacOS/Preview': 'app', '/usr/bin/less': 'app',
                 '/Applications/Tool.app/Contents/MacOS/photolibraryd': 'app'}
        for executable, expected in cases.items():
            with self.subTest(executable=executable):
                name = safe_eject.display_name(executable)
                self.assertEqual(safe_eject.classify_process(name, 5000, executable)[0], expected)


class TestProcessOrigin(IsolatedTestCase):
    def test_display_name(self):
        self.assertEqual(safe_eject.display_name('/Users/me/.local/share/claude/versions/2.1.3'), 'claude')
        self.assertEqual(safe_eject.display_name('-zsh'), 'zsh')
        self.assertEqual(safe_eject.display_name('/opt/homebrew/bin/node'), 'node')

    def test_app_name_uses_the_outermost_bundle(self):
        path = '/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)'
        self.assertEqual(safe_eject.app_name(path), 'Cursor')
        self.assertIsNone(safe_eject.app_name('/opt/homebrew/bin/node'))

    def test_origin_skips_shells_and_finds_the_app(self):
        table = {
            500: (400, '/opt/homebrew/bin/node'),
            400: (300, '/Users/me/.local/share/claude/versions/2.1.3'),
            300: (200, '-zsh'),
            200: (100, '/usr/bin/login'),
            100: (1, '/Applications/iTerm.app/Contents/MacOS/iTerm2'),
        }
        self.assertEqual(safe_eject.describe_origin(500, table), {'app': 'iTerm', 'own_app': False, 'parent': 'claude'})
        self.assertEqual(safe_eject.describe_origin(300, table), {'app': 'iTerm', 'own_app': False, 'parent': None})
        self.assertEqual(safe_eject.describe_origin(100, table), {'app': 'iTerm', 'own_app': True, 'parent': None})

    def test_tool_inside_its_own_app_reports_the_app_it_runs_in(self):
        table = {
            700: (300, '/Volumes/X/claude-code/2.1.304/abc/claude.app/Contents/MacOS/claude'),
            300: (100, '-zsh'),
            100: (1, '/Applications/iTerm.app/Contents/MacOS/iTerm2'),
            800: (900, '/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper'),
            900: (1, '/Applications/Claude.app/Contents/MacOS/Claude'),
        }
        self.assertEqual(safe_eject.describe_origin(700, table), {'app': 'iTerm', 'own_app': False, 'parent': None})
        self.assertEqual(safe_eject.describe_origin(800, table), {'app': 'Claude', 'own_app': True, 'parent': None})
        # A tool shipped inside another app is not "part of" that app
        table[650] = (300, '/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/'
                           'Versions/3.9/Resources/Python.app/Contents/MacOS/Python')
        self.assertEqual(safe_eject.describe_origin(650, table), {'app': 'iTerm', 'own_app': False, 'parent': None})
        # A process started by such a tool names the tool and the app it runs in
        table[600] = (700, '/opt/homebrew/bin/python3.12')
        self.assertEqual(safe_eject.describe_origin(600, table), {'app': 'iTerm', 'own_app': False, 'parent': 'claude'})

    def test_origin_survives_missing_and_looping_entries(self):
        self.assertEqual(safe_eject.describe_origin(42, {}), {'app': None, 'own_app': False, 'parent': None})
        loop = {10: (11, '/bin/a'), 11: (10, '/bin/b')}
        self.assertEqual(safe_eject.describe_origin(10, loop)['parent'], 'b')

    def test_lock_kinds(self):
        cases = [(('cwd', 'DIR', '/Volumes/T/a'), 'cwd'), (('txt', 'REG', '/Volumes/T/bin', '/Volumes/T/bin'), 'program'),
                 (('txt', 'REG', '/Volumes/T/lib/libfoo.dylib'), 'program'),
                 (('txt', 'REG', '/Volumes/T/AppSupport/Cookies'), 'mapped'),
                 (('txt', 'REG', '/Volumes/T/AppSupport/state.db'), 'database'),
                 (('4', 'REG', '/Volumes/T/db.sqlite-wal'), 'database'), (('5', 'DIR', '/Volumes/T/src'), 'directory'),
                 (('6', 'REG', '/Volumes/T/a.txt'), 'file')]
        for args, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(safe_eject.lock_kind(*args), expected)


class TestVolumeListing(IsolatedTestCase):
    def test_list_all_volumes(self):
        info = {'VolumeName': 'Test Disk', 'TotalSize': 1000, 'FreeSpace': 500,
                'Internal': False, 'DeviceIdentifier': 'disk99s1'}

        def command(args, **kwargs):
            if args == ['mount']:
                return subprocess.CompletedProcess(args, 0, '/dev/disk99s1 on /Volumes/Test (apfs, local)\n')
            if args[:3] == ['diskutil', 'info', '-plist']:
                return subprocess.CompletedProcess(args, 0, plistlib.dumps(info))
            raise AssertionError('Unexpected command: ' + repr(args))

        self.subprocess_run.side_effect = command
        self.os_listdir.side_effect = None
        self.os_listdir.return_value = []
        with patch('safe_eject.os.path.exists', side_effect=lambda p: p in ('/', '/Volumes', '/Volumes/Test')):
            vols = safe_eject.list_all_volumes()
        self.assertIsInstance(vols, list)
        self.assertGreater(len(vols), 0)

        # At least one volume is / or under /Volumes/
        mount_points = [v["mount_point"] for v in vols]
        self.assertTrue(any(mp.startswith("/Volumes/") or mp == "/" for mp in mount_points))

        sample = vols[0]
        for key in ["name", "mount_point", "fs_type", "total_size", "used_percent"]:
            self.assertIn(key, sample)


    def test_network_shares_are_not_listed_or_even_touched(self):
        mounts = ('/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n'
                  '//alex@nas._smb._tcp.local/Photos on /Volumes/Photos (smbfs, nodev, nosuid, mounted by alex)\n'
                  'nas:/export on /Volumes/Export (old) (nfs)\n'
                  '/dev/disk9s1 on /Volumes/Card (copy) (exfat, local, nodev, nosuid, noowners)\n')
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess([], 0, mounts)
        self.os_listdir.side_effect = None
        self.os_listdir.return_value = ['Photos', 'Export (old)', 'Card (copy)']
        self.os_path_exists.side_effect = lambda path: self.assertNotIn(path, ('/Volumes/Photos', '/Volumes/Export (old)')) or True
        with patch('safe_eject.get_volume_info', side_effect=lambda path: {'name': path, 'mount_point': path}):
            self.assertEqual([v['mount_point'] for v in safe_eject.list_all_volumes()], ['/', '/Volumes/Card (copy)'])

    def test_macfuse_mounts_are_only_listed_when_they_are_on_a_disk(self):
        for source, fs_type, network in (('me@nas:/photos', 'macfuse', True), ('me@nas:', 'osxfuse', True),
                                         ('/dev/disk4s1', 'macfuse', False), ('/dev/disk4s1', 'exfat', False),
                                         ('//me@nas/share', 'smbfs', True)):
            with self.subTest(source=source, fs_type=fs_type):
                self.assertEqual(safe_eject.is_network_mount(source, fs_type), network)

    def test_disks_with_the_same_name_can_be_told_apart(self):
        mounts = ['/Volumes/Backup', '/Volumes/Backup 1']

        def command(args, **kwargs):
            if args == ['mount']:
                return subprocess.CompletedProcess(args, 0, ''.join(f'/dev/disk9s1 on {m} (apfs, local)\n' for m in mounts))
            name = 'Macintosh HD' if args[-1] == '/' else 'Backup'
            return subprocess.CompletedProcess(args, 0, plistlib.dumps({'VolumeName': name, 'VolumeUUID': 'U', 'Internal': False}))

        self.subprocess_run.side_effect = command
        self.os_listdir.side_effect = None
        self.os_listdir.return_value = []
        with patch('safe_eject.os.path.exists', side_effect=lambda path: not path.startswith('/System')):
            volumes = safe_eject.list_all_volumes()
            self.assertEqual([v['name'] for v in volumes], ['Backup', 'Backup 1', 'Macintosh HD'])
            self.assertEqual(volumes[0]['uuid'], 'U')
            # The one that is left must not take over the name of the one that was ejected
            mounts.pop(0)
            self.assertEqual([v['name'] for v in safe_eject.list_all_volumes()], ['Backup 1', 'Macintosh HD'])

    def test_hidden_mounts_and_network_shares_are_left_out_without_touching_them(self):
        mounts = ('/dev/disk9s1 on /Volumes/Test (old) (apfs, local, nodev)\n'
                  '//me@nas/share on /Volumes/share (smbfs, nodev, nosuid, mounted by me)\n'
                  '/dev/disk8s2 on /Volumes/.timemachine/ABC/2026-12-01.backup (apfs, local, read-only)\n'
                  '/dev/disk8s3 on /Volumes/Snapshot (apfs, local, nobrowse)\n')

        def command(args, **kwargs):
            self.assertIn('timeout', kwargs)
            if args == ['mount']:
                return subprocess.CompletedProcess(args, 0, mounts)
            return subprocess.CompletedProcess(args, 0, plistlib.dumps({'VolumeName': args[-1], 'Internal': False}))

        self.subprocess_run.side_effect = command
        self.os_listdir.side_effect = None
        self.os_listdir.return_value = ['Test (old)', 'share', '.timemachine', 'Snapshot']
        touched = []
        with patch('safe_eject.os.path.exists', side_effect=lambda p: touched.append(p) or True), \
                patch('safe_eject.os.path.ismount', side_effect=lambda p: touched.append(p) or True):
            volumes = safe_eject.list_all_volumes()
        self.assertEqual([v['mount_point'] for v in volumes], ['/Volumes/Test (old)', '/'])
        for hidden in ('share', 'timemachine', 'Snapshot'):
            self.assertNotIn(hidden, ' '.join(touched))


class TestHttpHandlerDirect(IsolatedTestCase):
    shutdown = Mock()

    def _execute_request(self, method: str, path: str, body: bytes = b"{}", headers=None, backend=None):
        handler = object.__new__(safe_eject.SafeEjectHandler)
        handler.server = SimpleNamespace(server_address=('127.0.0.1', 5005),
                                         allowed_hosts={'localhost', '127.0.0.1'}, csrf_token='test-token', shutdown=self.shutdown,
                                         backend=backend or safe_eject.LiveBackend())
        handler.command = method
        handler.path = path
        handler.requestline = f"{method} {path} HTTP/1.1"
        handler.request_version = "HTTP/1.1"
        handler.headers = {'Host': '127.0.0.1:5005', 'Content-Length': str(len(body)),
                           'Content-Type': 'application/json', 'X-SafeEject-Token': 'test-token'}
        handler.headers.update(headers or {})
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()

        if method == "GET":
            handler.do_GET()
        elif method == "POST":
            handler.do_POST()
        elif method == 'OPTIONS':
            handler.do_OPTIONS()
        elif method == 'HEAD':
            handler.do_HEAD()

        handler.wfile.seek(0)
        output = handler.wfile.read().decode("utf-8", errors="replace")
        return output

    def test_a_page_that_leaves_during_a_scan_is_not_an_error(self):
        for error in (BrokenPipeError, ConnectionResetError):
            handler = object.__new__(safe_eject.SafeEjectHandler)
            handler.client_address = ('127.0.0.1', 1)
            handler.server = SimpleNamespace(server_address=('127.0.0.1', 5005), allowed_hosts={'127.0.0.1'}, csrf_token='test-token',
                                             backend=safe_eject.DemoBackend())
            handler.rfile = io.BytesIO(b'GET /api/volumes HTTP/1.1\r\nHost: 127.0.0.1:5005\r\nX-SafeEject-Token: test-token\r\n\r\n')
            handler.wfile = Mock()
            handler.wfile.write.side_effect = error
            with self.subTest(error=error):
                handler.handle()
                handler.wfile.write.assert_called()

    def test_api_status(self):
        out = self._execute_request("GET", "/api/status")
        self.assertIn("200 OK", out)
        self.assertIn("Cache-Control: no-cache, no-store, must-revalidate", out)
        self.assertIn('"status": "running"', out)
        self.assertIn('"demo": false', out)

    def test_api_volumes(self):
        with patch('safe_eject.list_all_volumes', return_value=[]):
            out = self._execute_request("GET", "/api/volumes")
        self.assertIn("200 OK", out)
        self.assertIn('"volumes":', out)

    def test_api_locks_missing_param(self):
        out = self._execute_request("GET", "/api/locks")
        self.assertIn("400 Bad Request", out)

    def test_reading_needs_the_token_too_and_nothing_hands_it_out(self):
        paths = ('/api/session', '/api/volumes', '/api/locks?volume=/Volumes/Test', '/api/spotlight?volume=/Volumes/Test')
        for path in paths:
            for token in ('', 'wrong', '\u015f'):
                with self.subTest(path=path, token=token):
                    out = self._execute_request('GET', path, headers={'X-SafeEject-Token': token})
                    self.assertIn('403 Forbidden', out)
                    self.assertNotIn('test-token', out)
        # The launcher asks for the status to see whether SafeEject is already running
        self.assertIn('200 OK', self._execute_request('GET', '/api/status', headers={'X-SafeEject-Token': ''}))
        self.subprocess_run.assert_not_called()

    def test_no_page_can_frame_the_dashboard(self):
        out = self._execute_request('GET', '/api/status')
        self.assertIn('X-Frame-Options: DENY', out)
        self.assertIn("Content-Security-Policy: frame-ancestors 'none'", out)

    def test_requests_from_other_places_are_rejected(self):
        self.assertNotIn('Access-Control-Allow-Origin', self._execute_request('GET', '/api/status'))
        for headers in ({'Host': 'attacker.example:5005'}, {'Origin': 'https://attacker.example'},
                        {'Host': '127.0.0.1:5006'}, {'Origin': 'null'}, {'Sec-Fetch-Site': 'cross-site'}):
            with self.subTest(headers=headers):
                for method, path in (('GET', '/api/status'), ('HEAD', '/index.html')):
                    out = self._execute_request(method, path, headers=headers)
                    self.assertIn('403 Forbidden', out)
                self.assertTrue(out.endswith('\r\n\r\n'), 'an answer to HEAD has no body')

    def test_cross_origin_post_and_preflight_are_rejected(self):
        with patch('safe_eject.terminate_process') as terminate:
            for method in ('POST', 'OPTIONS'):
                out = self._execute_request(method, '/api/kill', b'{"pid":99999}',
                                            {'Origin': 'https://untrusted.example', 'Content-Type': 'text/plain'})
                self.assertIn('403 Forbidden', out)
            terminate.assert_not_called()

    def test_post_requires_token_and_json(self):
        for headers, status in (({'X-SafeEject-Token': ''}, '403 Forbidden'),
                                ({'X-SafeEject-Token': 'wrong'}, '403 Forbidden'),
                                ({'X-SafeEject-Token': 'ş'}, '403 Forbidden'),
                                ({'Content-Type': 'text/plain'}, '415 Unsupported Media Type')):
            with self.subTest(headers=headers):
                self.assertIn(status, self._execute_request('POST', '/api/kill', b'{"pid":99999}', headers))

    def kill(self, locks, headers=None, **body):
        body = {'pid': 99999, 'volume': '/Volumes/Test', 'started': 'Mon', **body}
        with patch('safe_eject.get_disk_locks', side_effect=locks), \
                patch('safe_eject.terminate_process', return_value=safe_eject.QuitResult(True, 'closed')) as terminate:
            return self._execute_request('POST', '/api/kill', json.dumps(body).encode(), headers), terminate

    def test_valid_same_origin_post(self):
        out, terminate = self.kill([[{'pid': 99999, 'started': 'Mon'}]], {'Origin': 'http://127.0.0.1:5005'}, force=True)
        self.assertIn('200 OK', out)
        terminate.assert_called_once_with(99999, force=True, started='Mon')

    def test_only_a_program_that_uses_the_disk_can_be_closed(self):
        cases = [([[]], '"reason": "changed"'), ([[{'pid': 99999, 'started': 'Tue'}]], '"reason": "changed"'),
                 ([[{'pid': 5, 'started': 'Mon'}]], '"reason": "changed"'),
                 ([safe_eject.LockScanError('mock failure')], '503 Service Unavailable')]
        for locks, expected in cases:
            with self.subTest(locks=locks):
                out, terminate = self.kill(locks)
                self.assertIn(expected, out)
                terminate.assert_not_called()

    def test_invalid_json_and_body_lengths(self):
        for body in (b'[]', b'null', b'123', b'"value"', b'{', b'\xff', b'[' * 1100 + b']' * 1100):
            with self.subTest(body=body):
                self.assertIn('400 Bad Request', self._execute_request('POST', '/api/kill', body))
        for length in ('-1', 'bad', '0', '999999'):
            with self.subTest(length=length):
                out = self._execute_request('POST', '/api/kill', headers={'Content-Length': length})
                # Python 3.13 renamed 413's reason phrase, so only the code is checked
                self.assertIn('HTTP/1.0 413 ' if length == '999999' else '400 Bad Request', out)

    def test_payload_types_are_checked(self):
        cases = [('/api/kill', {'pid': True}), ('/api/kill', {'pid': 99999, 'force': 'false'}),
                 ('/api/kill_all', {'volume': 123}), ('/api/eject', {'volume': []}),
                 ('/api/eject', {'volume': '  '}), ('/api/kill_all', {'volume': '/Volumes/Test', 'force': 'false'}),
                 ('/api/spotlight', {'volume': '/Volumes/Test'}), ('/api/spotlight', {'volume': '/Volumes/Test', 'enabled': 'no'}),
                 ('/api/kill_all', {'volume': '/Volumes/Test', 'pids': '1'}), ('/api/kill_all', {'volume': '/Volumes/Test', 'pids': [True]}),
                 ('/api/kill', {'pid': 99999, 'volume': '/Volumes/Test', 'started': 5}),
                 ('/api/kill', {'pid': 99999, 'volume': '/Volumes/Test'}), ('/api/kill', {'pid': 99999, 'started': 'Mon'}),
                 ('/api/kill_all', {'volume': '/Volumes/Test', 'pids': [5], 'started': {'5': 1}}),
                 ('/api/reveal', {'path': 7}), ('/api/reveal', {})]
        for path, body in cases:
            with self.subTest(path=path, body=body):
                self.assertIn('400 Bad Request', self._execute_request('POST', path, json.dumps(body).encode()))

    def test_an_unmount_reaches_the_dashboard_as_a_warning_not_a_success(self):
        result = safe_eject.unmounted_only('/Volumes/Test', [], '')
        with patch('safe_eject.safe_eject_volume', return_value=result), patch('safe_eject.notify'):
            out = self._execute_request('POST', '/api/eject', b'{"volume":"/Volumes/Test"}')
        self.assertIn('200 OK', out)
        self.assertIn('"success": false', out)
        self.assertIn('"stage": "unmounted_only"', out)

    def test_the_approved_processes_reach_the_bulk_close(self):
        body = {'volume': '/Volumes/Test', 'pids': [5, 6], 'started': {'5': 'Mon'}}
        with patch('safe_eject.terminate_all_locks', return_value={'success': True}) as close:
            self._execute_request('POST', '/api/kill_all', json.dumps(body).encode())
        close.assert_called_once_with('/Volumes/Test', force=False, only={5: 'Mon', 6: None})

    def test_the_page_can_stop_the_server(self):
        with patch('safe_eject.threading.Thread') as thread:
            self.assertIn('403 Forbidden', self._execute_request('POST', '/api/quit', headers={'X-SafeEject-Token': ''}))
            thread.assert_not_called()
            self.assertIn('200 OK', self._execute_request('POST', '/api/quit'))
        thread.assert_called_once_with(target=self.shutdown)

    def test_scan_warnings_reach_the_dashboard(self):
        with patch('safe_eject.get_disk_locks', return_value=safe_eject.LockList(warnings=['not checked'])):
            self.assertIn('"warnings": ["not checked"]', self._execute_request('GET', '/api/locks?volume=/Volumes/Test'))

    def test_the_dashboard_learns_what_else_is_ejected(self):
        locks = safe_eject.LockList(notes=['share left out'], also_ejects=['/Volumes/Photos'])
        with patch('safe_eject.get_disk_locks', return_value=locks) as scan, \
                patch('safe_eject.volumes_on_same_disk', return_value=['/Volumes/Photos']):
            out = self._execute_request('GET', '/api/locks?volume=/Volumes/Test')
        scan.assert_called_once_with('/Volumes/Test', ['/Volumes/Photos'])
        self.assertIn('"also_ejects": ["/Volumes/Photos"]', out)
        self.assertIn('"notes": ["share left out"]', out)

    def test_an_eject_that_takes_too_long_reaches_the_dashboard_as_a_warning(self):
        with patch('safe_eject.safe_eject_volume', return_value=safe_eject.still_writing('/Volumes/Test')), \
                patch('safe_eject.notify') as notify:
            out = self._execute_request('POST', '/api/eject', b'{"volume":"/Volumes/Test"}')
        self.assertIn('200 OK', out)
        self.assertIn('"success": false', out)
        self.assertEqual(notify.call_args.args[0], "Don't unplug the disk yet")

    def test_scan_failure_is_not_a_clean_result(self):
        with patch('safe_eject.get_disk_locks', side_effect=safe_eject.LockScanError('mock failure')):
            out = self._execute_request('GET', '/api/locks?volume=/Volumes/Test')
            self.assertIn('503 Service Unavailable', out)
            self.assertIn('scan_failed', out)
            self.assertNotIn('"locks": []', out)

    def test_demo_backend_is_served_without_real_commands(self):
        demo = safe_eject.DemoBackend()
        self.assertIn('"demo": true', self._execute_request('GET', '/api/status', backend=demo))
        out = self._execute_request('GET', '/api/locks?volume=/Volumes/T7%20Shield', backend=demo)
        self.assertIn('200 OK', out)
        self.assertIn('"kind": "cwd"', out)
        self.subprocess_run.assert_not_called()
        self.os_kill.assert_not_called()


class TestLockScanning(IsolatedTestCase):
    def setUp(self):
        super().setUp()
        self.os_path_ismount.side_effect = None
        self.os_path_ismount.return_value = True

    def scan(self, result, table=None):
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = result
        self.os_kill.side_effect = None
        with patch('safe_eject.os.path.exists', return_value=True), \
                patch('safe_eject.get_process_table', return_value=table or {}):
            return safe_eject.get_disk_locks('/Volumes/Test')

    def test_no_matches_is_a_successful_empty_scan(self):
        self.assertEqual(self.scan(subprocess.CompletedProcess([], 1, '', '')), [])

    def test_command_errors_and_partial_results_raise(self):
        for result in (subprocess.CompletedProcess([], 2, '', 'failure'),
                       subprocess.CompletedProcess([], 1, 'p99999\ncnode\n', 'WARNING: incomplete'),
                       subprocess.CompletedProcess([], 0, '', 'WARNING: permission denied')):
            with self.subTest(result=result), self.assertRaises(safe_eject.LockScanError):
                self.scan(result)

    def test_only_a_warning_about_another_disk_is_a_note(self):
        def warning(path):
            return (f"lsof: WARNING: can't stat() smbfs file system {path}\n"
                    "      Output information may be incomplete.\n"
                    '      assuming "dev=34000008" from mount table\n')

        lsof = 'p99999\ncnode\nu0\nf3\ntREG\nn/Volumes/Test/a\n'
        locks = self.scan(subprocess.CompletedProcess([], 0, lsof, warning('/Volumes/Test 2') + warning('/Volumes/Share')))
        self.assertEqual([lock['pid'] for lock in locks], [99999])
        self.assertEqual(len(locks.notes), 2)
        self.assertIn("'/Volumes/Share' doesn't respond", locks.notes[1])
        for text in (warning('/Volumes/Test'), warning('/Volumes/Test/inner'), warning('/Volumes/Share') + 'lsof: other\n',
                     "      Output information may be incomplete.\n"):
            with self.subTest(text=text), self.assertRaises(safe_eject.LockScanError):
                self.scan(subprocess.CompletedProcess([], 0, lsof, text))

    def test_accented_names_match_in_both_spellings(self):
        # "ü" as one letter, and as "u" with a separate accent
        output = 'p99999\ncnode\nu0\nfcwd\ntDIR\nn/Volumes/Tu\u0308rk/a\n'
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess([], 0, output, '')
        self.os_kill.side_effect = None
        with patch('safe_eject.os.path.exists', return_value=True), patch('safe_eject.get_process_table', return_value={}):
            locks = safe_eject.get_disk_locks('/Volumes/T\u00fcrk')
        self.assertEqual((locks[0]['file_count'], locks[0]['kinds']), (1, ['cwd']))
        lsof = self.subprocess_run.call_args_list[0]
        self.assertEqual((lsof.args[0][0], lsof.kwargs['env']['LC_ALL']), ('lsof', 'en_US.UTF-8'))

    def test_other_volumes_of_the_disk_are_scanned_together(self):
        output = 'p99999\ncnode\nu0\nf3\ntREG\nn/Volumes/Photos/a\n'
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess([], 0, output, '')
        self.os_kill.side_effect = None
        with patch('safe_eject.os.path.exists', return_value=True), patch('safe_eject.get_process_table', return_value={}):
            locks = safe_eject.get_disk_locks('/Volumes/Test', ['/Volumes/Photos'])
            self.assertEqual(self.subprocess_run.call_args_list[0].args[0][-2:], ['/Volumes/Test', '/Volumes/Photos'])
            self.assertEqual((locks[0]['volumes'], locks.also_ejects), (['/Volumes/Photos'], ['/Volumes/Photos']))
            self.assertIn('other volumes', ' '.join(safe_eject.get_disk_locks('/Volumes/Test', None).warnings))

    def test_an_idle_sftp_session_is_not_a_copy(self):
        for files, expected in (('fcwd\ntDIR\nn/Volumes/Test\n', 'terminal'),
                                ('fcwd\ntDIR\nn/Volumes/Test\nf5\ntREG\nn/Volumes/Test/big.zip\n', 'copy')):
            with self.subTest(expected=expected):
                locks = self.scan(subprocess.CompletedProcess([], 0, 'p99999\ncsftp\nu0\n' + files, ''))
                self.assertEqual(locks[0]['category_id'], expected)

    def test_finder_and_browsers_come_with_a_warning(self):
        table = {99998: (1, '/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder'),
                 99999: (1, '/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/'
                            'Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper')}
        output = ''.join(f'p{pid}\ncx\nu0\nf3\ntREG\nn/Volumes/Test/a\n' for pid in table)
        browser, finder = self.scan(subprocess.CompletedProcess([], 0, output, ''), table)
        self.assertTrue(browser['is_browser'])
        self.assertIn('Google Chrome', browser['advice'])
        self.assertIn('copying files', finder['advice'])
        self.assertFalse(finder['is_browser'])

    def test_missing_command_and_timeout_raise(self):
        for error in (FileNotFoundError('mock'), subprocess.TimeoutExpired('lsof', 10)):
            self.subprocess_run.side_effect = error
            with patch('safe_eject.os.path.exists', return_value=True), self.assertRaises(safe_eject.LockScanError):
                safe_eject.get_disk_locks('/Volumes/Test')

    def test_missing_path_raises_before_running_lsof(self):
        with patch('safe_eject.os.path.exists', return_value=False), self.assertRaises(safe_eject.LockScanError):
            safe_eject.get_disk_locks('/Volumes/Missing')
        self.subprocess_run.assert_not_called()

    def test_a_folder_that_is_not_a_disk_is_named_as_such(self):
        self.os_path_ismount.return_value = False
        with patch('safe_eject.os.path.exists', return_value=True), \
                self.assertRaisesRegex(safe_eject.LockScanError, "isn't a mounted disk"):
            safe_eject.get_disk_locks('/Volumes/Leftover')
        self.subprocess_run.assert_not_called()

    def test_parent_shell_is_visible_and_self_is_excluded(self):
        parent = os.getppid()
        output = f'p{parent}\ncbash\nu0\nn/Volumes/Test\np{os.getpid()}\ncpython3\nn/Volumes/Test\n'
        locks = self.scan(subprocess.CompletedProcess([], 0, output, ''))
        self.assertEqual([lock['pid'] for lock in locks], [parent])
        self.assertEqual(locks[0]['files'], [{'path': '/Volumes/Test', 'kind': 'file'}])

    def test_lock_kinds_names_and_origin_are_reported(self):
        output = ('p99999\nc2.1.3\nu0\nfcwd\ntDIR\nn/Volumes/Test/app\n'
                  'f7\ntREG\nn/Volumes/Test/app/db.sqlite-wal\nf8\ntREG\nn/Users/me/elsewhere.txt\n')
        table = {99999: (500, '/Users/me/.local/share/claude/versions/2.1.3'),
                 500: (1, '/Applications/iTerm.app/Contents/MacOS/iTerm2')}
        lock = self.scan(subprocess.CompletedProcess([], 0, output, ''), table)[0]
        self.assertEqual(lock['name'], 'claude')
        self.assertEqual(lock['category_id'], 'ai')
        self.assertEqual(lock['origin'], {'app': 'iTerm', 'own_app': False, 'parent': None})
        self.assertEqual(lock['kinds'], ['cwd', 'database'])
        self.assertEqual(lock['files'], [{'path': '/Volumes/Test/app', 'kind': 'cwd'},
                                         {'path': '/Volumes/Test/app/db.sqlite-wal', 'kind': 'database'}])


class TestTermination(IsolatedTestCase):
    def setUp(self):
        super().setUp()
        for name, value in (('get_process_table', {99999: (1, '/opt/homebrew/bin/node')}), ('list_running_apps', []),
                            ('process_states', {}), ('service_labels', {}), ('os.path.ismount', True)):
            patcher = patch('safe_eject.' + name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_success_waits_for_exit(self):
        self.os_kill.side_effect = [None, None, ProcessLookupError()]
        with patch('safe_eject.time.sleep'):
            result = safe_eject.terminate_process(99999)
        self.assertTrue(result.success)
        self.assertEqual(self.os_kill.call_args_list[0].args, (99999, signal.SIGTERM))
        self.assertEqual(len(self.os_kill.call_args_list), 3)

    def test_timeout_does_not_report_termination(self):
        self.os_kill.side_effect = None
        with patch('safe_eject.time.monotonic', side_effect=[0, safe_eject.PROCESS_EXIT_TIMEOUT]), patch('safe_eject.time.sleep') as sleep:
            result = safe_eject.terminate_process(99999, force=True)
        self.assertFalse(result.success)
        self.assertIn("didn't exit", result.message)
        self.assertEqual(result.reason, 'timeout')
        sleep.assert_not_called()
        self.assertEqual(self.os_kill.call_args_list[0].args, (99999, signal.SIGKILL))

    def test_root_and_self_are_protected(self):
        for pid in (0, 1, os.getpid()):
            self.assertFalse(safe_eject.terminate_process(pid)[0])
        self.os_kill.assert_not_called()

    def test_scan_failure_prevents_bulk_termination(self):
        with patch('safe_eject.get_disk_locks', side_effect=safe_eject.LockScanError('mock')):
            result = safe_eject.terminate_all_locks('/Volumes/Test')
        self.assertFalse(result['success'])
        self.assertEqual(result['killed_count'], 0)
        self.os_kill.assert_not_called()

    def test_system_root_cannot_be_bulk_terminated(self):
        with patch('safe_eject.get_disk_locks') as scan:
            result = safe_eject.terminate_all_locks('/')
        self.assertFalse(result['success'])
        scan.assert_not_called()
        self.os_kill.assert_not_called()

    def test_bulk_close_needs_a_disk_under_volumes(self):
        with patch('safe_eject.get_disk_locks') as scan:
            for path in ('/System/Volumes/Data', '/Users/me'):
                with self.subTest(path=path):
                    result = safe_eject.terminate_all_locks(path, force=True)
                    self.assertEqual((result['success'], result['killed_count']), (False, 0))
                    self.assertIn('/Volumes', result['message'])
        scan.assert_not_called()

    def test_programs_on_other_volumes_are_only_closed_when_they_were_confirmed(self):
        locks = [{'pid': pid, 'name': 'node', 'is_system': False, 'volumes': [volume], 'started': 'Mon'}
                 for pid, volume in ((5, '/Volumes/Test'), (6, '/Volumes/Photos'))]
        for only, expected in ((None, [5]), ({5: 'Mon'}, [5]), ({5: 'Mon', 6: 'Mon'}, [5, 6])):
            with self.subTest(only=only), patch('safe_eject.get_disk_locks', return_value=locks), \
                    patch('safe_eject.volumes_on_same_disk', return_value=['/Volumes/Photos']), \
                    patch('safe_eject.terminate_processes', side_effect=lambda pids, **kwargs: {
                        pid: safe_eject.QuitResult(True, 'ok') for pid in pids}) as close:
                self.assertTrue(safe_eject.terminate_all_locks('/Volumes/Test', only=only)['success'])
                self.assertEqual(close.call_args.args[0], expected)

    def test_bulk_counts_only_confirmed_exits(self):
        locks = [{'pid': 99999, 'name': 'node', 'is_system': False},
                 {'pid': 99998, 'name': 'mds', 'is_system': True}]
        with patch('safe_eject.get_disk_locks', return_value=locks), patch('safe_eject.terminate_processes', return_value={
                99999: safe_eject.QuitResult(False, 'too slow', 'timeout')}) as terminate:
            result = safe_eject.terminate_all_locks('/Volumes/Test')
        self.assertFalse(result['success'])
        self.assertEqual((result['killed_count'], result['failed_count'], result['skipped_count']), (0, 1, 1))
        self.assertEqual(result['failed'][0]['reason'], 'timeout')
        terminate.assert_called_once_with([99999], force=False, started={99999: ''})


class FakeRequest:
    """Stands in for a QuitRequest that has, or hasn't, been answered."""

    def __init__(self, code=None):
        self.code = code
        self.closed = False

    def answer(self):
        return self.code

    def close(self):
        self.closed = True


class TestQuittingApps(IsolatedTestCase):
    CURSOR = '/Applications/Cursor.app'
    HELPER = CURSOR + '/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)'
    TABLE = {
        600: (1, '/System/Applications/TextEdit.app/Contents/MacOS/TextEdit'),
        700: (1, CURSOR + '/Contents/MacOS/Cursor'),
        701: (700, HELPER),
        702: (700, HELPER),
        800: (1, '/opt/homebrew/bin/node'),
    }
    APPS = [safe_eject.RunningApp(600, 'TextEdit', '/System/Applications/TextEdit.app'),
            safe_eject.RunningApp(700, 'Cursor', CURSOR),
            # macOS lists some helpers as apps too; they still can't quit on their own
            safe_eject.RunningApp(701, 'Cursor Helper (Plugin)', HELPER.split('/Contents/MacOS')[0])]

    def close(self, pids, answers=None, exits=(), table=None, apps=APPS, states=None, services=({},), **kwargs):
        """Runs terminate_processes against fake processes; returns (results, asked, signals)."""
        services = list(services)
        alive = set(self.TABLE if table is None else table) | set(pids)
        signals, asked, clock = [], {}, [0.0]

        def kill(pid, sig):
            if pid not in alive:
                raise ProcessLookupError()
            if sig:
                signals.append((pid, sig))
                # An exit can be limited to one signal: (pid, signal)
                if pid in exits or (pid, sig) in exits:
                    alive.discard(pid)

        def ask(pid):
            asked[pid] = FakeRequest((answers or {}).get(pid))
            if pid in exits:
                alive.discard(pid)
                # Helpers go away together with their app
                alive.difference_update(p for p, (parent, _) in self.TABLE.items() if parent == pid)
            return asked[pid]

        self.os_kill.side_effect = kill
        with patch('safe_eject.get_process_table', return_value=self.TABLE if table is None else table), \
                patch('safe_eject.list_running_apps', return_value=apps), \
                patch('safe_eject.QuitRequest', side_effect=ask), \
                patch('safe_eject.process_states', side_effect=lambda: {
                    pid: safe_eject.ProcessState(*state) for pid, state in (states or {}).items() if pid in alive}), \
                patch('safe_eject.service_labels', side_effect=lambda: services.pop(0) if len(services) > 1 else services[0]), \
                patch('safe_eject.time.monotonic', side_effect=lambda: clock[0]), \
                patch('safe_eject.time.sleep', side_effect=lambda s: clock.__setitem__(0, clock[0] + s)):
            return safe_eject.terminate_processes(pids, **kwargs), asked, signals

    def test_an_app_is_asked_to_quit_and_gets_no_signal(self):
        results, asked, signals = self.close([600], exits={600})
        self.assertTrue(results[600].success)
        self.assertEqual(list(asked), [600])
        self.assertEqual(signals, [])

    def test_a_command_line_tool_gets_sigterm(self):
        results, asked, signals = self.close([800], exits={800})
        self.assertTrue(results[800].success)
        self.assertEqual((asked, signals), ({}, [(800, signal.SIGTERM)]))

    def test_an_open_save_question_is_reported_and_never_forced(self):
        results, asked, signals = self.close([600])
        self.assertEqual((results[600].success, results[600].reason), (False, 'waiting'))
        self.assertIn('TextEdit was asked to quit but is still open', results[600].message)
        self.assertEqual(signals, [])
        self.assertTrue(asked[600].closed)

    def test_a_canceled_quit_is_reported_at_once(self):
        results, _, signals = self.close([600], answers={600: safe_eject.APPLE_EVENT_CANCELED})
        self.assertEqual(results[600].reason, 'waiting')
        self.assertIn('canceled', results[600].message)
        self.assertEqual(signals, [])

    def test_a_denied_request_is_explained_and_never_becomes_a_signal(self):
        for code in safe_eject.APPLE_EVENT_DENIED:
            with self.subTest(code=code):
                results, _, signals = self.close([600], answers={600: code})
                self.assertEqual((results[600].success, results[600].reason), (False, 'refused'))
                self.assertIn('Automation', results[600].message)
                self.assertEqual(signals, [])

    def test_helpers_lead_to_one_request_to_their_app(self):
        results, asked, signals = self.close([701, 702], exits={700})
        self.assertEqual(list(asked), [700])
        self.assertEqual(signals, [])
        self.assertEqual(results[701], (True, 'Cursor quit normally.', ''))
        self.assertTrue(results[702].success)

    def test_a_helper_left_behind_by_its_app_gets_sigterm(self):
        # An XPC-style helper with launchd as its parent
        table = {700: (1, self.CURSOR + '/Contents/MacOS/Cursor'), 703: (1, self.HELPER)}
        results, asked, signals = self.close([703], exits={700, 703}, table=table)
        self.assertEqual(list(asked), [700])
        self.assertEqual(signals, [(703, signal.SIGTERM)])
        self.assertTrue(results[703].success)

    def test_an_unclear_owner_is_not_guessed(self):
        table = {700: (1, self.CURSOR + '/Contents/MacOS/Cursor'), 710: (1, self.CURSOR + '/Contents/MacOS/Cursor'),
                 703: (1, self.HELPER)}
        apps = [safe_eject.RunningApp(pid, 'Cursor', self.CURSOR) for pid in (700, 710)]
        results, asked, signals = self.close([703], table=table, apps=apps)
        self.assertEqual(results[703].reason, 'refused')
        self.assertEqual((asked, signals), ({}, []))

    def test_without_an_app_list_only_plain_tools_get_a_signal(self):
        table = {**self.TABLE, 900: (1, '/opt/homebrew/Cellar/python/Python.framework/Versions/3.13/Resources/'
                                         'Python.app/Contents/MacOS/Python')}
        results, asked, signals = self.close([600, 800, 900], exits={800, 900}, table=table, apps=None)
        self.assertEqual(results[600].reason, 'refused')
        self.assertEqual(asked, {})
        self.assertEqual(signals, [(800, signal.SIGTERM), (900, signal.SIGTERM)])

    def test_the_app_safeeject_runs_in_is_not_asked(self):
        table = {**self.TABLE, os.getpid(): (800, 'python3'), 800: (700, '-zsh')}
        results, asked, signals = self.close([701], table=table)
        self.assertEqual(results[701].reason, 'refused')
        self.assertIn('running inside Cursor', results[701].message)
        self.assertEqual((asked, signals), ({}, []))

    def test_macos_services_and_tools_inside_apps_are_not_treated_as_apps(self):
        table = {500: (1, '/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder'),
                 501: (1, '/Applications/Xcode.app/Contents/Developer/usr/bin/git'),
                 502: (1, '/Applications/Xcode.app/Contents/MacOS/Xcode')}
        apps = [safe_eject.RunningApp(500, 'Finder', '/System/Library/CoreServices/Finder.app'),
                safe_eject.RunningApp(502, 'Xcode', '/Applications/Xcode.app')]
        _, asked, signals = self.close([500, 501], exits={500, 501}, table=table, apps=apps)
        self.assertEqual(asked, {})
        self.assertEqual(signals, [(500, signal.SIGTERM), (501, signal.SIGTERM)])

    def test_path_finder_is_asked_like_any_app(self):
        table = {610: (1, '/Applications/Path Finder.app/Contents/MacOS/Path Finder')}
        apps = [safe_eject.RunningApp(610, 'Path Finder', '/Applications/Path Finder.app')]
        _, asked, signals = self.close([610], exits={610}, table=table, apps=apps)
        self.assertEqual((list(asked), signals), ([610], []))

    def test_a_pid_that_belongs_to_another_program_now_gets_nothing(self):
        cases = [({800: 'Tue', 600: 'Tue'}, False, 'changed'), ({}, True, ''), (None, False, 'refused')]
        for running, success, reason in cases:
            for force in (False, True):
                with self.subTest(running=running, force=force), \
                        patch('safe_eject.process_start_times', return_value=running):
                    results, asked, signals = self.close([800, 600], force=force, started={800: 'Mon', 600: 'Mon'})
                self.assertEqual((asked, signals), ({}, []))
                self.assertEqual({(r.success, r.reason) for r in results.values()}, {(success, reason)})
        with patch('safe_eject.process_start_times', return_value={800: 'Mon', 600: 'Mon'}):
            _, asked, signals = self.close([800, 600], exits={800, 600}, started={800: 'Mon', 600: ''})
        # An unknown start time isn't a match either
        self.assertEqual((asked, signals), ({}, [(800, signal.SIGTERM)]))

    def test_start_times_are_parsed(self):
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess([], 1, '  503 Mon Jan  5 10:00:00 2026    \n', '')
        self.assertEqual(safe_eject.process_start_times([503, 504]), {503: 'Mon Jan 5 10:00:00 2026'})
        self.assertEqual(self.subprocess_run.call_args.kwargs['env']['LC_ALL'], 'C')
        self.subprocess_run.return_value = subprocess.CompletedProcess([], 1, '', 'ps: failure')
        self.assertIsNone(safe_eject.process_start_times([503]))
        self.subprocess_run.side_effect = PermissionError('mock')
        self.assertIsNone(safe_eject.process_start_times([503]))

    def test_force_skips_the_question(self):
        results, asked, signals = self.close([600], exits={600}, force=True)
        self.assertTrue(results[600].success)
        self.assertEqual((asked, signals), ({}, [(600, signal.SIGKILL)]))

    def test_everything_is_asked_before_waiting(self):
        results, asked, signals = self.close([600, 701, 800])
        self.assertEqual(sorted(asked), [600, 700])
        self.assertEqual(signals, [(800, signal.SIGTERM)])
        self.assertEqual({pid: r.reason for pid, r in results.items()},
                         {600: 'waiting', 701: 'waiting', 800: 'timeout'})

    SHELL_TABLE = {820: (1, '-zsh')}

    def test_an_idle_shell_is_hung_up(self):
        results, _, signals = self.close([820], exits={(820, signal.SIGHUP)}, table=self.SHELL_TABLE,
                                         states={820: (1, 'S+', '-zsh')})
        self.assertTrue(results[820].success)
        self.assertEqual(signals, [(820, signal.SIGTERM), (820, signal.SIGHUP)])

    def test_a_shell_that_still_runs_something_is_not_hung_up(self):
        states = {820: (1, 'S', '-zsh'), 821: (820, 'S+', '/usr/bin/vim notes.txt')}
        results, _, signals = self.close([820], table={**self.SHELL_TABLE, 821: (820, 'vim')}, states=states)
        self.assertEqual(signals, [(820, signal.SIGTERM)])
        self.assertEqual(results[820].reason, 'waiting')
        self.assertIn('still running vim', results[820].message)
        # A prompt theme's own helper doesn't count as something that runs
        helper = {820: (1, 'S+', '-zsh'), 822: (820, 'S', '-zsh'), 823: (822, 'S', '/Users/me/.cache/gitstatus/gitstatusd-darwin-arm64 -G v1')}
        results, _, _ = self.close([820], exits={(820, signal.SIGHUP)}, table=self.SHELL_TABLE, states=helper)
        self.assertTrue(results[820].success)
        # Once the program inside it is closed as well, the shell is idle
        results, _, signals = self.close([820, 821], exits={821, (820, signal.SIGHUP)},
                                         table={**self.SHELL_TABLE, 821: (820, 'vim')}, states=states)
        self.assertEqual([r.success for r in results.values()], [True, True])

    def test_only_interactive_shells_are_hung_up(self):
        cases = {'-zsh': True, '/bin/zsh -il': True, 'bash --rcfile /tmp/rc -i': True, 'fish': True,
                 'bash build.sh': False, '/bin/sh -c sleep 5': False, 'zsh -lic run': False, 'node': False, '': False}
        for command, expected in cases.items():
            with self.subTest(command=command):
                self.assertEqual(safe_eject.is_interactive_shell(command), expected)

    def test_an_exited_process_its_parent_has_not_noticed_counts_as_closed(self):
        for force in (False, True):
            with self.subTest(force=force):
                results, _, _ = self.close([800], states={800: (1, 'Z', '<defunct>')}, force=force)
                self.assertTrue(results[800].success)

    def test_what_safeeject_was_started_from_gets_nothing(self):
        table = {os.getpid(): (830, 'python3'), 830: (820, '/Users/me/.local/share/claude/versions/2.1.3'), 820: (1, '-zsh')}
        for force in (False, True):
            with self.subTest(force=force):
                results, asked, signals = self.close([830, 820], table=table, force=force)
                self.assertEqual({r.reason for r in results.values()}, {'refused'})
                self.assertIn('SafeEject was started from claude (PID 830)', results[830].message)
                self.assertEqual((asked, signals), ({}, []))

    def test_a_service_that_comes_back_is_reported_with_the_way_to_stop_it(self):
        table = {840: (1, '/opt/homebrew/opt/postgresql@16/bin/postgres'), 841: (1, '/usr/local/bin/syncd')}
        before = {840: 'homebrew.mxcl.postgresql@16', 841: 'com.example.sync'}
        after = {940: 'homebrew.mxcl.postgresql@16', 941: 'com.example.sync'}
        results, _, _ = self.close([840, 841], exits={840, 841}, table=table, services=[before, after])
        self.assertEqual({r.reason for r in results.values()}, {'restarted'})
        self.assertIn('brew services stop postgresql@16', results[840].message)
        self.assertIn('launchctl bootout', results[841].message)
        # One that stays away is simply closed
        results, _, _ = self.close([840], exits={840}, table=table, services=[before, {}])
        self.assertTrue(results[840].success)

    def test_service_labels_leave_out_apps_and_macos(self):
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess(
            [], 0, 'PID\tStatus\tLabel\n12\t0\tcom.apple.x\n13\t0\tapplication.com.y.1\n-\t0\tz\n14\t0\thomebrew.mxcl.redis\n', '')
        self.assertEqual(safe_eject.service_labels(), {14: 'homebrew.mxcl.redis'})

    def test_a_request_reads_its_answer_once_and_closes_only_the_messenger(self):
        for output, code, expected in (('-128\n', 0, -128), ('0\n', 0, 0), ('', 1, safe_eject.APPLE_EVENT_FAILED)):
            with self.subTest(output=output):
                self.subprocess_Popen.side_effect = None
                process = self.subprocess_Popen.return_value = Mock()
                process.poll.return_value = code
                # A real pipe can be read only once
                process.communicate.side_effect = [(output, None)]
                request = safe_eject.QuitRequest(600)
                self.assertEqual([request.answer(), request.answer()], [expected, expected])
                request.close()
                process.kill.assert_not_called()
        process = self.subprocess_Popen.return_value = Mock()
        process.poll.return_value = None
        request = safe_eject.QuitRequest(600)
        self.assertIsNone(request.answer())
        request.close()
        process.kill.assert_called_once()
        self.os_kill.assert_not_called()

    def test_app_list_is_parsed_and_an_empty_one_is_not_trusted(self):
        rows = [[1, '0', '/System/Library/CoreServices/Finder.app', 'Finder'], [2, '1', '/Applications/Menu.app', 'Menu'],
                [3, '1', '/System/X.xpc', 'Web Content'], [4, '2', '/Applications/Daemon.app', 'Daemon'],
                [5, '0', '', 'qemu-system-aarch64']]
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess([], 0, json.dumps(rows), '')
        self.assertEqual([app.pid for app in safe_eject.list_running_apps()], [1, 2, 5])
        for output in ('[]', '', json.dumps(rows[1:4])):
            self.subprocess_run.return_value = subprocess.CompletedProcess([], 0, output, '')
            with self.subTest(output=output):
                self.assertIsNone(safe_eject.list_running_apps())


class TestUnfinishedWork(IsolatedTestCase):
    """Copies, backups, virtual machines and attached disk images."""

    def setUp(self):
        super().setUp()
        for name, value in (('volumes_on_same_disk', []), ('os.path.ismount', True)):
            patcher = patch('safe_eject.' + name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_work_is_its_own_category(self):
        cases = {'cp': 'copy', 'mv': 'copy', 'rsync': 'copy', 'ditto': 'copy', 'tar': 'copy', 'dd': 'copy',
                 'hdiutil': 'copy', 'backupd': 'copy', 'Archive Utility': 'copy',
                 'com.apple.Virtualization.VirtualMachine': 'vm', 'qemu-system-aarch64': 'vm', 'vmware-vmx': 'vm',
                 'prl_vm_app': 'vm', 'VirtualBoxVM': 'vm', 'VBoxHeadless': 'vm', 'QEMULauncher': 'vm'}
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(safe_eject.classify_process(name, 5000), (expected, safe_eject.CATEGORY_LABELS[expected], False))
        # backupd can start early enough to get a low PID
        self.assertEqual(safe_eject.classify_process('backupd', 90)[0], 'copy')

    def test_similar_names_stay_ordinary(self):
        for name in ('ChatGPT', 'Star Walk', 'mvn', 'Adder', 'Zipcar', 'Tar Heel', 'Paxton', 'cpuminer',
                     'VirtualBox', 'Virtual Desktop', 'backupd-helper'):
            with self.subTest(name=name):
                self.assertNotIn(safe_eject.classify_process(name, 5000)[0], safe_eject.WORK_CATEGORIES)

    @staticmethod
    def lock(pid, name, executable=''):
        category, label, is_system = safe_eject.classify_process(name, pid)
        return {'pid': pid, 'name': name, 'executable': executable, 'category_id': category, 'category_label': label,
                'is_system': is_system, 'started': 'Mon', 'can_quit': True, 'runs_work': None, 'mounts': []}

    def test_bulk_close_leaves_work_and_its_owners_running(self):
        table = {500: (1, '/Applications/iTerm.app/Contents/MacOS/iTerm2'), 501: (500, '-zsh'), 502: (501, 'rsync'),
                 503: (1, '/opt/homebrew/bin/node')}
        locks = [self.lock(500, 'iTerm2', table[500][1]), self.lock(501, 'zsh'), self.lock(502, 'rsync'),
                 self.lock(503, 'node')]
        safe_eject.mark_work_owners(locks, table)
        for force in (False, True):
            with self.subTest(force=force), patch('safe_eject.get_disk_locks', return_value=locks), \
                    patch('safe_eject.terminate_processes', return_value={503: safe_eject.QuitResult(True, 'ok')}) as close:
                result = safe_eject.terminate_all_locks('/Volumes/Test', force=force)
            close.assert_called_once_with([503], force=force, started={503: 'Mon'})
            self.assertFalse(result['success'])
            self.assertEqual((result['killed_count'], result['failed_count']), (1, 0))
            self.assertEqual([item['pid'] for item in result['held']], [500, 501, 502])
            self.assertIn('is running rsync', result['held'][0]['reason'])
            self.assertIn('still copying', result['held'][2]['reason'])

    def test_a_force_quit_can_be_limited_to_what_was_asked_before(self):
        locks = [self.lock(503, 'node'), self.lock(600, 'TextEdit')]
        with patch('safe_eject.get_disk_locks', return_value=locks), \
                patch('safe_eject.terminate_processes', return_value={503: safe_eject.QuitResult(True, 'ok')}) as close:
            result = safe_eject.terminate_all_locks('/Volumes/Test', force=True, only={503: 'Mon'})
            close.assert_called_once_with([503], force=True, started={503: 'Mon'})
            self.assertEqual(result['unapproved'], [{'pid': 600, 'name': 'TextEdit'}])
            self.assertFalse(result['success'])
            # The same PID, but not the process that was approved
            close.reset_mock()
            self.assertEqual(safe_eject.terminate_all_locks('/Volumes/Test', only={503: 'Sun'})['unapproved_count'], 2)
            close.assert_not_called()

    def test_an_app_running_a_vm_inside_its_bundle_is_left_alone(self):
        app = '/Applications/VMware Fusion.app/Contents/'
        table = {510: (1, app + 'MacOS/VMware Fusion'), 511: (1, app + 'Library/vmware-vmx')}
        locks = [self.lock(510, 'VMware Fusion', table[510][1]), self.lock(511, 'vmware-vmx', table[511][1])]
        safe_eject.mark_work_owners(locks, table)
        self.assertEqual(locks[0]['runs_work'], 'vmware-vmx')

    def test_eject_stops_with_an_explanation(self):
        with patch('safe_eject.os.path.ismount', return_value=True), \
                patch('safe_eject.get_disk_locks', return_value=[self.lock(502, 'rsync')]):
            result = safe_eject.safe_eject_volume('/Volumes/Test')
        self.assertEqual((result['success'], result['stage']), (False, 'work_in_progress'))
        self.assertIn('rsync (PID 502) is still copying', result['message'])
        self.subprocess_run.assert_not_called()

    def scan(self, images=(), backup=None, lsof='', broken=(), **table):
        def command(args, **kwargs):
            if args[0] in broken:
                return subprocess.CompletedProcess(args, 1, b'', b'failure')
            if args[0] == 'ps':
                return subprocess.CompletedProcess(args, 0, ''.join(f'{pid} Mon Jan  5 10:00:00 2026\n'
                                                                    for pid in args[-1].split(',')), '')
            if args[0] == 'lsof':
                return subprocess.CompletedProcess(args, 0 if lsof else 1, lsof, '')
            if args[:2] == ['hdiutil', 'info']:
                return subprocess.CompletedProcess(args, 0, plistlib.dumps({'images': list(images)}))
            if args[:2] == ['tmutil', 'status']:
                return subprocess.CompletedProcess(args, 0, plistlib.dumps(backup or {'Running': False}))
            raise AssertionError('Unexpected command: ' + repr(args))

        self.subprocess_run.side_effect = command
        self.os_kill.side_effect = None
        with patch('safe_eject.os.path.exists', return_value=True), patch('safe_eject.get_process_table', return_value={
                412: (1, '/System/Library/CoreServices/TimeMachine/backupd'), **{int(k[1:]): v for k, v in table.items()}}):
            return safe_eject.get_disk_locks('/Volumes/Test')

    def test_attached_images_are_found_even_when_lsof_shows_nothing(self):
        images = [{'image-path': '/Volumes/Test/vault.dmg', 'hdid-pid': 7885, 'owner-uid': 0,
                   'system-entities': [{'dev-entry': '/dev/disk14'}, {'mount-point': '/Volumes/Vault'}]},
                  {'image-path': '/Volumes/Test 2/other.dmg', 'hdid-pid': 7886}, {'hdid-pid': 1}]
        # An older helper that lsof does show must not be listed twice
        for lsof in ('', 'p7885\ncdiskimages-helper\nu0\nf3\ntREG\nn/Volumes/Test/vault.dmg\n'):
            with self.subTest(lsof=lsof):
                locks = self.scan(images, lsof=lsof)
                self.assertEqual([(l['pid'], l['name'], l['category_id'], l['can_quit']) for l in locks],
                                 [(7885, 'vault.dmg', 'image', False)])
                self.assertIn("Eject 'Vault' first", safe_eject.work_message(locks[0]))

    def test_when_images_cannot_be_checked_the_scan_says_so(self):
        helper = 'p7885\ncdiskimages-helper\nu0\nf3\ntREG\nn/Volumes/Test/vault.dmg\n'
        locks = self.scan(lsof=helper, broken=('hdiutil',))
        self.assertEqual([(l['pid'], l['category_id'], l['can_quit']) for l in locks], [(7885, 'image', False)])
        self.assertIn('Eject it in Finder', locks[0]['advice'])
        self.assertIn('attached disk images', locks.warnings[0])
        locks = self.scan(broken=('hdiutil', 'tmutil'))
        self.assertEqual((locks, len(locks.warnings)), ([], 2))
        self.assertEqual(self.scan().warnings, [])
        self.assertEqual(safe_eject.classify_process('diskimagesiod', 7886)[0], 'image')

    def test_a_scan_records_when_each_process_started(self):
        locks = self.scan(lsof='p503\ncnode\nu0\nf3\ntREG\nn/Volumes/Test/a\n')
        self.assertEqual(locks[0]['started'], 'Mon Jan 5 10:00:00 2026')
        locks = self.scan(lsof='p503\ncnode\nu0\nf3\ntREG\nn/Volumes/Test/a\n', broken=('ps',))
        self.assertEqual(locks[0]['started'], '')

    def test_known_virtual_machine_programs_are_left_alone_while_one_runs(self):
        vm = self.lock(520, 'com.apple.Virtualization.VirtualMachine')
        names = ('limactl', 'UTM', 'tart', 'com.docker.backend', 'node')
        for work, expected in (([vm], ['limactl', 'UTM', 'tart', 'com.docker.backend']), ([], []),
                               ([self.lock(502, 'rsync')], [])):
            locks = [self.lock(530 + i, name) for i, name in enumerate(names)] + work
            safe_eject.mark_work_owners(locks, {})
            with self.subTest(work=len(work)):
                self.assertEqual([l['name'] for l in locks if l['runs_work']], expected)
        self.assertIn('may be running a virtual machine', safe_eject.owner_message(
            {**vm, 'name': 'UTM', 'runs_work': safe_eject.A_VIRTUAL_MACHINE}))

    def test_programs_safeeject_runs_in_are_left_out_of_a_bulk_close(self):
        table = {os.getpid(): (700, 'python3'), 700: (1, '/Applications/iTerm.app/Contents/MacOS/iTerm2'), 503: (1, 'node')}
        locks = [self.lock(700, 'iTerm2', table[700][1]), self.lock(503, 'node')]
        safe_eject.mark_work_owners(locks, table)
        self.assertEqual([l['runs_work'] for l in locks], ['SafeEject', None])
        self.assertIn('started from iTerm2 (PID 700)', safe_eject.owner_message(locks[0]))
        with patch('safe_eject.get_disk_locks', return_value=locks[:1]):
            self.assertIn('started from iTerm2', safe_eject.safe_eject_volume('/Volumes/Test')['message'])

    def test_a_backup_that_does_not_name_its_disk_yet_is_unknown(self):
        locks = self.scan(backup={'Running': True, 'BackupPhase': 'Starting'})
        self.assertEqual(locks, [])
        self.assertIn('Time Machine', locks.warnings[0])

    def test_a_running_time_machine_backup_counts_as_a_copy(self):
        running = {'Running': True, 'BackupPhase': 'Copying', 'DestinationMountPoint': '/Volumes/Test'}
        locks = self.scan(backup=running)
        self.assertEqual([(l['pid'], l['name'], l['category_id']) for l in locks], [(412, 'Time Machine', 'copy')])
        for other in ({**running, 'DestinationMountPoint': '/Volumes/Other'}, {**running, 'Running': False}):
            with self.subTest(other=other):
                self.assertEqual(self.scan(backup=other), [])


class TestEjection(IsolatedTestCase):
    OTHERS = []

    def setUp(self):
        super().setUp()
        patcher = patch('safe_eject.volumes_on_same_disk', side_effect=lambda path: self.OTHERS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def failed_eject(self, unmount_code=0, mounted=lambda path: True):
        def command(args, **kwargs):
            if args == ['sync']:
                return subprocess.CompletedProcess(args, 0)
            if args[:2] == ['diskutil', 'eject']:
                return subprocess.CompletedProcess(args, 1, '', 'Unmount was dissented')
            if args[:2] == ['diskutil', 'unmount']:
                return subprocess.CompletedProcess(args, unmount_code, '', '')
            raise AssertionError('Unexpected command: ' + repr(args))

        self.subprocess_run.side_effect = command
        with patch('safe_eject.os.path.ismount', side_effect=mounted), patch('safe_eject.get_disk_locks', return_value=[]):
            return safe_eject.safe_eject_volume('/Volumes/Test')

    def test_an_unmount_is_not_an_eject(self):
        self.OTHERS = ['/Volumes/Photos', '/Volumes/Gone']
        result = self.failed_eject(mounted=lambda path: path != '/Volumes/Gone')
        self.assertEqual((result['success'], result['stage']), (False, 'unmounted_only'))
        self.assertIn("Don't unplug the cable", result['message'])
        self.assertIn("'Photos'", result['message'])
        self.assertNotIn('Gone', result['message'])
        self.assertEqual(result['detail'], 'Unmount was dissented')

    def test_a_failed_eject_that_already_unmounted_the_volume_is_a_warning_too(self):
        checks = iter([True, False])
        result = self.failed_eject(mounted=lambda path: next(checks))
        self.assertEqual(result['stage'], 'unmounted_only')
        self.assertIn('shut down the Mac', result['message'])
        self.assertNotIn(['diskutil', 'unmount', '/Volumes/Test'], [c.args[0] for c in self.subprocess_run.call_args_list])

    def test_a_disk_that_stays_mounted_is_a_plain_failure(self):
        result = self.failed_eject(unmount_code=1)
        self.assertEqual((result['success'], result['stage']), (False, 'eject_failed'))
        self.assertIn('dissented', result['message'])

    def test_the_notification_warns_too(self):
        for result, title in (({'success': True, 'message': 'm'}, 'SafeEject'),
                              ({'success': False, 'stage': 'unmounted_only', 'message': 'm'}, "Don't unplug the disk yet")):
            with self.subTest(title=title), patch('safe_eject.safe_eject_volume', return_value=result), \
                    patch('safe_eject.notify') as notify:
                safe_eject.LiveBackend().eject('/Volumes/Test')
                notify.assert_called_once_with(title, 'm')

    def test_a_timeout_warns_against_unplugging(self):
        for slow in ('sync', 'diskutil'):
            def command(args, **kwargs):
                self.assertGreaterEqual(kwargs['timeout'], 90)
                if args[0] == slow:
                    raise subprocess.TimeoutExpired(args, kwargs['timeout'])
                return subprocess.CompletedProcess(args, 0, '', '')

            self.subprocess_run.side_effect = command
            with self.subTest(slow=slow), patch('safe_eject.os.path.ismount', return_value=True), \
                    patch('safe_eject.get_disk_locks', return_value=[]):
                result = safe_eject.safe_eject_volume('/Volumes/Test')
                self.assertEqual((result['success'], result['stage']), (False, 'still_writing'))
                self.assertIn("Don't unplug the cable", result['message'])

    def test_a_program_on_another_volume_of_the_disk_blocks_and_is_named(self):
        self.OTHERS = ['/Volumes/Photos']
        lock = {'pid': 5, 'name': 'node', 'is_system': False, 'volumes': ['/Volumes/Photos']}
        with patch('safe_eject.os.path.ismount', return_value=True), \
                patch('safe_eject.get_disk_locks', return_value=[lock]) as scan:
            result = safe_eject.safe_eject_volume('/Volumes/Test')
        scan.assert_called_once_with('/Volumes/Test', ['/Volumes/Photos'])
        self.assertEqual(result['stage'], 'locks_detected')
        self.assertIn("node (PID 5) uses 'Photos'", result['message'])
        self.subprocess_run.assert_not_called()

    def test_the_data_volume_of_macos_is_not_ejected(self):
        with patch('safe_eject.os.path.ismount', return_value=True):
            self.assertEqual(safe_eject.safe_eject_volume('/System/Volumes/Data')['stage'], 'invalid_volume')

    def test_invalid_targets_do_not_run_disk_commands(self):
        for path in ('/', '/Volumes/Missing'):
            with patch('safe_eject.os.path.ismount', return_value=False):
                self.assertFalse(safe_eject.safe_eject_volume(path)['success'])
        self.subprocess_run.assert_not_called()

    def test_scan_failure_prevents_sync_and_eject(self):
        with patch('safe_eject.os.path.ismount', return_value=True), patch('safe_eject.get_disk_locks', side_effect=safe_eject.LockScanError('mock')):
            result = safe_eject.safe_eject_volume('/Volumes/Test')
        self.assertEqual(result['stage'], 'scan_failed')
        self.subprocess_run.assert_not_called()

    def test_remaining_lock_prevents_disk_commands(self):
        self.assertIn('1 process is still using', safe_eject.eject_blocked([{'pid': 1}])['message'])
        self.assertIn('2 processes are still using', safe_eject.eject_blocked([{'pid': 1}, {'pid': 2}])['message'])
        with patch('safe_eject.os.path.ismount', return_value=True), patch('safe_eject.get_disk_locks', return_value=[{'pid': 99999}]):
            result = safe_eject.safe_eject_volume('/Volumes/Test')
        self.assertEqual(result['stage'], 'locks_detected')
        self.subprocess_run.assert_not_called()

    def test_system_services_do_not_block_eject(self):
        self.subprocess_run.side_effect = [subprocess.CompletedProcess(['sync'], 0),
                                           subprocess.CompletedProcess([], 0, 'ejected', '')]
        with patch('safe_eject.os.path.ismount', return_value=True), \
                patch('safe_eject.get_disk_locks', return_value=[{'pid': 389, 'is_system': True}]):
            self.assertTrue(safe_eject.safe_eject_volume('/Volumes/Test')['success'])

    def test_successful_eject_uses_only_mock_commands(self):
        self.subprocess_run.side_effect = [subprocess.CompletedProcess(['sync'], 0),
                                           subprocess.CompletedProcess([], 0, 'ejected', '')]
        with patch('safe_eject.os.path.ismount', return_value=True), patch('safe_eject.get_disk_locks', return_value=[]):
            result = safe_eject.safe_eject_volume('/Volumes/Test')
        self.assertTrue(result['success'])
        self.assertEqual(result['message'], "'Test' was ejected. " + safe_eject.UNPLUG_NOW)
        self.assertEqual([call.args[0] for call in self.subprocess_run.call_args_list], [['sync'], ['diskutil', 'eject', '/Volumes/Test']])

    def test_sync_failure_prevents_eject(self):
        self.subprocess_run.side_effect = subprocess.CalledProcessError(1, 'sync')
        with patch('safe_eject.os.path.ismount', return_value=True), patch('safe_eject.get_disk_locks', return_value=[]):
            result = safe_eject.safe_eject_volume('/Volumes/Test')
        self.assertFalse(result['success'])
        self.assertEqual(len(self.subprocess_run.call_args_list), 1)


class TestVolumesOnSameDisk(IsolatedTestCase):
    def test_partitions_and_apfs_volumes_of_one_disk_are_grouped(self):
        disks = [{'DeviceIdentifier': 'disk4', 'Partitions': [{'DeviceIdentifier': 'disk4s1', 'MountPoint': '/Volumes/FAT'},
                                                              {'DeviceIdentifier': 'disk4s2'}]},
                 {'DeviceIdentifier': 'disk5', 'APFSPhysicalStores': [{'DeviceIdentifier': 'disk4s2'}], 'Partitions': [],
                  'APFSVolumes': [{'DeviceIdentifier': 'disk5s1', 'MountPoint': '/Volumes/A'},
                                  {'DeviceIdentifier': 'disk5s2', 'MountPoint': '/Volumes/B'}]},
                 {'DeviceIdentifier': 'disk40', 'MountPoint': '/Volumes/Other'}]
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess(
            [], 0, plistlib.dumps({'AllDisksAndPartitions': disks}))
        self.assertEqual(safe_eject.volumes_on_same_disk('/Volumes/A'), ['/Volumes/B', '/Volumes/FAT'])
        self.assertEqual(safe_eject.volumes_on_same_disk('/Volumes/Other'), [])
        # Ejecting never takes the disk macOS runs from along
        disks[0]['Partitions'][1]['MountPoint'] = '/'
        self.subprocess_run.return_value = subprocess.CompletedProcess(
            [], 0, plistlib.dumps({'AllDisksAndPartitions': disks}))
        self.assertEqual(safe_eject.volumes_on_same_disk('/Volumes/A'), [])
        self.subprocess_run.side_effect = FileNotFoundError('mock')
        self.assertIsNone(safe_eject.volumes_on_same_disk('/Volumes/A'))


class TestSpotlightAndFinder(IsolatedTestCase):
    def test_status_is_parsed(self):
        for stdout, expected in (('/Volumes/T:\n\tIndexing enabled. \n', True),
                                 ('/Volumes/T:\n\tIndexing disabled.\n', False),
                                 ('/Volumes/T:\n\tError: unknown indexing state.\n', None)):
            self.subprocess_run.side_effect = None
            self.subprocess_run.return_value = subprocess.CompletedProcess([], 0, stdout, '')
            with self.subTest(stdout=stdout):
                self.assertEqual(safe_eject.get_spotlight_status('/Volumes/T'), expected)

    def test_only_external_mounts_can_be_changed(self):
        with patch('safe_eject.os.path.ismount', return_value=True):
            for path in ('/', '/Users/me'):
                with self.subTest(path=path):
                    self.assertFalse(safe_eject.set_spotlight(path, False)['success'])
        self.subprocess_run.assert_not_called()

    def test_falls_back_to_admin_prompt_and_reports_cancel(self):
        calls = []

        def command(args, **kwargs):
            calls.append(args)
            if args[:2] == ['mdutil', '-i']:
                return subprocess.CompletedProcess(args, 0, '', '')
            if args[:2] == ['mdutil', '-s']:
                return subprocess.CompletedProcess(args, 0, 'Indexing enabled.', '')
            if args[0] == 'osascript':
                return subprocess.CompletedProcess(args, 1, '', 'execution error: User canceled. (-128)')
            raise AssertionError('Unexpected command: ' + repr(args))

        self.subprocess_run.side_effect = command
        with patch('safe_eject.os.path.ismount', return_value=True):
            result = safe_eject.set_spotlight('/Volumes/T', False)
        self.assertFalse(result['success'])
        self.assertIn('Cancelled', result['message'])
        # The path is passed as an argument, never inside the script text
        self.assertEqual(calls[-1][-2:], ['off', '/Volumes/T'])
        self.assertTrue(all('/Volumes/T' not in part for part in calls[-1][:-1]))

    def test_reveal_only_allows_mounted_disks(self):
        for path in ('/etc/passwd', '/Users/me/file'):
            with self.subTest(path=path):
                self.assertFalse(safe_eject.reveal_in_finder(path)['success'])
        self.subprocess_run.assert_not_called()


class TestDemoBackend(IsolatedTestCase):
    def test_quit_force_quit_and_eject_flow(self):
        demo = safe_eject.DemoBackend()
        volume = '/Volumes/T7 Shield'
        first = demo.kill_all(volume, force=False)
        self.assertEqual((first['failed_count'], first['skipped_count']), (1, 1))
        self.assertEqual(demo.eject(volume)['stage'], 'locks_detected')
        self.assertTrue(demo.kill_all(volume, force=True)['success'])
        # Only the Spotlight service is left, and it doesn't block
        self.assertTrue(demo.eject(volume)['success'])
        self.assertNotIn(volume, [v['mount_point'] for v in demo.volumes()])
        self.assertFalse(demo.eject('/')['success'])

    def test_a_running_copy_stops_the_eject_until_it_is_quit_by_itself(self):
        demo = safe_eject.DemoBackend()
        volume = '/Volumes/Archive'
        result = demo.kill_all(volume, force=True)
        self.assertEqual((result['success'], result['held_count'], result['killed_count']), (False, 1, 0))
        blocked = demo.eject(volume)
        self.assertEqual(blocked['stage'], 'work_in_progress')
        self.assertIn('still copying', blocked['remaining_locks'][0]['advice'])
        self.assertTrue(demo.kill(result['held'][0]['pid'], force=False).success)
        self.assertTrue(demo.eject(volume)['success'])


class TestStartup(IsolatedTestCase):
    def start(self, *argv, uid=501):
        """Runs main() without a real server; returns (exit code, server, output, errors)."""
        server = Mock()
        # argparse looks for translations of its own messages
        self.os_path_exists.side_effect = None
        self.os_path_exists.return_value = False
        with patch('sys.argv', ['safe_eject.py', *argv]), patch.dict('os.environ', {'PATH': '/tmp/evil:/usr/bin'}), \
                patch('safe_eject.os.geteuid', return_value=uid), patch('safe_eject.os.chdir'), \
                patch('safe_eject.ThreadingHTTPServer', return_value=server) as create, \
                patch('sys.stdout', io.StringIO()) as out, patch('sys.stderr', io.StringIO()) as err:
            try:
                safe_eject.main()
                code = 0
            except SystemExit as e:
                code = e.code
            self.path = os.environ['PATH']
        return code, server if create.called else None, out.getvalue(), err.getvalue()

    def test_the_dashboard_does_not_run_as_root(self):
        code, server, _, err = self.start('--no-browser', uid=0)
        self.assertEqual((code, server), (1, None))
        self.assertIn('sudo safe-eject --scan', err)
        self.assertIsNotNone(self.start('--no-browser', '--demo', uid=0)[1])
        with patch('safe_eject.run_cli', return_value=0) as run_cli:
            self.assertEqual(self.start('--scan', '/Volumes/Test', uid=0)[0], 0)
        run_cli.assert_called_once()

    def test_commands_come_from_macos_and_not_from_the_users_path(self):
        self.start('--no-browser')
        self.assertEqual(self.path, '/usr/bin:/bin:/usr/sbin:/sbin')

    def test_help_shows_the_installed_command_and_examples(self):
        code, _, out, _ = self.start('--help')
        self.assertEqual(code, 0)
        self.assertIn('usage: safe-eject ', out)
        self.assertIn('safe-eject --scan MyDisk', out)
        self.assertIn('/Volumes/MyDisk', out)

    def test_a_bare_disk_name_is_enough(self):
        self.os_listdir.side_effect = None
        self.os_listdir.return_value = ['T7 Shield', 'Mu\u0308zik', 'Leftover']
        self.os_path_ismount.side_effect = lambda path: path != '/Volumes/Leftover'
        for value, expected in (('T7 Shield', '/Volumes/T7 Shield'), ('t7 shield', '/Volumes/T7 Shield'),
                                ('M\u00fczik', '/Volumes/Mu\u0308zik'), ('/Volumes/X', '/Volumes/X'),
                                ('Leftover', 'Leftover'), ('Missing', 'Missing'), ('.', '.')):
            with self.subTest(value=value), patch('safe_eject.run_cli', return_value=0) as run_cli:
                self.start('--eject', value)
                self.assertEqual(run_cli.call_args.args[0].eject, expected)

    def test_the_browser_gets_the_token_without_showing_it_to_other_users(self):
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value = subprocess.CompletedProcess([], 0, '', '')
        code, server, out, err = self.start()
        url = f'http://127.0.0.1:5005/#{server.csrf_token}'
        self.assertIn(url, out)
        self.assertEqual((code, err), (0, ''))
        call = self.subprocess_run.call_args
        self.assertNotIn(server.csrf_token, ' '.join(call.args[0]))
        self.assertEqual(call.kwargs['input'], f'open location "{url}"')
        self.subprocess_run.side_effect = FileNotFoundError('mock')
        self.assertIn("Couldn't open the browser", self.start()[3])

    def test_the_address_is_written_before_the_server_waits(self):
        # Output that doesn't go to a terminal is held back until it is flushed
        raw = io.BytesIO()
        written = []
        server = Mock()
        server.serve_forever.side_effect = lambda: written.append(raw.getvalue().decode())
        with patch('sys.argv', ['safe_eject.py', '--no-browser']), patch.dict('os.environ'), \
                patch('safe_eject.os.path.exists', return_value=False), \
                patch('safe_eject.os.geteuid', return_value=501), patch('safe_eject.os.chdir'), \
                patch('safe_eject.ThreadingHTTPServer', return_value=server), \
                patch('sys.stdout', io.TextIOWrapper(io.BufferedWriter(raw), encoding='utf-8')):
            safe_eject.main()
        self.assertIn(server.csrf_token, written[0])


class TestCli(IsolatedTestCase):
    def setUp(self):
        super().setUp()
        for name, value in (('volumes_on_same_disk', []), ('os.path.ismount', True)):
            patcher = patch('safe_eject.' + name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def args(self, **values):
        defaults = dict(list=False, scan=None, eject=None, kill_all=None, force=False, yes=False)
        defaults.update(values)
        return SimpleNamespace(**defaults)

    def test_kill_all_without_tty_or_yes_is_cancelled(self):
        locks = [{'pid': 99999, 'name': 'node', 'user': 'me', 'category_label': 'Developer tool',
                  'origin': {}, 'file_count': 0, 'files': []}]
        with patch('safe_eject.get_disk_locks', return_value=locks), \
                patch('safe_eject.terminate_all_locks') as terminate, \
                patch('safe_eject.sys.stdin', io.StringIO()), \
                patch('sys.stdout', io.StringIO()), patch('sys.stderr', io.StringIO()):
            code = safe_eject.run_cli(self.args(kill_all='/Volumes/Test'))
        self.assertEqual(code, 1)
        terminate.assert_not_called()

    def test_failed_eject_returns_nonzero(self):
        with patch('safe_eject.get_disk_locks', return_value=[]), \
                patch('safe_eject.safe_eject_volume', return_value={'success': False, 'message': 'busy'}), \
                patch('sys.stdout', io.StringIO()):
            self.assertEqual(safe_eject.run_cli(self.args(eject='/Volumes/Test')), 1)

    def test_unmounted_only_returns_nonzero_and_warns(self):
        result = safe_eject.unmounted_only('/Volumes/Test', ['/Volumes/Photos'], 'dissented')
        with patch('safe_eject.get_disk_locks', return_value=[]), patch('safe_eject.notify') as notify, \
                patch('safe_eject.safe_eject_volume', return_value=result), patch('sys.stdout', io.StringIO()) as out:
            self.assertEqual(safe_eject.run_cli(self.args(eject='/Volumes/Test')), 1)
        self.assertIn("Don't unplug the cable yet", out.getvalue())
        self.assertIn("'Photos'", out.getvalue())
        notify.assert_called_once()

    def test_kill_all_names_what_is_still_open(self):
        lock = {'pid': 600, 'name': 'TextEdit', 'user': 'me', 'category_label': 'App', 'category_id': 'app',
                'origin': {}, 'file_count': 0, 'files': []}
        result = {'success': False, 'killed_count': 0, 'skipped_count': 0, 'failed_count': 1, 'held_count': 1,
                  'failed': [{'pid': 600, 'name': 'TextEdit', 'error': 'It may be asking to save.'}],
                  'held': [{'pid': 502, 'name': 'rsync', 'reason': 'rsync is still copying.'}],
                  'unapproved': [{'pid': 7, 'name': 'node'}]}
        with patch('safe_eject.get_disk_locks', return_value=[lock]), patch('sys.stdout', io.StringIO()) as out, \
                patch('safe_eject.terminate_all_locks', return_value=result):
            self.assertEqual(safe_eject.run_cli(self.args(kill_all='/Volumes/Test', yes=True)), 1)
        self.assertIn('Not closed: TextEdit (PID 600). It may be asking to save.', out.getvalue())
        self.assertIn('Left running: rsync is still copying.', out.getvalue())
        self.assertIn('node (PID 7) started using the disk after you were asked', out.getvalue())

    def test_the_question_names_a_force_quit_and_covers_only_what_was_listed(self):
        lock = {'pid': 600, 'name': 'TextEdit', 'user': 'me', 'category_label': 'App', 'category_id': 'app',
                'started': 'Mon', 'origin': {}, 'file_count': 0, 'files': []}
        result = {'success': True, 'killed_count': 1, 'skipped_count': 0, 'failed_count': 0, 'held_count': 0,
                  'failed': [], 'held': [], 'unapproved': []}
        for force, expected in ((True, 'Unsaved work in them will be lost'), (False, 'Close these processes?')):
            with self.subTest(force=force), patch('safe_eject.get_disk_locks', return_value=[lock]), \
                    patch('safe_eject.confirm', return_value=True) as confirm, patch('sys.stdout', io.StringIO()), \
                    patch('safe_eject.terminate_all_locks', return_value=result) as close:
                self.assertEqual(safe_eject.run_cli(self.args(kill_all='/Volumes/Test', force=force)), 0)
                self.assertIn(expected, confirm.call_args.args[0])
                close.assert_called_once_with('/Volumes/Test', force=force, only={600: 'Mon'})

    def run_main(self, *arguments):
        """Runs main() with these arguments; returns (exit code, output, errors, chdir mock)."""
        # argparse looks for translations of its own messages with os.path.exists
        with patch('safe_eject.sys.argv', ['safe-eject', *arguments]), patch('safe_eject.os.chdir') as chdir, \
                patch('safe_eject.os.path.exists', return_value=False), \
                patch('sys.stdout', io.StringIO()) as out, patch('sys.stderr', io.StringIO()) as err, \
                self.assertRaises(SystemExit) as stop:
            safe_eject.main()
        return stop.exception.code, out.getvalue(), err.getvalue(), chdir

    def test_commands_for_different_disks_are_refused(self):
        with patch('safe_eject.run_cli', return_value=0) as run:
            for arguments in (('--kill-all', '/Volumes/A', '--eject', '/Volumes/B'), ('--scan', '/Volumes/A', '--eject', '/Volumes/B'),
                              ('--eject', '')):
                with self.subTest(arguments=arguments):
                    self.assertEqual(self.run_main(*arguments)[0], 2)
            run.assert_not_called()
            code, _, _, chdir = self.run_main('--kill-all', '/Volumes/A', '--eject', '/Volumes/A')
        self.assertEqual(code, 0)
        # The command itself must not hold the disk it was started from
        chdir.assert_called_once_with('/')

    def test_bad_input_ends_with_a_message_instead_of_a_traceback(self):
        code, _, err, _ = self.run_main('--port', '70000')
        self.assertEqual(code, 2)
        self.assertIn('from 1 to 65535', err)
        with patch('safe_eject.run_cli', side_effect=KeyboardInterrupt):
            code, _, err, _ = self.run_main('--eject', '/Volumes/A')
        self.assertEqual(code, 130)
        self.assertIn("Don't unplug", err)
        with patch('safe_eject.sys.stdin') as stdin, patch('builtins.input', side_effect=KeyboardInterrupt), \
                patch('sys.stdout', io.StringIO()):
            stdin.isatty.return_value = True
            self.assertFalse(safe_eject.confirm('?'))

    def test_force_without_kill_all_says_it_does_nothing(self):
        with patch('safe_eject.run_cli', return_value=0):
            self.assertIn('ignored', self.run_main('--eject', '/Volumes/A', '--force')[2])
            self.assertEqual(self.run_main('--kill-all', '/Volumes/A', '--force')[2], '')

    def test_the_system_disk_is_refused_before_the_question(self):
        with patch('safe_eject.confirm') as confirm, patch('safe_eject.get_disk_locks') as scan, \
                patch('sys.stderr', io.StringIO()) as err:
            self.assertEqual(safe_eject.run_cli(self.args(kill_all='/')), 1)
        self.assertIn('never on the system disk', err.getvalue())
        confirm.assert_not_called()
        scan.assert_not_called()

    def test_an_ignored_signal_comes_with_the_next_step(self):
        lock = {'pid': 5, 'name': 'node', 'user': 'me', 'category_label': 'App', 'origin': {}, 'file_count': 0, 'files': []}
        result = safe_eject.close_locks([{**lock, 'is_system': False}], None,
                                        lambda items: {5: safe_eject.QuitResult(False, 'No exit.', 'timeout')})
        for force in (False, True):
            with self.subTest(force=force), patch('safe_eject.get_disk_locks', return_value=[lock]), \
                    patch('safe_eject.terminate_all_locks', return_value=result), patch('sys.stdout', io.StringIO()) as out:
                safe_eject.run_cli(self.args(kill_all='/Volumes/Test', yes=True, force=force))
                self.assertEqual('Add --force' in out.getvalue(), not force)

    def test_an_empty_scan_does_not_promise_too_much(self):
        for uid, hint in ((501, True), (0, False)):
            with self.subTest(uid=uid), patch('safe_eject.get_disk_locks', return_value=safe_eject.LockList()), \
                    patch('safe_eject.os.geteuid', return_value=uid), patch('sys.stdout', io.StringIO()) as out:
                self.assertEqual(safe_eject.run_cli(self.args(scan='/Volumes/Test')), 0)
                self.assertNotIn('safe to eject', out.getvalue())
                self.assertEqual('sudo' in out.getvalue(), hint)

    def test_an_eject_lists_the_other_volumes_first(self):
        with patch('safe_eject.volumes_on_same_disk', return_value=['/Volumes/Photos']), patch('safe_eject.notify'), \
                patch('safe_eject.get_disk_locks', return_value=safe_eject.LockList(also_ejects=['/Volumes/Photos'])) as scan, \
                patch('safe_eject.safe_eject_volume', return_value={'success': True, 'message': 'ok'}), \
                patch('sys.stdout', io.StringIO()) as out:
            safe_eject.run_cli(self.args(eject='/Volumes/Test'))
        scan.assert_called_once_with('/Volumes/Test', ['/Volumes/Photos'])
        self.assertIn("also ejects 'Photos'", out.getvalue())

    def test_a_scan_covers_the_whole_disk_and_a_bulk_close_only_the_named_volume(self):
        for arguments, others in (({'scan': '/Volumes/Test'}, (['/Volumes/Photos'],)),
                                  ({'scan': '/Volumes/Test', 'kill_all': '/Volumes/Test', 'yes': True}, ()),
                                  ({'kill_all': '/Volumes/Test', 'yes': True}, ())):
            with self.subTest(arguments=arguments), patch('safe_eject.volumes_on_same_disk', return_value=['/Volumes/Photos']), \
                    patch('safe_eject.os.geteuid', return_value=501), patch('sys.stdout', io.StringIO()) as out, \
                    patch('safe_eject.get_disk_locks', side_effect=lambda path, o=(): safe_eject.LockList(also_ejects=o)) as scan:
                safe_eject.run_cli(self.args(**arguments))
                scan.assert_called_once_with('/Volumes/Test', *others)
                self.assertEqual("also ejects 'Photos'" in out.getvalue(), bool(others))

    def test_a_second_start_opens_the_same_copy_and_explains_any_other(self):
        same = {'status': 'running', 'version': safe_eject.__version__, 'demo': False}
        cases = [(same, 0, 'already running'), ({**same, 'demo': True}, 1, 'demo mode'),
                 ({**same, 'version': '1.0.0'}, 1, 'SafeEject 1.0.0 is already running'), (None, 1, '--port 5006')]
        for copy, expected, text in cases:
            with self.subTest(text=text), patch('safe_eject.ThreadingHTTPServer', side_effect=OSError(48, 'in use')), \
                    patch('safe_eject.running_copy', return_value=copy):
                code, out, err, _ = self.run_main('--no-browser')
                self.assertEqual(code, expected)
                self.assertIn(text, out + err)

    def test_only_safeeject_is_taken_for_a_running_copy(self):
        for body, known in ((b'{"status": "running", "version": "1.0.0", "demo": true}', True), (b'{"status": "running"}', False),
                            (b'[]', False), (b'<html>', False)):
            with self.subTest(body=body), patch('safe_eject.http.client.HTTPConnection') as connection:
                connection.return_value.getresponse.return_value.read.return_value = body
                self.assertEqual(safe_eject.running_copy(5005) is not None, known)
                connection.return_value.close.assert_called_once()

    def test_an_incomplete_check_is_not_called_safe(self):
        with patch('safe_eject.get_disk_locks', return_value=safe_eject.LockList(warnings=['Not checked.'])), \
                patch('sys.stdout', io.StringIO()) as out:
            safe_eject.run_cli(self.args(scan='/Volumes/Test'))
        self.assertIn('! Not checked.', out.getvalue())
        self.assertNotIn('safe to eject', out.getvalue())


if __name__ == "__main__":
    unittest.main()
