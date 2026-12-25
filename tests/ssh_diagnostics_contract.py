"""Security regression checks; no account installation or remote connections."""
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'diagnostics'
spec = importlib.util.spec_from_file_location('collector', SOURCE / 'collector.py')
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

def db_account_columns():
    import importlib.util
    spec = importlib.util.spec_from_file_location('db_account', SOURCE / 'db_account.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.COLUMNS


class DiagnosticsContract(unittest.TestCase):
    def test_syntax(self):
        subprocess.run(['sh', '-n', str(SOURCE / 'dispatcher.sh')], check=True)
        for path in SOURCE.glob('*.py'):
            compile(path.read_text(), str(path), 'exec')
        doc = (ROOT / 'docs/ssh-diagnostics.md').read_text()
        block = doc.split('```bash\n', 1)[1].split('\n```', 1)[0]
        subprocess.run(['bash', '-n'], input=block, text=True, check=True)

    def test_dispatcher_allowed_and_denied(self):
        for command in ('help', 'identity', 'memory', 'uptime'):
            result = subprocess.run(['/bin/sh', str(SOURCE / 'dispatcher.sh')], env={'SSH_ORIGINAL_COMMAND': command}, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(result.stdout.strip())
        for command in ('sh -c id', 'id', 'config extra', 'logs-text extra', 'logs-text /etc/shadow', 'config; id', 'logs\nid', '$(id)', '`id`', 'services --all', 'cat /etc/passwd', 'internal-sftp', ' config', 'config ', 'journal', 'journalctl -u nginx'):
            result = subprocess.run(['/bin/sh', str(SOURCE / 'dispatcher.sh')], env={'SSH_ORIGINAL_COMMAND': command}, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 126, command)
            self.assertEqual(result.stdout, '')
            self.assertIn('DENIED', result.stderr)

    def test_collector_rejects_arguments_before_privilege(self):
        for args in ([], ['config', '/etc/shadow'], ['shell'], ['logs;id'], ['logs-text', '/etc/shadow']):
            result = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), *args], capture_output=True, text=True)
            self.assertEqual(result.returncode, 126)
            self.assertNotIn('Traceback', result.stderr)

    def test_journal_parameters_are_validated_before_privilege(self):
        for request in ('', 'sshd', 'nginx 0', 'nginx 1441', 'nginx debug', 'nginx 10 err x', 'nginx err 10',
                        'nginx\nid', 'nginx;id', '../nginx', 'nginx  10', '--unit=sshd', 'nginx --grep=x',
                        'nginx ' + '1' * 300, 'nginx \xe9'):
            result = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), 'journal'],
                                    input=request.encode('latin-1') + b'\n', capture_output=True)
            self.assertEqual(result.returncode, 126, repr(request))
            self.assertEqual(result.stdout, b'')
            self.assertIn(b'DENIED', result.stderr)
        self.assertEqual(collector.parse_journal_request('mnscloud-api\n'), ('mnscloud-api', 60, 'info'))
        self.assertEqual(collector.parse_journal_request('mnscloud-api 1440 err'), ('mnscloud-api', 1440, 'err'))
        self.assertEqual(collector.parse_journal_request('mnscloud-api warning'), ('mnscloud-api', 60, 'warning'))

    def test_journal_is_bounded_and_masked(self):
        raw = json.dumps({'__REALTIME_TIMESTAMP': '1760500000000000', 'PRIORITY': '3',
                          'MESSAGE': 'login failed token=abc Authorization: Bearer xyz'})
        self.assertEqual(collector.journal_lines(raw),
                         ['2025-10-15T03:46:40.000000Z 3 login failed token=[REDACTED] Authorization: [REDACTED] [REDACTED]'])
        with patch.object(collector, 'run', return_value='') as run:
            result = collector.journal('mnscloud-api 30 warning')
        args = run.call_args.args[0]
        self.assertIn('--unit=mnscloud-api.service', args)
        self.assertIn('--since=-30min', args)
        self.assertIn('--priority=warning', args)
        self.assertIn('--lines=2000', args)
        self.assertEqual(result['lines'], [])
        dispatcher = (SOURCE / 'dispatcher.sh').read_text()
        self.assertIn('journal\\ *|container-logs\\ *|access-summary\\ *)', dispatcher)
        manage = (SOURCE / 'manage.py').read_text()
        self.assertIn("'journal'", manage)

    def test_container_logs_parameters_are_validated_before_privilege(self):
        for request in ('', 'nginx', 'docker', 'mnscloud-workers 0', 'mnscloud-workers 1441', 'mnscloud-workers err',
                        'mnscloud-workers 10 x', 'mnscloud-workers\nid', 'mnscloud-workers;id', '../mnscloud-workers',
                        'mnscloud-workers  10', '--since=1h', 'mnscloud-workers --follow', 'MNSCLOUD-WORKERS'):
            result = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), 'container-logs'],
                                    input=request.encode('latin-1') + b'\n', capture_output=True)
            self.assertEqual(result.returncode, 126, repr(request))
            self.assertEqual(result.stdout, b'')
            self.assertIn(b'container-logs CONTAINER [MINUTES]', result.stderr)
        self.assertEqual(collector.parse_container_request('mnscloud-workers\n'), ('mnscloud-workers', 60))
        self.assertEqual(collector.parse_container_request('mnscloud-workers 1440'), ('mnscloud-workers', 1440))

    def test_container_logs_are_bounded_ordered_and_masked(self):
        raw = ('2026-10-25T01:00:02.000000000Z [worker] handler=hr-timesheet claimed=2\n'
               '2026-10-25T01:00:01.000000000Z [worker] error token=abc Authorization: Bearer xyz\n')
        calls = []

        def runner(args, **kwargs):
            calls.append((args, kwargs))
            return raw

        result = collector.container_logs('mnscloud-workers 30', runner=runner)
        args, kwargs = calls[0]
        self.assertEqual(args, ['/usr/bin/docker', 'logs', '--timestamps', '--since', '30m', '--tail', '2000',
                                'mnscloud-workers'])
        self.assertTrue(kwargs['stderr'])
        self.assertEqual(result['lines'], [
            '2026-10-25T01:00:01.000000000Z [worker] error token=[REDACTED] Authorization: [REDACTED] [REDACTED]',
            '2026-10-25T01:00:02.000000000Z [worker] handler=hr-timesheet claimed=2'])
        self.assertEqual(result['container'], 'mnscloud-workers')

        def missing(args, **kwargs):
            raise subprocess.CalledProcessError(1, args)

        self.assertEqual(collector.container_logs('mnscloud-api', runner=missing)['lines'], 'UNAVAILABLE')
        dispatcher = (SOURCE / 'dispatcher.sh').read_text()
        self.assertIn('journal\\ *|container-logs\\ *|access-summary\\ *)', dispatcher)
        self.assertIn("'container-logs'", (SOURCE / 'manage.py').read_text())

    def test_env_is_literal(self):
        value = collector.parse_env("DB_PASS='$(id); `id`'\nUNKNOWN=secret\n")
        self.assertEqual(value['DB_PASS'], '$(id); `id`')
        self.assertEqual(collector.public_value('DB_PASS', value['DB_PASS']), 'SET')
        for text in ('DB_PASS=a\nDB_PASS=b', "DB_PASS='multiline\nsecret'", 'source /etc/profile'):
            with self.assertRaises(ValueError):
                collector.parse_env(text)

    def test_redaction(self):
        values = {'DB_PASS': 'CANARY_PASSWORD', 'JWT_SECRET': 'CANARY_JWT', 'UNKNOWN': 'CANARY_UNKNOWN', 'RABBITMQ_URL': 'amqp://user:CANARY_URL@broker.example:5672/CANARY_PATH?key=CANARY_QUERY#CANARY_FRAGMENT', 'DB_HOST': 'db.example', 'DB_PORT': '3306'}
        result = json.dumps(collector.config_report({'api': values}))
        self.assertNotIn('CANARY', result)
        self.assertIn('broker.example', result)
        self.assertEqual(collector.public_value('DB_PASS', ''), 'EMPTY')
        self.assertEqual(collector.public_value('RABBITMQ_URL', 'file:///etc/shadow'), 'INVALID_ENDPOINT')

    def test_config_checks(self):
        result = collector.config_report({'workers': {'WORKER_HANDLERS': 'agent-health'}, 'api': {'DENO_ENV': 'production', 'APP_DEBUG': 'true', 'DB_PORT': '0'}}, True)
        self.assertIn({'key': 'DB_PASS', 'status': 'MISSING'}, result['workers']['issues'])
        self.assertIn({'key': 'APP_DEBUG', 'status': 'DISABLE_IN_PRODUCTION'}, result['api']['issues'])
        self.assertIn({'key': 'DB_PORT', 'status': 'INVALID_PORT'}, result['api']['issues'])

    def test_logs_never_return_raw_fields(self):
        raw = json.dumps({'MESSAGE': 'Error password=CANARY Bearer secret email@example.com', '__REALTIME_TIMESTAMP': '123', 'PRIORITY': '3', '_HOSTNAME': 'CANARY'})
        self.assertEqual(collector.summarize_logs(raw), [{'timestamp_us': '123', 'priority': '3', 'category': 'ERROR'}])
        malicious = json.dumps({'MESSAGE': 'CANARY', '__REALTIME_TIMESTAMP': 'CANARY', 'PRIORITY': 'CANARY'})
        self.assertNotIn('CANARY', json.dumps(collector.summarize_logs(malicious)))

    def test_log_text_masks_secrets(self):
        lines = [
            'curl -H "Authorization: Bearer CANARY_BEARER" https://api.example',
            'token=CANARY_TOKEN password: CANARY_PASSWORD DB_PASS="CANARY_DB"',
            'jwt eyJhbGciOiJIUzI1NiJ9.eyJDQU5BUlkiOjF9.CANARYsignature',
            'amqp://user:CANARY_URL@broker.example:5672/',
            '--api-token CANARY_FLAG --password=CANARY_FLAG2',
            'staged 1C3A57D9B85511F1935FBC2411F7DD2DCANARY',
            '"secret": "CANARY_JSON", "api_key":"CANARY_KEY"',
            '-----BEGIN OPENSSH PRIVATE KEY----- CANARY_PEM',
        ]
        for line in lines:
            self.assertNotIn('CANARY', collector.mask_line(line), line)
        visible = collector.mask_line('\x1b[31mE: Unable to locate package unixodbc-dev\x1b[0m\x07')
        self.assertEqual(visible, 'E: Unable to locate package unixodbc-dev')
        self.assertTrue(collector.mask_line('x' * 1000).endswith('[TRUNCATED]'))

    def test_log_text_reader_rejects_links_and_bounds_output(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'install.log'
            path.write_text(''.join(f'line {i} token=CANARY{i}\n' for i in range(500)))
            result = collector.tail_log(path)
            lines = result['tail']
            self.assertEqual(len(lines), collector.LOG_TEXT_LINES)
            self.assertEqual(lines[-1], 'line 499 token=[REDACTED]')
            self.assertNotIn('CANARY', json.dumps(result))
            link = Path(folder) / 'link.log'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                collector.tail_log(link)
            hard = Path(folder) / 'hard.log'
            hard.hardlink_to(path)
            with self.assertRaises(ValueError):
                collector.tail_log(hard)

    def test_highlights_survive_long_post_failure_output(self):
        lines = ['step 1 ok', 'apt-get install x', 'E: Unable to locate package CANARY password=CANARY',
                 'Last failed command: apt-get install x'] + [f'#define SUMMARY_{i} 1' for i in range(300)]
        found = collector.highlights(lines)
        self.assertIn('4: Last failed command: apt-get install x', found)
        self.assertTrue(any(line.startswith('3: E: Unable to locate package') for line in found))
        self.assertIn('1: step 1 ok', found)  # context before the failure
        self.assertNotIn('password=CANARY', json.dumps(found))
        self.assertLessEqual(len(collector.highlights(['error'] * 500)), collector.LOG_HIGHLIGHT_LINES)

    def test_journal_text_is_masked(self):
        raw = json.dumps({'MESSAGE': 'failed password=CANARY', '__REALTIME_TIMESTAMP': '123'})
        self.assertEqual(collector.journal_text(raw), ['123 failed password=[REDACTED]'])

    def test_voip_engines_are_covered(self):
        dispatcher = (SOURCE / 'dispatcher.sh').read_text()
        for unit in ('asterisk', 'freeswitch', 'kamailio', 'opensips'):
            self.assertIn(unit, collector.UNITS)
            self.assertIn(unit + '.service', dispatcher)
        self.assertEqual(collector.LOG_FILES['kamailio-err'], Path('/var/log/mnscloud/kamailio/kamailio.err.log'))
        self.assertEqual(collector.LOG_FILES['kamailio-out'], Path('/var/log/mnscloud/kamailio/kamailio.out.log'))
        for checkout in ('asterisk', 'freeswitch', 'kamailio-softswitch', 'opensips-sbc'):
            self.assertIn(checkout, collector.CHECKOUTS)

    def test_realtime_edges_are_covered(self):
        dispatcher = (SOURCE / 'dispatcher.sh').read_text()
        for unit in ('rtpengine-daemon', 'mnscloud-media-heartbeat', 'coturn', 'mnscloud-turn-sync',
                     'mnscloud-webrtc-sync', 'kamailio', 'nginx'):
            self.assertIn(unit, collector.UNITS)
            self.assertIn(unit + '.service', dispatcher)
        self.assertEqual(collector.LOG_FILES['turn'], Path('/var/log/mnscloud/turn/turnserver.log'))
        for checkout in ('media', 'turn', 'kamailio-webrtc'):
            self.assertIn(checkout, collector.CHECKOUTS)
        with patch.object(collector, 'run', side_effect=OSError), \
                patch.object(collector, 'trusted_read', side_effect=OSError):
            result = collector.versions()
        self.assertEqual(result['diagnostics'], '4.13')
        for key in ('rtpengine-daemon', 'coturn', 'clickhouse-server', 'vector', 'pdns-server', 'pdns-recursor',
                    'dnsdist', 'dns_checkout_version', 'access-gateway_checkout_version', 'media_checkout_version',
                    'turn_checkout_version', 'logs_checkout_version',
                    'kamailio-webrtc_checkout_version'):
            self.assertEqual(result[key], 'UNAVAILABLE')

    def test_db_reports_newest_prepared_release_not_base_checkout(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root) / 'mnscloud-db-releases'
            parent.mkdir()
            for name in ('v0.1.9-' + 'a' * 64, 'v0.1.10-' + 'b' * 64, 'v0.1.2-' + 'c' * 64, 'notes'):
                (parent / name).mkdir()
            with patch.object(Path, 'lstat', return_value=os.stat_result((0o40755, 0, 0, 0, 0, 0, 0, 0, 0, 0))):
                self.assertEqual(collector.db_release_version(parent), '0.1.10')
            self.assertEqual(collector.db_release_version(Path(root) / 'missing'), 'UNAVAILABLE')
        with patch.object(collector, 'run', side_effect=OSError), \
                patch.object(collector, 'trusted_read', side_effect=OSError):
            result = collector.versions()
        self.assertNotIn('db_checkout_version', result)
        self.assertIn('db_release_version', result)

    def test_asterisk_odbc_reports_pool_state_without_dsn(self):
        sample = ('ODBC DSN Settings\n-----------------\n\n  Name:   mnscloud\n  DSN:    CANARY_DSN\n'
                  '    Number of active connections: 1 (out of 1)\n    Logging: Disabled\n')
        with patch.object(collector, 'run', return_value=sample):
            result = collector.asterisk_odbc()
        self.assertEqual(result['status'], 'OK')
        self.assertEqual(result['pools'], [{'name': 'mnscloud', 'active': 1, 'max': 1, 'status': 'CONNECTED'}])
        self.assertNotIn('CANARY', json.dumps(result))
        with patch.object(collector, 'run', side_effect=OSError):
            self.assertEqual(collector.asterisk_odbc()['status'], 'ASTERISK_UNAVAILABLE')

    def test_connectivity_has_no_credentials(self):
        with patch.object(collector.socket, 'create_connection', side_effect=OSError) as connect:
            result = collector.connectivity({'api': {'RABBITMQ_URL': 'amqp://user:secret@broker.example:5672/'}})
            connect.assert_called_once_with(('broker.example', 5672), timeout=2)
            self.assertNotIn('secret', json.dumps(result))

    def test_reader_rejects_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'env'
            path.write_text('DB_PASS=CANARY')
            with self.assertRaises(ValueError):
                collector.trusted_read(path)
            link = Path(folder) / 'link'
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                collector.trusted_read(link)

    def test_cyber_security_units_are_covered(self):
        dispatcher = (SOURCE / 'dispatcher.sh').read_text()
        for unit in ('crowdsec', 'crowdsec-firewall-bouncer'):
            self.assertIn(unit, collector.UNITS)
            self.assertIn(unit + '.service', dispatcher)
            self.assertEqual(collector.parse_journal_request(unit + ' 120'), (unit, 120, 'info'))

    def test_platform_modules_are_covered(self):
        dispatcher = (SOURCE / 'dispatcher.sh').read_text()
        for unit in ('mnscloud-authentication', 'mnscloud-authentication-config', 'mnscloud-openvault',
                     'mnscloud-openvault-tls-renew', 'mnscloud-webapps', 'mnscloud-webapps-sync', 'incus',
                     'mnscloud-grow-rootfs', 'mnscloud-agent', 'mnscloud-logs-storage', 'mnscloud-logs-ingest',
                     'mnscloud-logs-config', 'pdns', 'pdns-recursor', 'dnsdist', 'mnscloud-access-gateway'):
            self.assertIn(unit, collector.UNITS)
            self.assertIn(unit + '.service', dispatcher)
        for name in ('authentication', 'openvault', 'logs', 'dns', 'access-gateway'):
            self.assertIn(name, collector.FILES)
        for checkout in ('webapps', 'agent'):
            self.assertIn(checkout, collector.CHECKOUTS)
        self.assertEqual(collector.LOG_FILES['agent-install'], Path('/var/log/mnscloud-agent-install.log'))
        self.assertEqual(collector.LOG_FILES['freeradius'], Path('/var/log/freeradius/radius.log'))

    def test_module_env_values_fail_closed(self):
        values = {'DB_PASS': 'CANARY_DB', 'DB_HOST': '10.0.0.5', 'AUTHENTICATION_LISTEN_ADDRESS': '10.0.0.9',
                  'AUTHENTICATION_SERVER_UUID': '83F11847C7E511F19300BC2411F7DD2D',
                  'MNSCLOUD_API_BASE_URL': 'https://api.example/api/v1?token=CANARY_Q'}
        result = json.dumps(collector.config_report({'authentication': values}))
        self.assertNotIn('CANARY', result)
        self.assertIn('10.0.0.9', result)
        vault = {'OPENVAULT_AWSKMS_KEY_ID': 'arn:aws:kms:CANARY', 'OPENVAULT_NODE_ID': 'openvault-prod1'}
        self.assertNotIn('CANARY', json.dumps(collector.config_report({'openvault': vault})))
        checks = collector.config_report({'authentication': {'DB_HOST': 'x'}}, True)
        self.assertIn({'key': 'DB_PASS', 'status': 'MISSING'}, checks['authentication']['issues'])

    def test_radius_log_masks_usernames(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'radius.log'
            path.write_text('Wed Oct 14 08:13:22 2026 : Auth: (0) Login OK: [CANARY.user] (from client X_1 port 0)\n'
                            'Wed Oct 14 08:13:23 2026 : Auth: (2) Login incorrect: [CANARY2] (from client X_1 port 0)\n'
                            'Wed Oct 14 08:13:24 2026 : Error: rlm_sql failed\n')
            result = collector.tail_log(path, mask_users=True)
            self.assertNotIn('CANARY', json.dumps(result))
            self.assertIn('Login OK: [USER] (from client X_1 port 0)', result['tail'][0])
            self.assertTrue(any('rlm_sql failed' in line for line in result['highlights']))
            self.assertIn('CANARY', json.dumps(collector.tail_log(path)))  # only the engine log is user-masked


def dispatch(command):
    return subprocess.run(['/bin/sh', str(SOURCE / 'dispatcher.sh')], env={'SSH_ORIGINAL_COMMAND': command},
                          capture_output=True, text=True, timeout=20)


class DiagnosticsV4Contract(unittest.TestCase):
    def test_operation_lists_agree(self):
        spec_manage = importlib.util.spec_from_file_location('manage', SOURCE / 'manage.py')
        manage = importlib.util.module_from_spec(spec_manage)
        spec_manage.loader.exec_module(manage)
        self.assertEqual(set(manage.OPERATIONS), set(collector.OPERATIONS))
        help_text = dispatch('help').stdout
        for operation in collector.OPERATIONS:
            self.assertIn('  ' + operation, help_text)
        self.assertIn('diagnostics ' + collector.DIAGNOSTICS_VERSION, help_text)

    def test_rollback_rejects_paths_outside_backups(self):
        spec_manage = importlib.util.spec_from_file_location('manage', SOURCE / 'manage.py')
        manage = importlib.util.module_from_spec(spec_manage)
        spec_manage.loader.exec_module(manage)
        with tempfile.TemporaryDirectory() as root:
            backups = Path(root) / 'backups'
            (backups / 'good').mkdir(parents=True)
            with patch.object(manage, 'BACKUPS', backups):
                # '<backups>/..' has <backups> as its lexical parent; it must still be refused.
                for requested in (backups / '..', backups / 'good' / '..' / '..', backups / 'missing'):
                    with self.assertRaisesRegex(RuntimeError, 'local diagnostic backup directory'):
                        manage.restore(requested)

    def test_unverified_tls_probe_is_loopback_only(self):
        target = {'name': 'openvault', 'scheme': 'https', 'host': '192.0.2.10', 'port': 8200, 'path': '/',
                  'configError': None}
        with patch.object(collector.http.client, 'HTTPSConnection') as connection:
            result = collector.probe(target)
        connection.assert_not_called()
        self.assertEqual(result['status'], 'CONNECTION_FAILED')

    def test_runtime_products_are_covered(self):
        # Every runtime product the Agent reports must be readable by artifacts and versions.
        main = (ROOT / 'main.ts').read_text()
        block = main.split('async function collectRuntimeVersions', 1)[1].split('runtimeVersionCache = {', 1)[0]
        products = set(__import__('re').findall(r'"/opt/mnscloud/mnscloud-([a-z0-9-]+)"', block))
        # Conventional module runtimes are reported from one list (main.ts CONVENTIONAL_MODULE_RUNTIMES).
        conventional = main.split('const CONVENTIONAL_MODULE_RUNTIMES = [', 1)[1].split(']', 1)[0]
        products |= set(__import__('re').findall(r'"([a-z0-9-]+)"', conventional))
        self.assertTrue(products)
        self.assertEqual(products, set(collector.RUNTIME_CHECKOUTS))
        for product in products:
            self.assertTrue(product in collector.FILES or product in collector.CHECKOUTS
                            or product in ('kamailio-webrtc',), product)

    def test_dispatcher_normalizes_habits_but_still_denies(self):
        for command in ('mns-diagnostics help', 'help 2>/dev/null', 'help 2>&1', 'mns-diagnostics uptime 2>/dev/null'):
            result = dispatch(command)
            self.assertEqual(result.returncode, 0, command)
            self.assertTrue(result.stdout.strip())
        for command in ('help; id', 'help 2>/tmp/x', 'help 2>/dev/null; id', 'mns-diagnostics sh -c id',
                        'help 2>&1 2>&1', 'artifacts x', 'health 8.8.8.8', 'access-summary', 'access-summaryx',
                        'schema-status SELECT'):
            if command == 'access-summary':
                continue  # valid; needs the sudo collector
            result = dispatch(command)
            self.assertEqual(result.returncode, 126, command)
            self.assertEqual(result.stdout, '')
            self.assertIn("Run 'help'", result.stderr)
        identity = dispatch('identity')
        self.assertEqual(identity.returncode, 0)
        self.assertEqual(len(identity.stdout.strip().splitlines()), 2)

    def test_parameters_are_validated_before_privilege(self):
        for request in ('abc', '0', '1441', '10 10', '-5', '10;id', '9' * 10):
            result = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), 'access-summary'],
                                    input=request.encode() + b'\n', capture_output=True)
            self.assertEqual(result.returncode, 126, request)
            self.assertIn(b'DENIED', result.stderr)
        self.assertEqual(collector.parse_access_request('\n'), 15)
        self.assertEqual(collector.parse_access_request('120\n'), 120)
        self.assertEqual(collector.parse_journal_request('mnscloud-asterisk-logs 30'), ('mnscloud-asterisk-logs', 30, 'info'))
        for request in ('mnscloud-', 'mnscloud--x', 'mnscloudx', 'sshd-mnscloud-x'):
            with self.assertRaises(PermissionError):
                collector.parse_journal_request(request)
        for args in (['artifacts', 'x'], ['health', '/etc/shadow'], ['schema-status', 'SELECT 1']):
            result = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), *args], capture_output=True)
            self.assertEqual(result.returncode, 126)

    def test_access_summary_aggregates_without_clients_queries_or_agents(self):
        now = collector.datetime(2026, 10, 19, 16, 0, tzinfo=collector.timezone.utc)
        rows = [
            '203.0.113.9 - CANARYUSER [19/Oct/2026:12:58:00 -0300] "POST /api/v1/system/ai/providers/'
            '9F1C2E3D4B5A69788796A5B4C3D2E1F0?token=CANARY HTTP/2.0" 200 155 "-" "CANARY-agent"',
            '2804:8094::1 - - [19/Oct/2026:12:59:00 -0300] "GET /api/v1/tenants/12345/domains/CANARY.example.com '
            'HTTP/2.0" 404 70 "https://CANARY.example/" "Deno/2.8.1"',
            '198.51.100.7 - - [19/Oct/2026:11:00:00 -0300] "GET /old HTTP/1.1" 200 1 "-" "-"',
            'garbage CANARY line',
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'access.log'
            path.write_text('\n'.join(rows) + '\n')
            result = collector.access_summary(15, path, now)
        text = json.dumps(result)
        self.assertNotIn('CANARY', text)
        self.assertNotIn('203.0.113.9', text)
        self.assertEqual(result['total'], 2)
        self.assertTrue(result['windowComplete'])
        self.assertIn({'method': 'POST', 'path': '/api/v1/system/ai/providers/:id', 'status': 200, 'count': 1},
                      result['top'])
        self.assertIn({'method': 'GET', 'path': '/api/v1/tenants/:id/domains/:value', 'status': 404, 'count': 1},
                      result['top'])
        self.assertEqual(collector.normalize_path('/a/b/c/d/e/f/g/h/i/j'), '/a/b/c/d/e/f/g/h/...')

    def test_agent_events_keep_listed_fields_only(self):
        lines = [
            {'PRIORITY': '6', 'MESSAGE': '[mnscloud-agent] 2026-10-19T16:35:33.418Z Runtime update completed. '
                                         '{"jobUUID":"65372109189346B2A10139BF13688E02","product":"mnscloud-app",'
                                         '"targetRef":"v0.2.86","scheduled":false,"password":"CANARY","nested":{"x":1}}'},
            {'PRIORITY': '4', 'MESSAGE': '[mnscloud-agent] 2026-10-19T16:36:00.000Z Failed to report job failure. '
                                         '{"error":"POST failed Authorization: Bearer CANARY_TOKEN"}'},
            {'PRIORITY': '6', 'MESSAGE': '[mnscloud-agent] 2026-10-19T16:38:54.096Z Agent resource usage. '
                                         '{"rssBytes":97243136,"uptimeSeconds":38529,"jobPolling":false}'},
            {'PRIORITY': '6', 'MESSAGE': 'unrelated CANARY output'},
        ]
        result = collector.agent_events('\n'.join(json.dumps(line) for line in lines))
        text = json.dumps(result)
        self.assertNotIn('CANARY', text)
        self.assertEqual(result['events'][0]['targetRef'], 'v0.2.86')
        self.assertNotIn('password', result['events'][0])
        self.assertEqual(result['events'][1]['level'], 'warn')
        self.assertEqual(result['resource']['rssBytes'], 97243136)
        self.assertEqual(result['levels24h'], {'info': 2, 'warn': 1})

    def test_health_targets_are_local_and_fields_are_listed(self):
        self.assertEqual(collector.local_address('0.0.0.0'), '127.0.0.1')
        self.assertEqual(collector.local_address('127.0.0.1'), '127.0.0.1')
        self.assertIsNone(collector.local_address('8.8.8.8'))
        self.assertIsNone(collector.local_address('api.example.com'))
        targets = collector.health_targets({'api': {'APP_HOST': '8.8.8.8', 'APP_PORT': '8000'},
                                            'openvault': {'OPENVAULT_MODE': 'x'}}, {'WEBAPPS_LISTEN_PORT': '99999'},
                                           True)
        by_name = {target['name']: target for target in targets}
        self.assertEqual(by_name['api']['configError'], 'NOT_A_LOCAL_ADDRESS_OR_PORT')
        self.assertEqual(by_name['webapps']['configError'], 'NOT_A_LOCAL_ADDRESS_OR_PORT')
        self.assertEqual((by_name['app']['host'], by_name['app']['port'], by_name['app']['path']),
                         ('127.0.0.1', 8080, '/build.json'))
        self.assertTrue(by_name['openvault']['path'].startswith('/v1/sys/health?'))
        self.assertNotIn('logs-clickhouse', by_name)

        class Response:
            status = 200

            def read(self, size):
                return json.dumps({'status': 'ok', 'version': '1.3.661', 'database': 'connected',
                                   'secret': 'CANARY', 'environment': {'nested': 'CANARY'}}).encode()

            def getheader(self, name):
                return None

        class Connection:
            def request(self, method, path, headers):
                assert method == 'GET' and 'Authorization' not in headers

            def getresponse(self):
                return Response()

            def close(self):
                pass

        api = {'name': 'api', 'scheme': 'http', 'host': '127.0.0.1', 'port': 8000, 'path': '/health',
               'configError': None}
        result = collector.probe(api, lambda target: Connection())
        self.assertEqual(result['status'], 'OK')
        self.assertEqual(result['fields'], {'status': 'ok', 'version': '1.3.661', 'database': 'connected'})
        self.assertNotIn('CANARY', json.dumps(result))
        dropped = []
        with patch.object(collector, 'load_configs', return_value={}), \
                patch.object(collector, 'trusted_read', side_effect=FileNotFoundError), \
                patch.object(collector, 'probe', side_effect=lambda target: {'name': target['name']}):
            collector.health(drop=lambda: dropped.append(True))
        self.assertEqual(dropped, [True])

    def test_artifacts_read_listed_build_fields_inside_release_tree(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            release = root / 'releases' / 'pos' / 'v1.0.11-abc'
            release.mkdir(parents=True)
            (release / 'build.json').write_text(json.dumps({'product': 'mnscloud-pos', 'version': '1.0.11',
                                                            'ref': 'v1.0.11', 'token': 'CANARY',
                                                            'buildRef': 'x; rm -rf /'}))
            (release / 'index.html').write_text('<html>')
            (root / 'current').mkdir()
            (root / 'current' / 'pos').symlink_to(release)
            outside = root / 'outside'
            outside.mkdir()
            (outside / 'build.json').write_text('{"version": "CANARY"}')
            (root / 'current' / 'evil').symlink_to(outside)
            result = collector.webapps_artifacts(root)
        self.assertEqual(result['evil'], 'UNEXPECTED_RELEASE_TARGET')
        self.assertEqual(result['pos']['version'], '1.0.11')
        self.assertEqual(result['pos']['release'], 'v1.0.11-abc')
        self.assertEqual(result['pos']['buildRef'], 'REDACTED')
        self.assertEqual(len(result['pos']['indexSha256']), 64)
        self.assertNotIn('CANARY', json.dumps(result))
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / 'VERSION').write_text('v1.3.661\n')
            self.assertEqual(collector.build_metadata(Path(folder)), {'version': 'v1.3.661'})
            link = Path(folder) / 'linked'
            link.mkdir()
            (link / 'build.json').symlink_to('/etc/hostname')
            self.assertEqual(collector.build_metadata(link)['build'], 'UNREADABLE_OR_UNSAFE')

    def test_network_listeners_have_no_processes(self):
        sample = ('tcp   LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1,fd=6))\n'
                  'tcp   LISTEN 0 4096 [::]:22 [::]:*\nudp   UNCONN 0 0 172.31.200.10:5060 0.0.0.0:*\n')
        self.assertEqual(collector.parse_listeners(sample), [
            {'proto': 'tcp', 'address': '[::]', 'port': 22}, {'proto': 'tcp', 'address': '0.0.0.0', 'port': 443},
            {'proto': 'udp', 'address': '172.31.200.10', 'port': 5060}])

    def test_voip_summary_returns_counters_only(self):
        outputs = {
            'stats.get_statistics': 'usrloc:registered_users = 3\nusrloc:location_contacts = 4\nCANARY = x\n',
            'core show channels count': '2 active channels\n1 active call\n9 calls processed\n',
            'pjsip show contacts': 'Contact: CANARY/sip:1001@10.0.0.1\n\nObjects found: 5\n',
            'pjsip show endpoints': 'Objects found: 7\n',
            'pjsip show registrations': 'No objects found.\n',
        }

        def runner(args):
            for key, value in outputs.items():
                if key in args:
                    return value
            raise OSError

        tools = {name: '/bin/sh' if name in ('kamailio', 'asterisk') else '/nonexistent' for name in collector.VOIP_TOOLS}
        with patch.dict(collector.VOIP_TOOLS, tools):
            result = collector.voip_summary(runner)
        self.assertEqual(result['kamailio'], {'usrloc:registered_users': 3, 'usrloc:location_contacts': 4})
        self.assertEqual(result['asterisk'], {'activeChannels': 2, 'activeCalls': 1, 'callsProcessed': 9,
                                              'pjsipContacts': 5, 'pjsipEndpoints': 7, 'pjsipRegistrations': 0})
        self.assertNotIn('freeswitch', result)
        self.assertNotIn('CANARY', json.dumps(result))

    def test_gateway_summary_returns_states_and_counts_only(self):
        now = 1_800_000_000.0

        def journal(*rows):
            return ''.join(json.dumps({'__REALTIME_TIMESTAMP': str(int(when * 1e6)), 'MESSAGE': text}) + '\n'
                           for when, text in rows)

        def runner_for(active='active', sessions=2, table=True, port=7443, rows=()):
            outputs = {
                'show': 'LoadState=loaded\nActiveState=%s\nSubState=running\nNRestarts=1\n'
                        'ActiveEnterTimestamp=Wed 2027-01-15 08:00:00 UTC\nEnvironment=CANARY=1\n' % active,
                'list-units': ''.join('mnscloud-access-gateway-session-CANARY%d.service loaded active running '
                                      'CANARY 198.51.100.%d\n' % (i, i) for i in range(sessions))
                              + 'mnscloud-access-gateway.service loaded active running x\n',
                'tables': 'table inet filter\n' + ('table inet mnscloud_access_gateway\n' if table else ''),
                'ss': 'tcp LISTEN 0 511 10.0.0.5:%d 0.0.0.0:* users:(("CANARY",pid=1,fd=6))\n' % port,
                'journalctl': journal(*rows),
            }

            def runner(args):
                for key in ('show', 'list-units', 'tables'):
                    if key in args:
                        return outputs[key]
                if args[0].endswith('/ss'):
                    return outputs['ss']
                if args[0].endswith('/journalctl'):
                    self.assertIn('--unit=mnscloud-access-gateway.service', args)
                    return outputs['journalctl']
                raise OSError
            return runner

        def reader(path):
            self.assertEqual(path, collector.GATEWAY_ENV)
            return 'MNSCLOUD_API_BASE_URL=https://api.example/api/v1\nACCESS_GATEWAY_LISTEN_PORT=7443\n'

        present = patch.object(collector.os.path, 'lexists', return_value=True)
        present.start()
        self.addCleanup(present.stop)
        healthy = collector.gateway_summary(runner_for(rows=(
            (now - 600, '[mnscloud-access-gateway] listening on 10.0.0.5:7443'),
            (now - 300, '[mnscloud-access-gateway] heartbeat failed: Control plane rejected the request '
                        '(HTTP 503 ACCESS_GATEWAY_UNAVAILABLE); CANARY hint token=CANARY'),
            (now - 200, '[mnscloud-access-gateway] connection CANARY: sandbox failed: CANARY'),
        )), reader, now)
        self.assertEqual(healthy['status'], 'OK')
        self.assertEqual(healthy['activeSessions'], 2)
        self.assertIs(healthy['nftTablePresent'], True)
        self.assertEqual(healthy['listener'], {'port': 7443, 'bound': True, 'binding': 'OK'})
        self.assertEqual(healthy['controller']['NRestarts'], 1)
        self.assertNotIn('Environment', healthy['controller'])
        self.assertEqual(healthy['heartbeat']['result'], 'NO_RECENT_FAILURE')
        self.assertEqual(healthy['heartbeat']['failuresInWindow'], 1)
        self.assertEqual(healthy['heartbeat']['lastFailure'], {'httpStatus': 503, 'code': 'ACCESS_GATEWAY_UNAVAILABLE'})
        self.assertNotIn('CANARY', json.dumps(healthy))
        self.assertNotIn('198.51.100', json.dumps(healthy))

        failing = collector.gateway_summary(runner_for(table=False, port=9000, rows=(
            (now - 30, '[mnscloud-access-gateway] heartbeat failed: fetch failed CANARY'),)), reader, now)
        self.assertEqual(failing['status'], 'DEGRADED')
        self.assertEqual(failing['heartbeat']['result'], 'FAILED')
        self.assertEqual(failing['heartbeat']['lastFailure'], {'httpStatus': None, 'code': 'NETWORK_OR_LOCAL_ERROR'})
        self.assertIs(failing['nftTablePresent'], False)
        self.assertIs(failing['listener']['bound'], False)
        self.assertNotIn('CANARY', json.dumps(failing))
        stopped = collector.gateway_summary(runner_for(active='inactive', sessions=0), reader, now)
        self.assertEqual(stopped['heartbeat']['result'], 'CONTROLLER_NOT_ACTIVE')
        self.assertEqual(stopped['activeSessions'], 0)

        def absent(args):
            raise AssertionError('no command runs on a host without the gateway')
        with patch.object(collector.os.path, 'lexists', return_value=False):
            self.assertEqual(collector.gateway_summary(absent, reader, now), {'status': 'NOT_AN_ACCESS_GATEWAY_HOST'})

        def bad_reader(path):
            return 'ACCESS_GATEWAY_LISTEN_PORT=22\n'
        self.assertEqual(collector.gateway_listen_port(bad_reader), (7443, 'INVALID_PORT'))
        result = dispatch('gateway-summary extra')
        self.assertEqual(result.returncode, 126)

    def test_schema_status_uses_fixed_queries_after_dropping_privileges(self):
        calls, dropped = [], []

        def runner(sql):
            calls.append(sql)
            if 'SchemaAppliedRevision' in sql:
                return 'primary\tv0.1.495\t2026-10-19 16:00:00.000000\n'
            return 'verify\tv0.1.495\tsuccess\t2026-10-19 16:00:00\tNULL\tNULL\t2026-10-19 15:59:00\n'

        with patch.object(collector, 'trusted_read', return_value='DB_NAME=clouddb\nDB_ROOT_PASSWORD=CANARY\n'):
            result = collector.schema_status(drop=lambda: dropped.append(True), runner=runner)
        self.assertEqual(dropped, [True])
        self.assertEqual(calls, [collector.SCHEMA_REVISION_SQL, collector.SCHEMA_JOBS_SQL])
        self.assertEqual(result['appliedRevisions'][0]['releaseTag'], 'v0.1.495')
        self.assertIsNone(result['reconcileJobs'][0]['finishedAt'])
        self.assertNotIn('CANARY', json.dumps(result))
        with patch.object(collector, 'trusted_read', side_effect=FileNotFoundError):
            self.assertEqual(collector.schema_status(drop=lambda: None)['status'], 'NOT_A_DATABASE_HOST')
        for sql in (collector.SCHEMA_REVISION_SQL, collector.SCHEMA_JOBS_SQL):
            self.assertTrue(sql.startswith('SELECT '))
            self.assertNotIn('Message', sql)
            self.assertNotIn('Json', sql)

    def test_schema_plan_reads_one_tag_through_the_restricted_account(self):
        calls, dropped = [], []
        plan = {'plan': {'expand_only': False, 'destructive_ops': 1,
                         'operations': [{'op': 'retire_routine', 'routine': 'ProcOld'}]}}

        def runner(sql):
            calls.append(sql)
            return ('inspect\tsuccess\t-\t\n'
                    'plan\tsuccess\t-\t' + json.dumps(plan) + '\n'
                    'apply\tfailed\tCONFIRM_DESTRUCTIVE_REQUIRED\t\n')

        with patch.object(collector, 'trusted_read', return_value='DB_NAME=clouddb\nDB_ROOT_PASSWORD=CANARY\n'):
            result = collector.schema_plan('v0.1.600', drop=lambda: dropped.append(True), runner=runner)
        self.assertEqual(dropped, [True])
        self.assertEqual(calls, [collector.schema_plan_sql('v0.1.600')])
        self.assertTrue(calls[0].startswith('SELECT SrjStage'))
        self.assertIn("SrjDbReleaseTag = 'v0.1.600'", calls[0])
        self.assertEqual(result['plan']['operations'][0]['op'], 'retire_routine')
        self.assertEqual([job['stage'] for job in result['jobs']], ['inspect', 'plan', 'apply'])
        self.assertNotIn('CANARY', json.dumps(result))
        self.assertIn('SrjResultJson', db_account_columns()['SchemaReconcileJob'])
        for tag in ("v1.2.3' OR '1'='1", 'SELECT 1', 'v1.2', 'latest', ''):
            with self.assertRaises(ValueError):
                collector.parse_schema_plan_request(tag)
            out = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), 'schema-plan'],
                                 input=tag.encode() + b'\n', capture_output=True)
            self.assertEqual(out.returncode, 126, tag)
        self.assertIn('schema-plan', (SOURCE / 'manage.py').read_text())
        self.assertIn('schema-plan TAG', (SOURCE / 'dispatcher.sh').read_text())

    def test_db_account_grants_are_column_scoped(self):
        spec_db = importlib.util.spec_from_file_location('db_account', SOURCE / 'db_account.py')
        db_account = importlib.util.module_from_spec(spec_db)
        spec_db.loader.exec_module(db_account)
        tables = {'SchemaAppliedRevision', 'SchemaReconcileJob'}
        allowed = [
            'GRANT USAGE ON *.* TO `mns-diagnostics`@`localhost` IDENTIFIED VIA unix_socket',
            'GRANT SELECT (`SarStatus`, `SarClusterKey`) ON `clouddb`.`SchemaAppliedRevision` TO `mns-diagnostics`@`localhost`',
        ]
        self.assertEqual(db_account.unexpected_grants(allowed, 'clouddb', tables), [])
        for line in ('GRANT SELECT ON `clouddb`.`Secret` TO `mns-diagnostics`@`localhost`',
                     'GRANT SELECT (`SrjLastErrorMessage`) ON `clouddb`.`SchemaReconcileJob` TO `mns-diagnostics`@`localhost`',
                     'GRANT SELECT (`SarStatus`) ON `otherdb`.`SchemaAppliedRevision` TO `mns-diagnostics`@`localhost`',
                     'GRANT ALL PRIVILEGES ON *.* TO `mns-diagnostics`@`localhost`'):
            self.assertEqual(db_account.unexpected_grants(allowed + [line], 'clouddb', tables), [line])
        statements = []

        def run(statement, database, password):
            statements.append(statement)
            if statement.startswith('SELECT TABLE_NAME'):
                return 'SchemaAppliedRevision\nSchemaReconcileJob\n'
            if statement.startswith('SHOW GRANTS'):
                return '\n'.join(allowed) + '\n'
            return ''

        with patch.object(db_account, 'DB_ENV', Path('/etc/hostname')), \
                patch.object(db_account, 'MARIADB', Path('/bin/sh')), \
                patch.object(db_account.pwd, 'getpwnam'), \
                patch.object(db_account, 'private_env', return_value={'DB_NAME': 'clouddb'}):
            self.assertEqual(db_account.converge(run)['status'], 'CONVERGED')
        self.assertIn("CREATE USER IF NOT EXISTS 'mns-diagnostics'@'localhost' IDENTIFIED VIA unix_socket;", statements)
        self.assertFalse(any('IDENTIFIED BY' in statement or 'PASSWORD' in statement for statement in statements))
        self.assertFalse(any(statement.startswith('REVOKE') for statement in statements))


class StorageContract(unittest.TestCase):
    def test_storage_reports_sizes_and_counts_only(self):
        with tempfile.TemporaryDirectory() as root:
            web = Path(root) / 'www'
            (web / 'media').mkdir(parents=True)
            (web / 'chunk-a.js').write_bytes(b'x' * 100)
            backups = Path(root) / 'backups'
            backups.mkdir()
            (backups / 'schema-reconcile-abcdef12').mkdir()
            (backups / 'other').mkdir()
            checkouts = Path(root) / 'opt'
            (checkouts / 'mnscloud-app' / '.git').mkdir(parents=True)
            (checkouts / 'mnscloud-app' / '.git' / 'pack').write_bytes(b'y' * 50)
            (checkouts / 'not-ours').mkdir()
            (checkouts / 'mnscloud-link').symlink_to(web)
            state = Path(root) / 'housekeeping.json'
            state.write_text('{"lastRunAt": 1700000000000}')
            with patch.object(collector, 'STORAGE_DIRS', (str(web), str(Path(root) / 'missing'))), \
                    patch.object(collector, 'STORAGE_COUNTS',
                                 ((str(backups), re.compile(r'^schema-reconcile-\w{8,64}$', re.ASCII)),)), \
                    patch.object(collector, 'STORAGE_CHECKOUT_ROOT', str(checkouts)), \
                    patch.object(collector, 'HOUSEKEEPING_STATE', str(state)):
                result = collector.storage()
        self.assertEqual(result['diagnostics'], collector.DIAGNOSTICS_VERSION)
        self.assertGreater(result['filesystem']['totalBytes'], 0)
        self.assertGreaterEqual(result['directories'][str(web)], 100)
        self.assertNotIn(str(Path(root) / 'missing'), result['directories'])
        self.assertEqual(list(result['checkouts']), ['mnscloud-app'])
        self.assertGreaterEqual(result['checkouts']['mnscloud-app']['gitBytes'], 50)
        self.assertEqual(result['counts'], {str(backups): 1})
        self.assertEqual(result['housekeepingLastRunAt'], 1700000000000)
        self.assertNotIn('chunk-a.js', json.dumps(result))

    def test_storage_counts_root_swap_files_only(self):
        with tempfile.TemporaryDirectory() as root:
            swap = Path(root) / 'swapfile'
            swap.write_bytes(b'z' * 8192)
            swaps = Path(root) / 'swaps'
            swaps.write_text('Filename Type Size Used Priority\n'
                             f'{swap} file 8 0 -2\n/dev/sda2 partition 1024 0 -3\n{Path(root) / "gone"} file 8 0 -4\n')
            with patch.object(collector, 'SWAPS_FILE', str(swaps)), patch.object(collector, 'STORAGE_ROOT', root):
                self.assertGreaterEqual(collector.storage_swap_files(), 8192)
            with patch.object(collector, 'SWAPS_FILE', str(Path(root) / 'missing')):
                self.assertEqual(collector.storage_swap_files(), 'UNAVAILABLE')

    def test_storage_measures_container_images_and_system(self):
        self.assertIn('/var/lib/containerd', collector.STORAGE_DIRS)
        self.assertIn('/usr', collector.STORAGE_DIRS)

    def test_storage_is_registered_everywhere(self):
        self.assertIn('storage', collector.OPERATIONS)
        self.assertIn('  storage', (SOURCE / 'dispatcher.sh').read_text())
        self.assertIn("'storage'", (SOURCE / 'manage.py').read_text())


class HistoricalQueryContract(unittest.TestCase):
    def query(self, **values):
        q = {'source': 'freeswitch', 'since': '2026-01-02T09:00:00-03:00',
             'until': '2026-01-02T10:00:00-03:00', 'utcOffset': '-03:00', 'limit': 2}
        q.update(values)
        return collector.parse_log_query(collector.query_encode(q))

    def test_invalid_input_and_no_arbitrary_path_or_shell(self):
        for values in ({'source': '/etc/shadow'}, {'source': 'journal:sshd'},
                       {'source': 'journal:mnscloud-api;id'}, {'rotation': '/../shadow'},
                       {'contains': 'x\nid'}, {'limit': True}, {'limit': 501},
                       {'since': '2026-01-02 09:00:00'}, {'until': '2020-01-01T00:00:00Z'},
                       {'utcOffset': '+99:00'}, {'shell': 'id'}, {'cursor': '!!'}):
            with self.subTest(values=values), self.assertRaises(PermissionError):
                self.query(**values)
        for text in ('!!', '', 'e30\nx', 'A' * 8194):
            with self.assertRaises(PermissionError):
                collector.parse_log_query(text)
        result = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), 'log-query'],
                                input=b'!!\n', capture_output=True)
        self.assertEqual(result.returncode, 126)
        self.assertNotIn(b'Traceback', result.stderr)

    def test_old_matches_all_pages_and_masking_before_filter(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'freeswitch.log'
            path.write_text('2026-01-02 08:59:59 outside\n' + ''.join(
                f'2026-01-02 09:20:00 event-{i} token=CANARY\n' for i in range(7)) +
                '2026-01-02 11:00:00 recent\n' * 150)
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                q = self.query(contains='event-')
                lines = []
                for _ in range(10):
                    page = collector.log_query(q)
                    self.assertEqual(page['status'], 'OK')
                    lines.extend(page['lines'])
                    if page['complete']:
                        break
                    self.assertTrue(page['nextCursor'])
                    q['cursor'] = page['nextCursor']
                self.assertTrue(page['complete'])
                self.assertEqual(len(lines), 7)
                self.assertNotIn('CANARY', str(lines))
                self.assertEqual(collector.log_query(self.query(contains='CANARY'))['lines'], [])
                page = collector.log_query(self.query())
                with path.open('a') as out:
                    out.write('appended\n')
                changed = collector.log_query(self.query(cursor=page['nextCursor']))
                self.assertEqual(changed['status'], 'OK')
                self.assertEqual(changed['snapshotBytes'], page['snapshotBytes'])
                self.assertNotIn('appended', str(changed['lines']))

    def test_new_input_validation_and_binding(self):
        invalid = [{'all': ['x'] * 9}, {'any': ['x'] * 17}, {'exclude': ['x'] * 17},
                   {'all': []}, {'any': ['']}, {'exclude': ['a\tb']}, {'all': 'x'},
                   {'minLevel': 'trace'}, {'minLevel': []}, {'call': {'from': 'abc'}},
                   {'call': {}}, {'call': {'from': '123', 'other': '456'}},
                   {'call': {'from': '123'}, 'any': ['x']},
                   {'call': {'to': '123'}, 'source': 'journal:mnscloud-api'}]
        for values in invalid:
            with self.subTest(values=values), self.assertRaises(PermissionError):
                self.query(**values)
        base = collector.query_binding(self.query())
        for values in ({'all': ['x']}, {'any': ['x']}, {'exclude': ['x']},
                       {'minLevel': 'err'}, {'call': {'from': '123'}}):
            self.assertNotEqual(base, collector.query_binding(self.query(**values)))

    def test_snapshot_append_during_scan_truncate_and_replace(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            content = '2026-01-02 09:20:00 original\n' * 5
            path.write_text(content)
            original_mask = collector.query_mask
            def append(text, source):
                with path.open('a') as out:
                    out.write('2026-01-02 09:20:00 appended\n')
                return original_mask(text, source)
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                with patch.object(collector, 'query_mask', side_effect=append):
                    page = collector.log_query(self.query(limit=500))
                self.assertEqual(page['status'], 'OK')
                self.assertTrue(page['complete'])
                self.assertEqual(len(page['lines']), 5)
                self.assertEqual(page['snapshotBytes'], len(content))
                first = collector.log_query(self.query())
                path.write_text('short')
                changed = collector.log_query(self.query(cursor=first['nextCursor']))
                self.assertEqual(changed['status'], 'SOURCE_CHANGED')
                self.assertFalse(changed['complete'])
                self.assertIsNone(changed['nextCursor'])
                path.write_text(content)
                first = collector.log_query(self.query())
                replacement = Path(folder) / 'replacement'
                replacement.write_text(content)
                replacement.replace(path)
                self.assertEqual(collector.log_query(self.query(cursor=first['nextCursor']))['status'],
                                 'SOURCE_CHANGED')

    def test_seek_large_log_and_early_completion(self):
        from datetime import datetime, timedelta
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            start = datetime(2026, 1, 2)
            with path.open('w') as out:
                for i in range(200000):
                    out.write(str(start + timedelta(seconds=i * .18))[:19] + ' [INFO] event\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                page = collector.log_query(self.query(since='2026-01-02T09:20:00-03:00',
                    until='2026-01-02T09:20:01-03:00', limit=500))
                self.assertGreater(page['seekOffset'], 0)
                self.assertLess(page['scannedBytes'], path.stat().st_size // 10)
                self.assertTrue(page['complete'])
                self.assertTrue(page['lines'])
                self.assertTrue(all('09:20:0' in line for line in page['lines']))
                with patch.object(collector, 'QUERY_SECONDS', 0):
                    with path.open('rb') as stream:
                        self.assertEqual(collector.query_seek(stream, path.stat().st_size, self.query(), 0), 0)

    def test_literal_filters_levels_and_uuid_masking(self):
        uuid = 'abcdef01-2345-6789-abcd-ef0123456789'
        self.assertEqual(collector.query_mask(uuid + ' line', 'freeswitch'), uuid + ' line')
        self.assertEqual(collector.mask_line(uuid + ' line'), uuid + ' line')
        for prefix in ('token=', 'password:', 'Authorization: ', 'Bearer '):
            self.assertNotIn(uuid, collector.query_mask(prefix + uuid, 'freeswitch'))
        self.assertNotIn(uuid, collector.query_mask('x' + uuid, 'freeswitch'))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text('2026-01-02 09:20:00 [ERR] Alpha Beta keep\n'
                            'Alpha Beta body\n'
                            '2026-01-02 09:20:00 [DEBUG] Alpha Beta keep\n'
                            'Alpha Beta debug-body\n'
                            '2026-01-02 09:20:00 [WARNING] Alpha Beta omit\n'
                            '2026-01-02 09:20:00 Alpha Beta unknown\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                q = self.query(contains='ALPHA', all=['beta'], any=['keep', 'body', 'unknown'],
                               exclude=['omit'], minLevel='warning', limit=1)
                lines = []
                for _ in range(10):
                    page = collector.log_query(q)
                    lines += page['lines']
                    if page['complete']:
                        break
                    q['cursor'] = page['nextCursor']
                self.assertEqual(len(lines), 3)
                self.assertNotIn('debug', str(lines))
                self.assertEqual(collector.log_query(self.query(all=['missing']))['lines'], [])
        for index, words in enumerate((('CONSOLE', 'ALERT', 'CRIT', 'ERR'), ('WARNING',),
                                       ('NOTICE',), ('INFO',), ('DEBUG',))):
            for word in words:
                self.assertEqual(collector.query_level('[' + word + ']'), index)
        for word, level in (('ERROR[', 0), ('VERBOSE[', 3), (' ERROR:', 0),
                            (' CRITICAL:', 0), (' ALERT:', 0), (' BUG:', 0), (' DEBUG:', 4)):
            self.assertEqual(collector.query_level(word), level)

    def test_call_mode_paginated_index_emit_and_continuations(self):
        channel = 'abcdef01-2345-6789-abcd-ef0123456789'
        sip = 'abcdef02-2345-6789-abcd-ef0123456789'
        member = 'abcdef03-2345-6789-abcd-ef0123456789'
        other = 'abcdef04-2345-6789-abcd-ef0123456789'
        stamp = '2026-01-02 09:20:00 [INFO] '
        content = (channel + ' ' + stamp + 'Processing 5511900000001 <5511900000001>->08000000000 in context public\n' +
                   other + ' ' + stamp + 'other call\n' +
                   channel + ' ' + stamp + 'recv 400 bytes from udp/192.0.2.10:5060\nCall-ID: ' + sip + '\n' +
                   'target trace body\n' +
                   stamp + 'scanner noise\n' +
                   member + ' ' + stamp + 'agent originate ' + channel + ' member' + '\n' +
                   stamp + member + ' member event\n' + stamp + sip + ' trace event\n')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text(content)
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}), patch.object(collector, 'QUERY_SCAN_BYTES', 80):
                q = self.query(call={'from': '5511900000001', 'to': '08000000000'}, minLevel='info')
                lines, phases = [], []
                for _ in range(40):
                    page = collector.log_query(q)
                    self.assertEqual(page['status'], 'OK')
                    phases.append(page['phase'])
                    lines += page['lines']
                    if page['phase'] == 'index':
                        self.assertEqual(page['lines'], [])
                        self.assertTrue(page['nextCursor'])
                    else:
                        self.assertTrue({channel, sip, member} <= set(page['callIds']))
                    if page['complete']:
                        break
                    self.assertLessEqual(len(page['nextCursor']), 8192)
                    q['cursor'] = page['nextCursor']
                self.assertTrue(page['complete'])
                self.assertGreater(phases.count('index'), 1)
                self.assertGreater(phases.count('emit'), 1)
                self.assertEqual(len(lines), 7)
                self.assertIn('target trace body', lines)
                self.assertNotIn('scanner', str(lines))
                self.assertNotIn('other call', str(lines))
                for filters in ({'all': ['member']}, {'exclude': ['member']}, {'minLevel': 'err'}):
                    q = self.query(call={'from': '5511900000001'}, **filters)
                    filtered = []
                    for _ in range(40):
                        page = collector.log_query(q)
                        filtered += page['lines']
                        if page['complete']:
                            break
                        q['cursor'] = page['nextCursor']
                    if 'all' in filters:
                        self.assertTrue(filtered)
                        self.assertTrue(all('member' in line for line in filtered))
                    elif 'exclude' in filters:
                        self.assertNotIn('member', str(filtered))
                    else:
                        self.assertEqual(filtered, [])

    def test_call_records_sip_boundaries_filters_and_truncation(self):
        sip = 'abcdef02-2345-6789-abcd-ef0123456789'
        other = 'abcdef04-2345-6789-abcd-ef0123456789'
        stamp = '2026-01-02 09:20:00 '
        block = [stamp + '[WARNING] recv 900 bytes from udp/192.0.2.10:5060',
                 'INVITE sip:08000000000@example.invalid SIP/2.0',
                 'Via: SIP/2.0/UDP example.invalid',
                 'From: <sip:5511900000001@example.invalid>;tag=x',
                 'To: <sip:08000000000@example.invalid>',
                 'Call-ID: ' + sip, 'CSeq: 1 INVITE']
        unrelated = [stamp + '[WARNING] unrelated recv', 'INVITE sip:999@example.invalid SIP/2.0',
                     'Call-ID: ' + other, 'unrelated body']

        def pages(**filters):
            q = self.query(call={'from': '5511900000001', 'to': '08000000000'}, **filters)
            collected = []
            for _ in range(100):
                page = collector.log_query(q)
                self.assertEqual(page['status'], 'OK')
                collected.append(page)
                if page['complete']:
                    return collected
                self.assertTrue(page['nextCursor'])
                q['cursor'] = page['nextCursor']
            self.fail('Call record pagination did not finish')

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            # This earlier record is linked only during emission; seed numbers live
            # on different SIP lines and the Call-ID follows both of them.
            prefix = stamp + '[WARNING] prior Call-ID: ' + sip
            path.write_text('\n'.join([prefix] + unrelated + block + unrelated) + '\n')
            block_bytes = sum(len(json.dumps(line).encode()) for line in block)
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}), \
                    patch.object(collector, 'QUERY_PAGE_BYTES', block_bytes + 1):
                for scan_bytes in (80, 10000):
                    with patch.object(collector, 'QUERY_SCAN_BYTES', scan_bytes):
                        result = pages()
                    emitted = [p for p in result if p['lines']]
                    self.assertEqual([p['lines'] for p in emitted], [[prefix], block])
                    self.assertTrue(all(not p.get('recordTruncated') for p in result))
                    cursor = collector.query_decode(emitted[0]['nextCursor'])
                    # With enough scanning budget, lack of page space rewinds to
                    # the SIP record's header, never the middle Call-ID line.
                    if scan_bytes == 10000:
                        self.assertEqual(cursor['offset'], path.read_bytes().index(block[0].encode()))
                    self.assertNotIn(other, emitted[-1]['callIds'])
                result = pages(contains='INVITE sip:', all=['Via:', 'From:', 'To:', 'CSeq:'])
                self.assertEqual([line for p in result for line in p['lines']], block)
                self.assertEqual([line for p in pages(exclude=['CSeq:']) for line in p['lines']], [prefix])
                self.assertEqual([line for p in pages(minLevel='err') for line in p['lines']], [])
                # A continuation's severity must not override its first line.
                debug = [stamp + '[DEBUG] recv', 'Call-ID: ' + sip, '[ERR] body']
                path.write_text('\n'.join(block + debug) + '\n')
                self.assertEqual([line for p in pages(minLevel='warning') for line in p['lines']], block)
                self.assertEqual([line for p in pages(limit=1) for line in p['lines']], block + debug)

                # Continue matching/excluding beyond the retained prefix.
                large = block + ['body ' + str(i) for i in range(410)] + ['omit-tail']
                path.write_text('\n'.join(large + [prefix]) + '\n')
                result = pages()
                emitted = [p for p in result if p['lines']]
                self.assertTrue(emitted[0]['recordTruncated'])
                self.assertLessEqual(sum(len(json.dumps(line).encode()) for line in emitted[0]['lines']),
                                     block_bytes + 1)
                self.assertEqual(emitted[1]['lines'], [prefix])
                self.assertEqual([line for p in pages(exclude=['omit-tail']) for line in p['lines']], [prefix])
                with patch.object(collector, 'QUERY_PAGE_BYTES', 100000):
                    result = pages()
                    emitted = [p for p in result if p['lines']]
                    self.assertEqual(emitted[0]['lines'], large[:400])
                    self.assertTrue(emitted[0]['recordTruncated'])
                    self.assertEqual(emitted[1]['lines'], [prefix])

    def test_call_untimestamped_sip_trace_records(self):
        channel = 'abcdef01-2345-6789-abcd-ef0123456789'
        target_id = 'target@example.invalid'
        seed = (channel + ' 2026-01-02 09:20:00 [WARNING] '
                'Processing 5511900000001 -> 08000000000')

        def block(direction, start, identifier, method):
            peer = 'from' if direction == 'recv' else 'to'
            return [f'{direction} 900 bytes {peer} udp/[192.0.2.10]:5060 at 23:59:59.999999:',
                    start, 'Via: SIP/2.0/UDP example.invalid',
                    'From: <sip:5511900000001@example.invalid>;tag=x',
                    'To: <sip:08000000000@example.invalid>',
                    'Call-ID: ' + identifier, 'CSeq: 1 ' + method, '']

        options = block('recv', 'OPTIONS sip:example.invalid SIP/2.0',
                        'keepalive@example.invalid', 'OPTIONS')
        scanner = block('send', 'SIP/2.0 404 Not Found', 'scanner@example.invalid', 'INVITE')
        # The scanner has neither target number, even though it follows the seed.
        scanner[3:5] = ['From: <sip:scanner@example.invalid>', 'To: <sip:probe@example.invalid>']
        invite = block('recv', 'INVITE sip:08000000000@example.invalid SIP/2.0', target_id, 'INVITE')
        response = block('send', 'SIP/2.0 200 OK', target_id, 'INVITE')
        internals = ['nta.c:123 unrelated internal', 'tport.c:456 unrelated transport',
                     'nua_stack.c:789 unrelated state']
        linked_internal = 'nta.c:321 linked ' + target_id
        content = [seed] + options + scanner + invite + internals + response + [linked_internal, 'unrelated tail']

        def pages(**filters):
            q = self.query(call={'from': '5511900000001', 'to': '08000000000'}, **filters)
            results = []
            for _ in range(100):
                page = collector.log_query(q)
                self.assertEqual(page['status'], 'OK')
                results.append(page)
                if page['complete']:
                    return results
                self.assertTrue(page['nextCursor'])
                q['cursor'] = page['nextCursor']
            self.fail('Untimestamped SIP pagination did not finish')

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text('\n'.join(content) + '\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                for scan_bytes in (80, 10000):
                    with self.subTest(scan_bytes=scan_bytes), \
                            patch.object(collector, 'QUERY_SCAN_BYTES', scan_bytes):
                        result = pages(limit=1, minLevel='warning')
                        self.assertEqual([p['lines'] for p in result if p['lines']],
                                         [[seed], invite, response, [linked_internal]])
                        self.assertEqual(set(result[-1]['callIds']), {channel, target_id})
                self.assertEqual([line for p in pages(minLevel='err') for line in p['lines']], [])
                self.assertEqual([line for p in pages(contains='Via:', all=['200 OK'])
                                  for line in p['lines']], response)
                # Non-call matching continues to operate on individual lines.
                plain = collector.log_query(self.query(contains='Via:', limit=200))
                self.assertEqual(plain['lines'], ['Via: SIP/2.0/UDP example.invalid'] * 4)

    def test_call_debug_noise_does_not_expand_linked_identifiers(self):
        channel = 'abcdef01-2345-6789-abcd-ef0123456789'
        member = 'abcdef02-2345-6789-abcd-ef0123456789'
        numbered = 'abcdef03-2345-6789-abcd-ef0123456789'
        ignored = 'abcdef04-2345-6789-abcd-ef0123456789'
        noise = [f'12345678-1234-1234-1234-{i:012d}' for i in range(40)]
        stamp = '2026-01-02 09:20:00 [DEBUG] '
        target = [channel + ' ' + stamp + 'Processing 5511900000001 -> 08000000000',
                  'number 5511900000001 leg ' + numbered,
                  'unrelated session ' + ignored,
                  'callid=target@example.invalid']
        target += [channel + ' ' + stamp + 'session ' + value + ' callid=noise-' + str(i)
                   for i, value in enumerate(noise)]
        target += [member + ' ' + stamp + 'bridge ' + channel,
                   'INVITE sip:service@example.invalid SIP/2.0',
                   'i: member@example.invalid',
                   stamp + 'target@example.invalid SIP event',
                   stamp + 'member@example.invalid SIP event',
                   numbered + ' ' + stamp + 'numbered leg event',
                   member + ' ' + stamp + 'hangup complete']
        unrelated = [value + ' ' + stamp + 'unrelated call' for value in noise + [ignored]]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text('\n'.join(target + unrelated) + '\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}), \
                    patch.object(collector, 'QUERY_SCAN_BYTES', 1000):
                q = self.query(call={'from': '5511900000001', 'to': '08000000000'})
                lines = []
                for _ in range(100):
                    page = collector.log_query(q)
                    self.assertEqual(page['status'], 'OK')
                    self.assertFalse(page['idsTruncated'])
                    lines.extend(page['lines'])
                    if page['complete']:
                        break
                    self.assertLessEqual(len(page['nextCursor']), 8192)
                    q['cursor'] = page['nextCursor']
                self.assertTrue(page['complete'])
                self.assertEqual(lines, target)
                self.assertEqual(set(page['callIds']),
                                 {channel, member, numbered, 'target@example.invalid',
                                  'member@example.invalid'})

    def test_call_synthetic_debug_sip_noise(self):
        channel = 'abcdef01-2345-6789-abcd-ef0123456789'
        member = 'abcdef02-2345-6789-abcd-ef0123456789'
        agent = 'abcdef03-2345-6789-abcd-ef0123456789'
        other = 'abcdef04-2345-6789-abcd-ef0123456789'
        sip = 'a84b4c76e66710@pbx.example.invalid'
        stamp = '2026-01-02 09:20:00 [DEBUG] '

        def block(method, identifier, target=False, response=None, compact=False):
            start = ('SIP/2.0 ' + response if response else
                     method + ' sip:08000000000@example.invalid SIP/2.0')
            trace = ('send 400 bytes to udp/198.51.100.10:5060' if response else
                     'recv 400 bytes from udp/192.0.2.10:5060')
            return [stamp + trace, start,
                    'From: <sip:' + ('5511900000001' if target else 'service') + '@example.invalid>',
                    'To: <sip:08000000000@example.invalid>',
                    ('  i: ' if compact else 'Call-ID: ') + identifier,
                    'CSeq: 1 ' + method, 'Max-Forwards: 70', 'Content-Length: 0', '']

        expected = [channel + ' ' + stamp + 'Processing 5511900000001 -> 08000000000',
                    member + ' ' + stamp + 'bridge ' + channel,
                    agent + ' ' + stamp + 'agent originate member ' + member]
        content = list(expected)
        for index, (method, response) in enumerate([
                ('INVITE', None), ('INVITE', '100 Trying'), ('INVITE', '183 Session Progress'),
                ('INVITE', '200 OK'), ('ACK', None), ('BYE', None)]):
            stamp = f'2026-01-02 09:20:{index * 3:02d} [DEBUG] '
            # Keepalives and unsolicited dialogs can mention the queried numbers.
            for noise_method in ('OPTIONS', 'REGISTER', 'SUBSCRIBE', 'NOTIFY', 'PUBLISH', 'MESSAGE'):
                request = block(noise_method, noise_method.lower() + '-noise-' + str(index), True)
                # Request method alone must reject the block, even without CSeq.
                content += [line for line in request if not line.startswith('CSeq:')]
                content += block(noise_method, noise_method.lower() + '-reply-' + str(index), True,
                                 '200 OK')
            content += block('INVITE', 'scanner-dialog-' + str(index))
            content += block('INVITE', 'scanner-dialog-' + str(index), response='404 Not Found')
            content += [other + ' ' + stamp + 'other call callid=other-dialog@example.invalid']
            target = block(method, sip, index == 0, response, compact=index == 4)
            content += target
            expected += target
        for value in ('1', '123456789012', '(null)', '[REDACTED]', 'undefined', 'short'):
            line = channel + ' ' + stamp + '5511900000001 08000000000 callid=' + value
            content.append(line)
            expected.append(line)
        for suffix in ('sending invite call-id: (null)', 'i: sentence-noise@example.invalid',
                       'call-id: sentence-noise@example.invalid',
                       'callid=linked-noise@example.invalid'):
            numbers = '' if suffix.startswith('callid=') else '5511900000001 08000000000 '
            line = agent + ' ' + stamp + numbers + suffix
            content.append(line)
            expected.append(line)
        content += [stamp + 'sentence-noise@example.invalid unrelated',
                    stamp + 'linked-noise@example.invalid unrelated']
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text('\n'.join(content) + '\n')
            for scan_bytes in (200, 1000):
                with self.subTest(scan_bytes=scan_bytes), \
                        patch.dict(collector.LOG_FILES, {'freeswitch': path}), \
                        patch.object(collector, 'QUERY_SCAN_BYTES', scan_bytes):
                    q = self.query(call={'from': '5511900000001', 'to': '08000000000'}, limit=20)
                    lines, phases = [], []
                    for _ in range(400):
                        page = collector.log_query(q)
                        self.assertEqual(page['status'], 'OK')
                        self.assertFalse(page['idsTruncated'])
                        lines.extend(page['lines'])
                        phases.append(page['phase'])
                        if page['complete']:
                            break
                        q['cursor'] = page['nextCursor']
                    self.assertTrue(page['complete'])
                    self.assertGreater(phases.count('index'), 1)
                    self.assertGreater(phases.count('emit'), 1)
                    self.assertEqual(set(page['callIds']), {channel, member, agent, sip})
                    self.assertEqual(lines, expected)

    def test_call_cursor_with_64_canonical_ids(self):
        ids = [f'12345678-1234-1234-1234-{i:012d}' for i in range(64)]
        content = '2026-01-02 09:20:00 [INFO] 123 ' + ' '.join(ids)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text(content + '\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                q = self.query(call={'from': '123'})
                page = collector.log_query(q)
                self.assertEqual(collector.QUERY_CALL_MAX_IDS, 64)
                self.assertFalse(page['idsTruncated'])
                self.assertLessEqual(len(page['nextCursor']), 8192)
                self.assertEqual(collector.query_decode(page['nextCursor'])['ids'], ids)
                q['cursor'] = page['nextCursor']
                page = collector.log_query(q)
                self.assertEqual(page['callIds'], ids)
                self.assertEqual(page['lines'], [content])

    def test_call_long_ids_preserve_cursor_budget(self):
        ids = ['a.' * 62 + f'{i:04d}' for i in range(64)]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text('2026-01-02 09:20:00 [INFO] 123 ' +
                            ' '.join('callid=' + value for value in ids) + '\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                q = self.query(call={'from': '123'})
                page = collector.log_query(q)
                self.assertTrue(page['idsTruncated'])
                self.assertLessEqual(len(page['nextCursor']), 8192)
                q['cursor'] = page['nextCursor']
                page = collector.log_query(q)
                self.assertEqual(page['status'], 'OK')
                self.assertTrue(page['idsTruncated'])
                self.assertTrue(page['callIds'])
                self.assertLess(len(page['callIds']), 64)
                self.assertTrue(page['lines'])

    def test_call_id_tokens_and_cap(self):
        channel = 'abcdef01-2345-6789-abcd-ef0123456789'
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            path.write_text('2026-01-02 09:20:00 123 ' + channel + ' ' +
                            ' '.join('callid=synthetic-id-' + str(i) for i in range(80)) + '\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                q = self.query(call={'from': '123'})
                page = collector.log_query(q)
                self.assertTrue(page['idsTruncated'])
                q['cursor'] = page['nextCursor']
                page = collector.log_query(q)
                self.assertEqual(len(page['callIds']), 64)
                self.assertTrue(page['idsTruncated'])
        for prefix in ('call_id=', 'call-id=', 'callid='):
            self.assertEqual(collector.QUERY_CALL_ID.findall(prefix + 'synthetic@example.invalid'),
                             ['synthetic@example.invalid'])

    def test_call_identifier_hygiene_and_header_anchors(self):
        for value in ('1', '12345678', 'short', '(null)', '[REDACTED]', 'undefined',
                      'UNDEFINED', '<masked>', 'x' * 129):
            self.assertFalse(collector.query_call_identifier(value), value)
        for value in ('abcdefgh', 'a84b4c76e66710@pbx.example.invalid'):
            self.assertTrue(collector.query_call_identifier(value), value)
        for prefix in ('Call-ID: ', '  i: ', '\tCALL-ID: '):
            self.assertEqual(collector.QUERY_CALL_HEADER.findall(prefix + 'synthetic@example.invalid'),
                             ['synthetic@example.invalid'])
        for prefix in ('sending invite call-id: ', 'arbitrary i: '):
            self.assertEqual(collector.QUERY_CALL_HEADER.findall(prefix + 'synthetic@example.invalid'), [])

    def test_scan_budget_continues_even_without_matches(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'freeswitch.log'
            path.write_text('2026-01-02 08:00:00 outside\n' * 20 + '2026-01-02 09:20:00 match\n')
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}), patch.object(collector, 'QUERY_SCAN_BYTES', 100):
                q = self.query()
                lines = []
                for _ in range(20):
                    page = collector.log_query(q)
                    lines.extend(page['lines'])
                    if page['complete']:
                        break
                    q['cursor'] = page['nextCursor']
                self.assertTrue(page['complete'])
                self.assertEqual(len(lines), 1)

    def test_gzip_rotation_long_lines_and_cursor_boundary(self):
        import gzip
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'freeswitch.log'
            content = b'2026-01-02 09:20:00 item\n' * 5
            path.write_bytes(content)
            with gzip.open(str(path) + '.1.gz', 'wb') as out:
                out.write(content)
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                self.query(rotation='-20260102-120000.gz')
                q = self.query(rotation='.1.gz')
                page = collector.log_query(q)
                q['cursor'] = page['nextCursor']
                self.assertEqual(len(collector.log_query(q)['lines']), 2)
                cursor = collector.query_decode(page['nextCursor'])
                cursor['offset'] = 3
                q['cursor'] = collector.query_encode(cursor)
                with self.assertRaises(PermissionError):
                    collector.query_file(q)
                path.write_bytes(b'x' * 65537)
                self.assertEqual(collector.log_query(self.query())['status'], 'LINE_TOO_LARGE')

    def test_symlinks_hardlinks_and_non_regular_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'log'
            secret = Path(folder) / 'secret'
            secret.write_text('CANARY')
            path.symlink_to(secret)
            with patch.dict(collector.LOG_FILES, {'freeswitch': path}):
                self.assertEqual(collector.log_query(self.query())['status'], 'SOURCE_UNAVAILABLE_OR_UNSAFE')
                path.unlink()
                os.link(secret, path)
                self.assertEqual(collector.log_query(self.query())['status'], 'SOURCE_UNAVAILABLE_OR_UNSAFE')
                path.unlink()
                os.mkfifo(path)
                self.assertEqual(collector.log_query(self.query())['status'], 'SOURCE_UNAVAILABLE_OR_UNSAFE')

    def test_journal_cursor_and_masking(self):
        rows = [json.dumps({'__REALTIME_TIMESTAMP': '1767356400000000', '__CURSOR': 's=test;i='+str(i),
                            'PRIORITY': '3', 'MESSAGE': 'event token=CANARY'}) for i in range(3)]
        real_popen = subprocess.Popen
        calls = []
        def launch(args, **kwargs):
            calls.append(args)
            return real_popen(['python3', '-c', 'import sys;sys.stdout.write(sys.argv[1])', '\n'.join(rows)+'\n'], **kwargs)
        q = self.query(source='journal:mnscloud-api', since='2026-01-02T00:00:00Z', until='2026-01-03T00:00:00Z')
        with patch.object(collector.subprocess, 'Popen', side_effect=launch):
            page = collector.log_query(q)
            self.assertEqual(page['status'], 'OK')
            self.assertEqual(len(page['lines']), 2)
            self.assertNotIn('CANARY', str(page))
            q['cursor'] = page['nextCursor']
            collector.log_query(q)
        self.assertIn('--unit=mnscloud-api.service', calls[0])
        self.assertIn('--since=2026-01-02 00:00:00 UTC', calls[0])
        self.assertIn('--until=2026-01-03 00:00:00 UTC', calls[0])
        self.assertTrue(any(a.startswith('--after-cursor=') for a in calls[1]))
        self.assertFalse(any(a.startswith('--since=') for a in calls[1]))
        self.assertFalse(any(a.startswith('--lines=') for a in calls[0]))


class AudioMetadataContract(unittest.TestCase):
    def query(self, relative='synthetic.wav', source='freeswitch'):
        return {'source': source, 'relativePath': relative}

    def test_metadata_does_not_return_audio_or_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audio = root / 'synthetic.wav'
            audio.write_bytes(b'PRIVATE_AUDIO_CANARY')
            with patch.object(collector, 'AUDIO_ROOTS', {'freeswitch': root}):
                result = collector.audio_stat(self.query())
                self.assertEqual(result['status'], 'OK')
                self.assertTrue(result['exists'])
                self.assertEqual(result['sizeBytes'], 20)
                self.assertEqual(set(result), {'source', 'status', 'exists', 'sizeBytes', 'modifiedAt'})
                self.assertNotIn('PRIVATE_AUDIO_CANARY', json.dumps(result))
                self.assertNotIn('synthetic', json.dumps(result))
                audio.write_bytes(b'')
                self.assertEqual(collector.audio_stat(self.query())['sizeBytes'], 0)

    def test_paths_and_parameters_are_validated_before_privilege(self):
        invalid = [self.query(path) for path in (
            '/etc/shadow.wav', '../secret.wav', 'a/../secret.wav', './synthetic.wav',
            'a//synthetic.wav', 'a\\synthetic.wav', 'synthetic.wav\n', 'secret.pem',
            'synthetic.wav;id', '/synthetic.wav', 'x/' * 17 + 'synthetic.wav')]
        invalid += [self.query(source=source) for source in ('other', [], {}, None, 1)]
        invalid += [dict(self.query(), root='/etc'), {'source': 'freeswitch'},
                    self.query(relative=['synthetic.wav']),
                    self.query('tenants/invalid/voip-pabx/recordings/audio/2026/01/x.wav', 'files'),
                    self.query('tenants/' + '1' * 32 + '/users/avatar/audio/2026/01/x.wav', 'files')]
        for q in invalid:
            encoded = collector.query_encode(q)
            with self.assertRaises(PermissionError, msg=str(q)):
                collector.parse_audio_stat(encoded)
            result = subprocess.run(['python3', '-I', str(SOURCE / 'collector.py'), 'audio-stat'],
                                    input=(encoded + '\n').encode(), capture_output=True)
            self.assertEqual(result.returncode, 126)
            self.assertEqual(result.stdout, b'')
            self.assertNotIn(b'Traceback', result.stderr)
        for resource in ('recordings', 'media-files'):
            q = self.query('tenants/11111111-1111-4111-8111-111111111111/voip-pabx/' + resource +
                           '/audio/2026/01/02/synthetic-v1.wav', 'files')
            self.assertEqual(collector.parse_audio_stat(collector.query_encode(q)), q)

    def test_missing_symlink_hardlink_and_special_file_are_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'root'
            root.mkdir()
            outside = Path(directory) / 'outside.wav'
            outside.write_bytes(b'PRIVATE_AUDIO_CANARY')
            (root / 'link.wav').symlink_to(outside)
            (root / 'parent').symlink_to(outside.parent, target_is_directory=True)
            os.link(outside, root / 'hard.wav')
            os.mkfifo(root / 'pipe.wav')
            (root / 'directory.wav').mkdir()
            with patch.object(collector, 'AUDIO_ROOTS', {'freeswitch': root}):
                missing = collector.audio_stat(self.query('missing.wav'))
                self.assertEqual(missing, {'source': 'freeswitch', 'exists': False, 'status': 'AUDIO_MISSING'})
                for relative in ('link.wav', 'parent/outside.wav', 'hard.wav', 'pipe.wav', 'directory.wav'):
                    result = collector.audio_stat(self.query(relative))
                    self.assertEqual(result, {'source': 'freeswitch', 'exists': None,
                                              'status': 'AUDIO_UNAVAILABLE_OR_UNSAFE'})


if __name__ == '__main__':
    unittest.main()
