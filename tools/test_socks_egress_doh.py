"""Offline tests. Run on Linux with python3 tools/test_socks_egress_doh.py."""
import importlib.util
import io
import struct
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

PATH = Path(__file__).resolve().parents[1] / 'src/SafeCode.Core/Remote/socks_egress.py'
spec = importlib.util.spec_from_file_location('socks_egress', PATH)
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

PROXY = {'address': '192.0.2.5', 'port': 1080, 'username': 'test', 'password': 'fixture'}
RELAY = (PROXY['address'], 63012)


def dns_answer(query):
    record = bytes.fromhex('c00c000100010000003c0004c0000201')
    return query[:2] + bytes.fromhex('81800001000100000000') + query[12:] + record


def stun_answer(packet):
    address = bytes.fromhex('002000080001abcd12345678')
    header = bytes.fromhex('00000001c0000201') + packet[-22:-20]
    return header + struct.pack('!HH', 0x101, len(address)) + packet[-16:] + address


class EgressTest(unittest.TestCase):
    def mock(self, obj, attr, **kwargs):
        target = patch.object(obj, attr, **kwargs)
        self.addCleanup(target.stop)
        return target.start()

    def setUp(self):
        self.mock(policy, 'tcp_probe', return_value=PROXY['address'])
        self.connect = self.mock(policy.socket, 'create_connection')
        self.request = self.mock(policy, 'request_proxy', return_value=RELAY)
        self.udp = self.mock(policy.socket, 'socket').return_value.__enter__.return_value
        self.tls = MagicMock()
        self.wrap = self.mock(policy.ssl, 'create_default_context').return_value.wrap_socket
        self.wrap.return_value.__enter__.return_value = self.tls
        self.tls.makefile.side_effect = self.doh_response
        self.udp.recv.side_effect = self.stun_only

    def stun_only(self, _):
        packet = self.udp.send.call_args.args[0]
        if packet[3] == 1:
            raise TimeoutError
        return stun_answer(packet)

    def doh_response(self, *_):
        headers, query = self.tls.sendall.call_args.args[0].split(b'\r\n\r\n')
        self.assertTrue(headers.startswith(b'POST /dns-query HTTP/1.1\r\n'))
        self.assertIn(b'Host: cloudflare-dns.com', headers)
        self.assertEqual(query[:2], bytes(2))
        body = dns_answer(query)
        return io.BytesIO(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n'
                          + f'Content-Length: {len(body)}\r\n\r\n'.encode() + body)

    def test_normal_dns_preserves_default_path(self):
        def reply(_):
            packet = self.udp.send.call_args.args[0]
            self.assertEqual(packet[:10], bytes.fromhex('00000001010101010035'))
            return packet[:10] + dns_answer(packet[10:])
        self.udp.recv.side_effect = reply
        self.assertEqual(policy.probe(PROXY), {'tcp': True, 'udp': True, 'observedIp': PROXY['address']})
        self.wrap.assert_not_called()
        self.assertNotIn('dns', policy.relay_config(PROXY))

    def test_fallback_uses_proxy_for_both_stun_and_doh(self):
        checked = policy.probe(PROXY)
        self.assertTrue(checked['udp'])
        self.assertEqual(checked['dnsMode'], 'doh')
        self.udp.connect.assert_called_once_with(RELAY)
        self.assertEqual([c.args[0] for c in self.connect.call_args_list], [(PROXY['address'], 1080)] * 2)
        self.assertEqual([c.args[2:] for c in self.request.call_args_list],
                         [(3, '0.0.0.0', 0), (1, policy.DNS, 443)])
        self.assertEqual(self.wrap.call_args.kwargs['server_hostname'], 'cloudflare-dns.com')
        config = policy.relay_config(PROXY, use_doh=True)
        self.assertEqual(config['route']['rules'], [{'port': 53, 'action': 'hijack-dns'}])
        self.assertEqual(config['route']['final'], 'proxy')
        server, = config['dns']['servers']
        self.assertEqual(server['detour'], 'proxy')
        self.assertEqual(server['type'], 'https')
        self.assertEqual(server['server'], policy.DNS)
        self.assertEqual(server['tls'], {'enabled': True, 'server_name': 'cloudflare-dns.com'})

    def test_second_target_works(self):
        def second_only(_):
            packet = self.udp.send.call_args.args[0]
            if b'stun.l.google.com' in packet:
                return stun_answer(packet)
            raise TimeoutError
        self.udp.recv.side_effect = second_only
        self.assertEqual(policy.udp_probe(PROXY), 'doh')

    def test_relay_mismatch_fails_before_datagrams(self):
        self.request.return_value = ('192.0.2.41', 1080)
        self.assertFalse(policy.probe(PROXY)['udp'])
        self.udp.send.assert_not_called()

    def test_no_udp_remains_failed(self):
        self.udp.recv.side_effect = TimeoutError
        self.assertFalse(policy.probe(PROXY)['udp'])
        self.wrap.assert_not_called()

    def test_stun_needs_matching_id_port_length_and_address(self):
        name, port, token = b'stun.cloudflare.com', 3478, bytes.fromhex('2112a442') + bytes(12)
        answer = stun_answer(struct.pack('!HHH', port, 1, 0) + token)
        self.assertTrue(policy._valid_stun(answer, name, port, token))
        for index in (2, 9, 10, 13, 20, 33, 35):
            bad = bytearray(answer)
            bad[index] ^= 1
            self.assertFalse(policy._valid_stun(bytes(bad), name, port, token), index)
        for length in range(len(answer)):
            self.assertFalse(policy._valid_stun(answer[:length], name, port, token))

    def test_stun_without_doh_remains_failed(self):
        self.tls.makefile.side_effect = lambda *_: io.BytesIO(b'HTTP/1.1 403 Forbidden\r\n\r\n')
        result = policy.probe(PROXY)
        self.assertFalse(result['udp'])
        self.assertIn('DoH', result['udpMessage'])
        self.assertNotIn('dnsMode', result)

    def test_tls_validation_error_remains_failed(self):
        self.wrap.side_effect = policy.ssl.SSLCertVerificationError()
        self.assertFalse(policy.probe(PROXY)['udp'])

    def test_bad_dns_never_triggers_fallback(self):
        self.udp.recv.side_effect = [b'bad']
        self.assertFalse(policy.probe(PROXY)['udp'])
        self.assertEqual(self.udp.send.call_count, 1)

    def test_truncated_doh_body_fails(self):
        query = policy._dns_query(bytes(2))
        with self.assertRaises(OSError):
            policy._check_dns(query, dns_answer(query)[:len(query)])

    def test_post_enable_dns_cannot_fall_back(self):
        self.udp.recv.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            policy.dns_probe()
        self.udp.connect.assert_called_once_with((policy.DNS, 53))
        self.assertEqual(self.udp.send.call_count, 1)
        self.connect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
