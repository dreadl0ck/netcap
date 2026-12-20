import { expect, it } from 'vitest';
import { displayVersion } from '../components/Layout';
import { fieldLabel, recordTypeLabel } from '../lib/i18n';

it('shows the plain release instead of a Go pseudo-version', () => {
  expect(displayVersion('v0.16.14-0.20261211093011-846ee5233a1b')).toBe('v0.16.14');
  expect(displayVersion('v0.16.14-rc.1.0.20261211093011-846ee5233a1b')).toBe('v0.16.14-rc.1');
  expect(displayVersion('v0.16.13')).toBe('v0.16.13');
});

it('keeps mixed-case acronyms whole in schema labels', () => {
  expect(recordTypeLabel('IPv4')).toBe('IPv4');
  expect(recordTypeLabel('IPv6HopByHop')).toBe('IPv6 Hop By Hop');
  expect(recordTypeLabel('PPPoE')).toBe('PPPoE');
  expect(fieldLabel('CSeqNumber')).toBe('CSeq Number');
  expect(fieldLabel('CommunityIDs')).toBe('Community IDs');
  expect(fieldLabel('DeviceIPs')).toBe('Device IPs');
  expect(fieldLabel('DoHPath')).toBe('DoH Path');
  expect(fieldLabel('InterAPrefixLSA')).toBe('Inter-Area Prefix LSA');
  expect(fieldLabel('MName')).toBe('MName');
  expect(recordTypeLabel('ICMPv4')).toBe('ICMPv4');
  expect(recordTypeLabel('ICMPv6NeighborSolicitation')).toBe('ICMPv6 Neighbor Solicitation');
  expect(recordTypeLabel('DHCPv6')).toBe('DHCPv6');
  expect(recordTypeLabel('IPSecESP')).toBe('IPsec ESP');
  expect(fieldLabel('SSLv2Challenge')).toBe('SSLv2 Challenge');
  expect(fieldLabel('NumOfLSAs')).toBe('Num Of LSAs');
  expect(fieldLabel('SNIs')).toBe('SNIs');
});
