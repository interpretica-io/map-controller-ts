#!/usr/bin/env python3
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
"""Write conf/trc.xml from the package.xml files and the expected results
below. Infrastructure: run it after a package.xml or an expectation
changes, then run scripts/check-ts-xml.py."""
import itertools, os, sys
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(TOP, 'map-controller-ts')
GROUPS = ['host-baseline', 'deployment', 'wsc', 'validate', 'cmdu',
          'ieee1905']

C = 'mapcontroller ended: '
D = 'ieee1905d ended: '
SMASH = 'glibc stack smashing detected'


def expect(group, test, a):
    """Verdicts of one iteration, or [] for PASSED. Every FAILED entry is a
    finding of docs/findings-intake.md on the upstream build."""
    if group == 'host-baseline':
        return HOST.get(test, [])
    if a.get('build') != 'vuln':
        return []
    asan = a.get('san') == 'asan'
    if test in ('m1_rf_bands', 'm1_auth_flags', 'm1_rf_bands_stock',
                'm1_auth_flags_stock'):
        longer = int(a['len']) > (1 if a['attr'] == 'rf_bands' else 2)
        if not longer:
            return []
        if not asan:
            # 1000 bytes reach past the canary into the frame of the
            # caller: the controller faults before the canary check
            return ['mapcontroller ended with status 139']
        if a['attr'] == 'auth' and a['len'] == '64':
            # the memcpy interceptor of ASan checks a range of 33 to 64
            # bytes at five points only (QuickCheckForUnpoisonedRegion),
            # and at 64 bytes all five fall outside the redzones of this
            # frame: no report, the controller goes on to the M2, and the
            # test sees the missing refusal (63 and 65 bytes are reported)
            return ['the controller took a WSC attribute longer than its '
                    'buffer']
        return [C + 'AddressSanitizer stack-buffer-overflow WRITE in '
                'wsc_msg_get_attr']
    if group == 'validate':
        missing = {
            'topology_response': a['shape'] != 'topo_valid',
            'm1': a['shape'] == 'm1_r1',
            'ap_capability_report': a['profile'] == '3',
        }[test]
        if not missing:
            return []
        # the names of the validators in cmduchecker.c
        func = {
            'topology_response': 'CMDU_TYPE_TOPOLOGY_RESPONSE',
            'm1': 'CMDU_TYPE_AP_AUTOCONFIGURATION_WSC',
            'ap_capability_report': 'CMDU_AP_CAPABILITY_REPORT',
        }[test]
        return [C + 'AddressSanitizer SEGV in map_cmdu_validate_' + func]
    if test in ('ack_error_codes', 'ack_error_codes_stock'):
        if int(a['n']) <= 128:
            return []
        if not asan:
            return [C + SMASH]
        return [C + 'AddressSanitizer stack-buffer-overflow WRITE in '
                'cmdu_parse_tlvs']
    if test == 'client_cap' and a['len'] == '0':
        return [C + 'AddressSanitizer heap-buffer-overflow READ in '
                'handle_client_cap_report']
    if test == 'scan_caps' and int(a['n']) > 64:
        return [C + 'AddressSanitizer stack-buffer-overflow WRITE in '
                'cntlr_parse_radio_scan_caps']
    if test == 'report_walks' and a['count'] != '1':
        func = {
            'beacon': 'handle_beacon_metrics_response',
            'oper_channel': 'handle_oper_channel_report',
            'sta_link': 'mactable_lookup',
            'assoc_status': 'mactable_lookup',
        }[a['report']]
        return [C + 'AddressSanitizer heap-buffer-overflow READ in ' + func]
    if test == 'pref_walks' and a['count'] != '1':
        return [C + 'AddressSanitizer heap-buffer-overflow READ in '
                'handle_channel_pref_report']
    if test in ('hld_empty', 'hld_empty_stock') and a['len'] == '0':
        if a['san'] != 'asan':
            return ['mapcontroller ended with status 139']
        return [C + 'AddressSanitizer heap-buffer-overflow WRITE in btostr']
    if test == 'scan_report_count' and a['bw_len'] != '2':
        return [C + 'AddressSanitizer SEGV in cntlr_radio_clean_scanlist_el']
    if test == 'chirp_flags' and a['chirp'] == 'long_hash':
        return []
    if test == 'chirp_flags' and a['chirp'] != 'mac_hash':
        return ['the DUT stops serving: no node for a new agent']
    if test == 'sync_m1' and a['pub_len'] != '192':
        return [C + 'AddressSanitizer SEGV in BN_bin2bn']
    if test == 'he_caps' and a['he'] == 'one_long':
        return ['the controller set Wi-Fi 7 mode flags of a radio from its '
                'HE capabilities']
    if test == 'he_caps' and a['he'] == 'two_long':
        return [C + 'AddressSanitizer heap-buffer-overflow READ in '
                'handle_ap_caps_report']
    if test == 'sync_m1_stock':
        return ['the controller wrote a network key of its configuration '
                'to its log']
    if test == 'sync_m1':
        return [C + 'AddressSanitizer heap-buffer-overflow READ in '
                'build_sync_config_response']
    if test == 'frag_flood' and a['n'] != '100':
        return ['ieee1905d holds memory for each pending fragment without '
                'a limit']
    if test == 'bridge_tuples' and a['first'] == 'ff':
        return [D + 'AddressSanitizer heap-buffer-overflow READ in '
                'topology_update_brtuples_for_node']
    if test == 'short_frame' and a['first'] == 'short':
        return [D + 'AddressSanitizer heap-buffer-overflow READ in '
                'cmdu_defrag']
    if test == 'lone_last_fragment' and a['fid'] != '0':
        return [D + 'AddressSanitizer heap-use-after-free READ in '
                'cmdu_defrag']
    if test == 'hlr_ip' and a['shape'] != 'valid':
        return [D + 'AddressSanitizer heap-buffer-overflow READ in '
                'topology_update_%saddrs_for_node' % a['shape'][:4]]
    return []


class Alt:
    """Several expected results of one iteration (a race)."""
    def __init__(self, passed, verdicts):
        self.passed = passed
        self.verdicts = verdicts


# Findings of the host baseline on the lab host (the IUT agent), from the
# run of 2026-12-21: files of the lab distribution, not of the DUT.
HOST = {
    'account_integrity': ['fs.owner: /usr/bin'],
    'fs_perm': ['fs.owner: /usr/bin; fs.setgid: /usr/sbin; '
                'fs.setuid: /usr/bin; fs.setuid: /usr/sbin'],
}


def runs(group):
    root = ET.parse(os.path.join(SUITE, group, 'package.xml')).getroot()
    for run in root.iter('run'):
        script = run.find('script')
        if script is None:
            continue
        name = run.get('name') or script.get('name')
        obj = script.findtext('objective', '').split(' @par')[0].strip()
        obj = obj.rstrip('.')
        args = [(a.get('name'), [v.text for v in a.findall('value')])
                for a in run.findall('arg')]
        yield name, obj, args


def iter_xml(group, test, names, vals, ind):
    a = dict(zip(names, vals))
    v = expect(group, test, a)
    argx = ''.join('<arg name="%s">%s</arg>' % (n, escape(x))
                   for n, x in zip(names, vals))
    if isinstance(v, Alt):
        # A race: each verdict is one expected result, and PASSED is one
        # too when the race may not show in the iteration.
        rx = '<result value="PASSED" />' if v.passed else ''
        rx += ''.join('<result value="FAILED"><verdict>%s</verdict></result>'
                      % escape(x) for x in v.verdicts)
        return ('%s<iter result="%s">%s<notes /><results>%s</results>'
                '</iter>\n' % (ind, 'PASSED' if v.passed else 'FAILED',
                               argx, rx))
    if not v:
        return '%s<iter result="PASSED">%s<notes /></iter>\n' % (ind, argx)
    vx = ''.join('<verdict>%s</verdict>' % escape(x) for x in v)
    return ('%s<iter result="FAILED">%s<notes /><results><result '
            'value="FAILED">%s</result></results></iter>\n'
            % (ind, argx, vx))


def main():
    o = ['<?xml version="1.0" encoding="UTF-8"?>\n<trc_db>\n'
         '  <test name="map-controller-ts" type="package">\n'
         '    <objective>IOPSYS map-controller and ieee1905: 1905 frames '
         'of a LAN neighbour</objective>\n    <notes />\n'
         '    <iter result="PASSED">\n      <notes />\n'
         '      <test name="prologue" type="script">\n'
         '        <objective>Check the agent topology and Docker, make the '
         'DUT network</objective>\n        <notes />\n'
         '        <iter result="PASSED"><notes /></iter>\n      </test>\n'
         '      <test name="epilogue" type="script">\n'
         '        <objective>Remove the DUT network</objective>\n'
         '        <notes />\n        <iter result="PASSED"><notes /></iter>\n'
         '      </test>\n']
    for g in GROUPS:
        o.append('      <test name="%s" type="package">\n        <objective>'
                 '%s</objective>\n        <notes />\n        <iter '
                 'result="PASSED">\n          <notes />\n' % (g, g))
        for name, obj, args in runs(g):
            o.append('          <test name="%s" type="script">\n'
                     '            <objective>%s</objective>\n'
                     '            <notes />\n' % (name, escape(obj)))
            names = [n for n, _ in args]
            for vals in itertools.product(*[v for _, v in args]):
                o.append(iter_xml(g, name, names, vals, ' ' * 12))
            o.append('          </test>\n')
        o.append('        </iter>\n      </test>\n')
    o.append('    </iter>\n  </test>\n</trc_db>\n')
    open(os.path.join(TOP, 'conf', 'trc.xml'), 'w').write(''.join(o))


if __name__ == '__main__':
    sys.exit(main())
