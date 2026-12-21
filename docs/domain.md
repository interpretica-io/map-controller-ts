# Domain

## Product
IOPSYS map-controller is the EasyMesh controller of IOPSYS OpenWrt-based
gateways. It runs on the gateway next to ieee1905d, the IEEE 1905.1 daemon
of the same vendor. ieee1905d owns the LAN interfaces, receives and sends
the 1905 CMDUs and hands the Multi-AP CMDUs to the controller over ubus
through its map extension. The controller onboards agents (WSC M1/M2),
keeps the topology of the mesh and steers clients. A failure of either
process stops onboarding and steering on the whole mesh until a restart.

## Actors
- Agents: other EasyMesh devices of the mesh (extenders), trusted after
  onboarding in profile 1 and 2, with 1905 security optional in profile 3.
- Any host on the LAN bridge: every Ethernet host and every Wi-Fi client of
  the gateway reaches the 1905 multicast address 01:80:c2:00:00:13 and the
  AL MAC of the gateway. Nothing authenticates a CMDU before ieee1905d and
  the controller parse it.
- The administrator: UCI files in /etc/config, ubus calls on the gateway.

## Interfaces
| Interface | Spec | Under test |
|---|---|---|
| 1905 CMDUs, ethertype 0x893a, on every al-iface | IEEE 1905.1-2013, EasyMesh R6 | yes (EP1) |
| WSC M1 inside the AP-Autoconfiguration WSC CMDU | WSC 2.0.7 | yes (EP1) |
| ubus objects ieee1905, map.controller | no spec | local only, not tested |
| UCI /etc/config/ieee1905, /etc/config/mapcontroller | no spec | deployment only |

## Data
The controller holds the network credentials it sends in M2 and the
topology of the mesh. Integrity of both and availability of the two
processes are the assets (threat-model.md).

## Lifecycle
Install by the IOPSYS feed (make install of both packages). First start:
ubusd, ieee1905d with its extensions, then mapcontroller, which subscribes
to the map extension. Normal operation: agents onboard and report.
Update, reset and backup are not in scope (no image of the gateway in the
lab).

## Standards
IEEE 1905.1 and EasyMesh R6 for the formats, WSC 2.0.7 for M1.
ETSI EN 303 645 provisions 5.6 (minimize exposed attack surfaces) and 5.9
(make systems resilient to outages) for the availability requirements.

## Domain pitfalls
Length fields of a TLV or an attribute that the parser trusts more than
the buffer. Counts in a TLV that index fixed arrays. Validators that assume
a TLV is present. Reassembly state of fragments.
