# Topology

| Role | Agent | Placement | Privilege | Used by | Why separate |
|---|---|---|---|---|---|
| IUT | Agt_A | local (lab host) | root (sudo): Docker | every test: runs and reads the DUT container | the machine under test |
| ATTACKER | Agt_X | local (lab host), sends on the host side of bridge `mapcts0` | root (sudo): packet socket | wsc, validate, cmdu, ieee1905, deployment/smoke | the LAN neighbour of EP1: frames come over the bridge, as from another LAN host, not from inside the namespace of the DUT |

The DUT (ubusd, ieee1905d, mapcontroller) runs in the container
`map-controller-ts-dut` on the internal network `map-controller-ts`. Both
agents are on one host. The attacker reaches the DUT over a real L2 path
(bridge, container veth), which is what EP1 needs.
