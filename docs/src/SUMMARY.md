# Summary

[Introduction](introduction.md)

- [What pqpn is for](use-cases.md)
- [Quick start](quickstart.md)
- [Concepts](concepts.md)

# Client users

- [Connecting](client/connect.md)
- [The PQPN editor](client/editor.md)
- [NetworkManager](client/networkmanager.md)
- [Everyday use](client/everyday.md)
- [Interactive remote graphics](client/screenshare.md)
- [Android app](client/android.md)
- [Browser extension](client/browser.md)
- [Rootless L3 mode](client/netns.md)

# Gateway and router administrators

- [Deploying a gateway](gateway/deploy.md)
- [Authorizing clients](gateway/authorization.md)
- [Routing and ACLs](gateway/routing.md)
- [Managing a gateway](gateway/managing.md)
- [Browser access](gateway/browser.md)
- [Remote graphics hosting](gateway/screenshare.md)
- [OpenWrt routers and LuCI](gateway/openwrt.md)
- [Packaging and SELinux](gateway/packaging.md)

# FreeIPA and kuipa integration

- [Overview](kuipa/overview.md)
- [Sealed client identities](kuipa/sealed-identities.md)
- [Certificate and dynamic admission](kuipa/dynamic-admission.md)
- [Fleet admission with a shared host seal](kuipa/host-seal.md)
- [Bootstrapping unenrolled hosts](kuipa/bootstrap.md)

# Scenarios

- [Overview](scenarios/overview.md)
- [Branch office as a subnet router](scenarios/branch-office.md)
- [Protecting legacy non-PQC systems](scenarios/legacy-clients.md)
- [Contractors and temporary access](scenarios/contractors.md)
- [Admin access with a passkey](scenarios/admin-access.md)
- [FreeIPA in the cloud, enrolled hosts worldwide](scenarios/ipa-cloud.md)
- [From blank VM to enrolled fleet member](scenarios/ipa-bootstrap.md)
- [FreeIPA Web UI through a gateway](scenarios/ipa-web-ui.md)
- [A pool of gateways behind a load balancer](scenarios/ipa-gateway-pool.md)
- [Multi-region FreeIPA](scenarios/ipa-multiregion.md)
- [CI runners and build farms](scenarios/ci-runners.md)
- [Kubernetes workloads](scenarios/kubernetes.md)
- [Edge devices and kiosks](scenarios/edge-devices.md)
- [Compliance split (CNSA 2.0)](scenarios/compliance-split.md)
- [Behind a fronting TLS proxy](scenarios/fronting-proxy.md)

# Reference

- [Commands](reference/commands.md)
- [Configuration](reference/configuration.md)
- [Performance and tuning](reference/performance.md)

# Development

- [Building from source](development/building.md)
- [Testing and FreeIPA CI](development/ci.md)
- [Protocol and design](reference/design.md)
- [Gateway API](reference/gateway-api.md)
- [Data plane internals and benchmarks](development/dataplane.md)
- [NetworkManager plugin internals](development/networkmanager-plugin.md)
- [Browser extension internals](development/browser-extension.md)
- [Browser engine adapter](development/browser-adapter.md)
- [Platform integration](development/platforms.md)
- [Direct paths and federation (evaluation)](development/direct-paths-and-federation.md)
- [Access rules by group (proposal)](development/access-rules.md)
- [Remote graphics internals](development/remote-graphics.md)
