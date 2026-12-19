# Summary

[Introduction](introduction.md)

- [What pqpn is for](use-cases.md)
- [Concepts](concepts.md)
- [Quick start](quickstart.md)

# Gateway administrators

- [Deploying a gateway](gateway/deploy.md)
- [Authorizing clients](gateway/authorization.md)
- [Routing and ACLs](gateway/routing.md)
- [Packaging and SELinux](gateway/packaging.md)

# Client users

- [Connecting](client/connect.md)
- [Browser integration](client/browser.md)
- [Rootless L3 mode](client/netns.md)
- [NetworkManager and desktop GUI](client/networkmanager.md)
- [Android app](client/android.md)

# FreeIPA and kuipa integration

- [Overview](kuipa/overview.md)
- [Sealed client identities](kuipa/sealed-identities.md)
- [Certificate and dynamic admission](kuipa/dynamic-admission.md)
- [Fleet admission with a shared host seal](kuipa/host-seal.md)
- [Bootstrapping unenrolled hosts](kuipa/bootstrap.md)

# Scenarios

- [Overview](scenarios/overview.md)
- [Protecting legacy non-PQC systems](scenarios/legacy-clients.md)
- [FreeIPA in the cloud, enrolled hosts worldwide](scenarios/ipa-cloud.md)
- [From blank VM to enrolled fleet member](scenarios/ipa-bootstrap.md)
- [A pool of gateways behind a load balancer](scenarios/ipa-gateway-pool.md)
- [Multi-region FreeIPA](scenarios/ipa-multiregion.md)
- [Branch office as a subnet router](scenarios/branch-office.md)
- [Admin access with a passkey](scenarios/admin-access.md)
- [CI runners and build farms](scenarios/ci-runners.md)
- [Compliance split (CNSA 2.0)](scenarios/compliance-split.md)
- [Contractors and temporary access](scenarios/contractors.md)
- [Kubernetes workloads](scenarios/kubernetes.md)
- [Edge devices and kiosks](scenarios/edge-devices.md)

# Reference

- [Commands](reference/commands.md)
- [Configuration](reference/configuration.md)
- [Gateway API and management](reference/gateway-api.md)
- [Performance and tuning](reference/performance.md)
- [Protocol and design](reference/design.md)
- [Cross-platform and mobile](reference/cross-platform.md)

# Development

- [Testing and FreeIPA CI](development/ci.md)
