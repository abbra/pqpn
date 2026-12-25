# Kubernetes workloads reaching FreeIPA

Pods in a cluster, on any cloud and with no network path to the FreeIPA VPC,
need Kerberos, LDAP, and HTTPS to the IPA servers. One PQPN gateway in the VPC
is the only public entry point; each pod runs a PQPN client as a sidecar.

```mermaid
flowchart LR
    subgraph Pod["Pod (one network namespace)"]
        A["app container"] -->|"plain TCP/UDP (L3)<br/>or 127.0.0.1:1080 (proxy)"| S["pqpn sidecar"]
    end
    S -->|"HTTPS/2 :443, ML-KEM + ML-DSA"| GW
    subgraph VPC["Cloud VPC 10.20.0.0/24"]
        GW["pqpn-server<br/>pqpn-gw0"] --> M["master1 .11"]
        GW --> R["replica1 .12"]
    end
```

All files are in `contrib/examples/kubernetes/`,
or in `/usr/share/doc/pqpn-doc/examples/kubernetes/` with the `pqpn-doc` package. The gateway side is the same
as in [FreeIPA in the cloud](ipa-cloud.md) (reuse its nftables and sysctl
files); the cluster only adds a peer entry.

| Concern | Choice |
|---|---|
| Identity | A plain (unsealed) ML-DSA identity in a Kubernetes `Secret`, one per cluster or namespace, listed in the gateway's `authorized_peers`. No kuipa in pods. |
| Which pattern | **L3 sidecar** (`tun = true`, `NET_ADMIN`) for anything beyond ssh. **Proxy sidecar** only where the server speaks first, see [Limits](#limits). |
| Reachability | `push_routes` lists only the IPA `/32`s; names come from `hostAliases`, because cluster DNS does not know `ipa.test`. |
| Enforcement | Gateway `deny_cidrs = 0.0.0.0/0` + `allow_cidrs` for the IPA servers: applies to proxy dials and L3 packets alike. Ports are restricted with nftables on the gateway, as in ipa-cloud. |
| Start order | Native sidecar (`initContainers` with `restartPolicy: Always`, Kubernetes 1.29+) with a `startupProbe`, so the app starts after the tunnel is up. |
| Not provided | Rootless `--netns` pods and a node-level DaemonSet; see [why](#patterns-not-shipped). |

## 1. Identity and gateway

Generate the identity off-cluster and keep only the public part on the
gateway:

```sh
pqpn keygen --dir k8s-prod
pqpn peer-id --identity k8s-prod/identity.json          # -> <PEER_ID>

# on the gateway (the running pqpn-server reloads the file)
pqpn authorize <PEER_ID> --name k8s-prod -c /etc/pqpn/server.toml

kubectl -n apps create secret generic pqpn-identity \
    --from-file=identity.json=k8s-prod/identity.json
kubectl -n apps create configmap ipa-ca --from-file=ca.crt=/etc/ipa/ca.crt
shred -u k8s-prod/identity.json k8s-prod/kem.json
```

`ipa-ca` holds the IPA CA; the gateway's TLS certificate must chain to it
(otherwise add that CA to the same file). `<GATEWAY_PEER_ID>` in the
ConfigMaps below is `pqpn peer-id --identity /etc/pqpn/identity.json` on the
gateway.

Gateway `server.toml` (the part that differs from ipa-cloud):

```toml
{{#include ../../../contrib/examples/kubernetes/gateway/server.toml}}
```

Open `443/tcp` to the cluster's egress addresses in the cloud security group.

### Why a plain identity

A sealed identity ([kuipa](../kuipa/host-seal.md)) is opened with a Kerberos
ticket and, for fleet admission, a registered device; a pod has neither, and
nothing in this scenario was tried with kuipa inside a container. The cost is
that the identity key is a long-lived bearer credential:

- Anyone who can read the `Secret` (RBAC, etcd backups, `exec` into the pod)
  can open a tunnel to the IPA servers' allowed ports. Enable etcd encryption
  at rest, restrict `get secrets`, and keep the gateway ACL and nftables
  allow-list narrow.
- Use one identity per namespace or team so a leak is contained and revocable:
  delete its line from `authorized_peers`. Running tunnels stay up until they
  reconnect.
- Rotate: `pqpn keygen`, `pqpn authorize` the new ID, replace the `Secret`,
  `kubectl rollout restart`, then remove the old line.
- If your FreeIPA CA issues ML-DSA certificates, `client_ca` admission
  ([dynamic admission](../kuipa/dynamic-admission.md)) avoids editing
  `authorized_peers`; the key is still a `Secret`. Not tried here.

Pods sharing an identity each get their own virtual address from `subnet`,
released on disconnect. Size `subnet` for peak replicas.

## 2. L3 sidecar: everything works

`l3-sidecar.yaml` runs `pqpn connect` with `tun = true`. A pod is one network
namespace, so the TUN device `pqpn0` and the two `/32` routes appear for every
container in it, and the cluster network is untouched. `kinit`,
`ldapsearch -Y GSSAPI`, `curl https://master1.ipa.test/ipa/...`, and UDP all
work without proxy settings.

```yaml
{{#include ../../../contrib/examples/kubernetes/l3-sidecar.yaml}}
```

What the pod must be granted:

- `NET_ADMIN` in the sidecar, running as root (Kubernetes does not give
  non-root containers ambient capabilities). The app container stays
  unprivileged and capability-free.
- `/dev/net/tun` in the sidecar. A container does not get it by default; use a
  device plugin (the example assumes one exposing `squat.ai/tun`) or
  `privileged: true`.
- Nothing on the nodes: no `hostNetwork`, no host paths, no changes to the CNI.
  A `NetworkPolicy` must still allow egress to the gateway on `443/tcp`.

Kerberos and LDAP are not HTTP, so the L3 sidecar is the pattern for them.
`krb5.conf` lists the KDCs explicitly (no SRV discovery over cluster DNS) and
forces TCP; `SASL_NOCANON` stops OpenLDAP from reverse-resolving the server.
Obtain tickets inside the app as usual, for example
`kinit -kt /keytabs/app.keytab svc-app@IPA.TEST` from your own `Secret`.

## 3. Proxy sidecar: unprivileged, narrow

`proxy-sidecar.yaml` runs `pqpn connect` in proxy mode: a SOCKS5/HTTP
`CONNECT` proxy on `127.0.0.1:1080`, no capabilities, no TUN device, runnable
under a `restricted` Pod Security level.

```yaml
{{#include ../../../contrib/examples/kubernetes/proxy-sidecar.yaml}}
```

Only TCP, and only through programs that speak a proxy protocol:

| Pattern | Proxy sidecar | Why |
|---|---|---|
| `ssh` with `ProxyCommand nc -X 5 -x 127.0.0.1:1080` | works (a server-speaks-first service was tested through the proxy with a raw client) | The server sends its banner first. |
| HTTPS to the IPA API / web UI (`curl`, `requests`) | works for clients that honour `https_proxy`; not run against curl in a cluster | The client sends the TLS `ClientHello` first. |
| LDAP / LDAPS | only if the client supports a proxy | OpenLDAP has no proxy support. |
| Kerberos (`kinit`, GSSAPI) | **does not work** | MIT Kerberos cannot use SOCKS or `CONNECT`, and UDP is not proxied. Use the L3 sidecar. |

## Patterns not shipped

- **Rootless `pqpn connect --netns` in a pod.** It needs `/dev/net/tun` and
  unprivileged user namespaces ([netns](../client/netns.md)). A pod's default
  seccomp profile will probably refuse `unshare(CLONE_NEWUSER)`
  (not tested), so it needs `seccompProfile: Unconfined` (and possibly an
  AppArmor exception) plus the TUN device, which is a larger relaxation than
  `NET_ADMIN`. `pqpn` must also be the parent of the app, and the app would
  see only the tunnel routes, not the cluster network or DNS. The L3 sidecar
  gives the same result with less.
- **Node-level DaemonSet with `tun = true`.** It needs `hostNetwork` and
  `NET_ADMIN`/privileged on every node. Pod traffic would reach `pqpn0` with
  the pod's source address, which the gateway drops as spoofed (the source
  must be the node's assigned virtual IP), so the node also needs a
  masquerade rule and `ip_forward`, which `pqpn` does not set up. Every pod on
  the node, in every namespace, would then reach the IPA servers, so there is
  no per-namespace identity or revocation. Use it only if node-level software
  (not pods) needs IPA; none of that is provided here.

## Verify

Check the configs without a cluster (placeholder paths replaced):

```sh
pqpn server --config server.toml --check
pqpn connect --config client.toml --check
```

In a running L3 pod:

```sh
kubectl -n apps exec deploy/ipa-client -c app -- ip route get 10.20.0.11   # dev pqpn0
kubectl -n apps exec deploy/ipa-client -c app -- kinit alice
kubectl -n apps exec deploy/ipa-client -c app -- \
    ldapsearch -Y GSSAPI -H ldap://master1.ipa.test -b '' -s base
```

In a proxy pod (ssh banner through the tunnel):

```sh
kubectl -n apps exec deploy/ipa-ssh-client -c app -- ssh master1.ipa.test true
```

## Limits

- **Nothing here ran in a cluster.** Not exercised: the Kubernetes YAML
  (only parsed), native sidecar ordering and probes, the TUN device plugin and
  `NET_ADMIN` grants, `hostAliases`, `krb5.conf`/`ldap.conf` behaviour, the
  gateway's nftables and `pqpn-gw0` for these clients, Kerberos or LDAP of any
  kind, and the L3 mode in general. `pqpn server`/`connect --check` accept the
  configs. The `squat.ai/tun` resource name and the container image names are
  placeholders.
- Native sidecars need Kubernetes 1.29 or newer. On older clusters use a
  regular second container and make the app retry until the tunnel is up.
- The proxy sidecar's `pqpn` prints a warning that the key file is
  group-readable: the `Secret` is mounted `0440` so the non-root user can read
  it through `fsGroup`.
- The gateway ACL and `push_routes` are global, not per identity; all clusters
  see the same IPA servers and ports. `hostAliases` repeats the server
  addresses and must be kept in sync with `push_routes`.
- A sidecar whose tunnel drops exits and the kubelet restarts it; pods in
  L3 mode should be expected to lose IPA connectivity meanwhile, so the app needs
  retries.
