# Cloud, containers and serverless

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP A02:2025 Security Misconfiguration and A01:2025 Broken Access Control; CWE-250, CWE-266, CWE-1220,
CWE-552, CWE-1188, CWE-526, CWE-778, CWE-770.

Read Dockerfiles, Compose files, Kubernetes manifests and Helm values, Terraform/CloudFormation/Pulumi/CDK code,
serverless configuration and the application's cloud SDK calls. A finding here is a configuration the repository
declares; whether it is what is actually deployed is a runtime question (see dynamic.md).

## Container images and runtime settings

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025; CWE-250, CWE-494, CWE-526.

**Look for** images with no non-root `USER` (or one switched back to root at the end); base images referenced by a
mutable tag from an unfamiliar publisher instead of a digest; `curl | sh` or downloads without a checksum during build;
secrets passed as build arguments, set with `ENV` or copied in and deleted in a later layer (earlier layers keep them),
and multi-stage builds that copy a whole build directory, credentials included, into the final stage; containers run
privileged, with added capabilities such as system administration or ptrace, with host PID, IPC or network namespaces,
with the container runtime's socket mounted, or with host paths such as `/`, `/etc`, `/var/run` or `/proc` mounted
writable; missing `allowPrivilegeEscalation: false` and read-only root filesystem where the workload allows it; debug
and admin ports published on all interfaces.

**Confirm** by naming the image or workload, the setting, and what a process that compromises the container gains
(host files, other containers, the cluster's credentials).

**False positives:** root only in build stages, not in the final image; system agents (log shippers, CNI or storage
drivers) that need host access by design and are scoped to it; secrets mounted at runtime from a secret store or
build-secret mounts that do not persist in layers.

## Kubernetes access and network policy

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A01:2025; CWE-250, CWE-266, CWE-1220, CWE-1327.

**Look for** Roles and ClusterRoles with `*` verbs or resources; bindings to cluster-admin or to broad groups;
application service accounts that can read Secrets, create pods, exec into pods, impersonate, or edit RBAC, webhooks or
their own role (each of which leads to further privilege); workloads using the namespace's default service account with
its token mounted though the code never calls the API; namespaces holding sensitive services with no NetworkPolicy,
or policies that allow all ingress; internal services exposed with LoadBalancer or NodePort types or a public ingress.

**Confirm** by naming the subject, the permission, and the escalation or lateral path it opens.

**False positives:** operators and controllers whose job needs the permission, limited to their own namespace or
resource names; tokens automounted for workloads that do call the API.

## IAM, trust and resource policies

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A01:2025; CWE-250, CWE-266, CWE-1220.

**Look for** policies with `*` actions or resources where the code needs a few; permissions granted to a service
identity that its code never uses (compare the SDK calls with the policy, and requested OAuth scopes with the calls
made); permissions that let an identity grant itself more: passing roles to new compute, editing its own or another
policy, creating access keys for other users; trust policies that allow any principal, a whole external account without
a condition such as an external ID, or a federated CI identity without a subject condition restricting repository and
branch; chains where role A may assume role B that holds what A was denied; bucket, queue, key and function resource
policies with wildcard or cross-account principals; long-lived user access keys created in IaC or used by CI where a
role or workload identity would do; shared serverless layers or images pulled by ARN from another account; container
registries with mutable tags and push rights for broad principals.

**Confirm** by naming the identity, the policy statement, and the action an attacker holding that identity (or the
external principal) could take beyond what the code needs.

**False positives:** wildcards scoped by resource ARN prefix plus conditions; cross-account access to the
organization's own accounts with conditions; break-glass roles that require MFA.

## Storage, network and logging exposure

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025; CWE-552, CWE-1188, CWE-1327, CWE-778.

**Look for** buckets and blob containers with public-read ACLs, public access blocks turned off, or policies granting
anonymous read or list; code that uploads with a public object ACL or builds long-lived signed URLs for keys a client
chooses; databases, caches and search clusters marked publicly accessible or placed in public subnets; security groups
and firewall rules open to all addresses on SSH, RDP, database or admin ports; instance metadata settings that do not
require a session token, or a hop limit that lets containers on the host reach it; audit trails disabled, limited to
one region, or excluding data events the application depends on; DNS records in IaC (CNAMEs, aliases) pointing at
buckets, apps or hosts that the same code no longer creates, which a third party could claim.

**Confirm** by naming the resource, the setting, and who can reach or read it.

**False positives:** buckets that serve a public website or public assets by design (check that nothing private is
written there); bastion or VPN entry points with restricted sources; resources whose exposure is limited by a policy
defined in another module (read it before reporting).

## Serverless functions and cloud SDK use

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to A02:2025 and API4:2023 Unrestricted Resource Consumption; CWE-526, CWE-532, CWE-770, CWE-1050.

**Look for** functions that trust event payloads (object keys, queue messages, stream records, email or webhook bodies)
because they come from inside the cloud, and pass them to shells, queries, paths or URLs without the validation a web
request would get; secrets set as plaintext function or container environment variables in IaC instead of references
to a secret store; initialization code that logs the environment, full configuration or credentials on cold start;
triggers that can loop (a function writing to the bucket or queue that triggers it); fan-out, retries or expensive
calls (model inference, transcoding, large queries) sized by request data with no concurrency, timeout or quota limit.

**Confirm** by tracing the event field to its sink, or by naming the trigger loop or the request value that multiplies
work or cost.

**False positives:** event sources only the service itself can write, with that restriction visible in the resource
policy; loops broken by a prefix or attribute check; limits set in the function's configuration rather than the code.
