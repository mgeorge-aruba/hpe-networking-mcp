"""ClearPass guided prompts for operator workflows."""

from __future__ import annotations


def register(mcp):
    """Register all 7 ClearPass guided prompts with the FastMCP instance.

    Mirrors the aos8/tools/prompts.py registration pattern. Called once
    from clearpass/__init__.py inside a try/except block.
    """

    @mcp.prompt
    def clearpass_cert_expiry_audit(days: int = 60) -> str:
        """Audit certificate expiry and consistency across every ClearPass cluster node."""
        return f"""
Audit ClearPass certificates across the cluster, flagging anything that expires within {days} days:

1. Call `clearpass_get_cluster_servers` to enumerate every node — capture each node's name,
   server_uuid, management IP, and role (publisher / subscriber).
2. Call `clearpass_get_server_certificates` with no arguments to list the server certificate
   for every service (typically RADIUS, HTTPS(RSA), HTTPS(ECC), RadSec, and Database — use the
   service_name values actually returned, do not assume a fixed list). In a multi-node cluster,
   call it again per node with server_uuid=<node uuid> and each service_name to get the
   certificate bound on that node. Responses include the full PEM in `cert_file` — never print
   PEM blobs; use the parsed fields.
3. For each node/service certificate, record subject, issued_by, expiry_date (a string such as
   "Feb 13, 2027 15:59:59 PST"), validity, and whether it is enabled. Flag:
   - Certificates expiring within {days} days (and anything already expired).
   - The same service presenting a DIFFERENT certificate on different nodes (issuer or subject
     mismatch) — supplicants that pin the RADIUS server cert will fail on roam between nodes.
   - RADIUS certificates signed by a CA that is not in the trust list.
4. Call `clearpass_get_service_certificates` to list the service certificates and capture
   any that expire within {days} days.
5. Call `clearpass_get_trust_list` with limit=100 to list trusted CAs. List entries carry only
   id, enabled, cert_usage, and the PEM, so for each ENABLED entry get subject and expiry either
   by parsing the PEM (code mode) or by calling `clearpass_get_trust_list` with details_id=<id>.
   Flag expired or soon-to-expire CAs, and note which are enabled for EAP / RadSec. Ignore
   disabled entries unless expired CAs are still marked for a usage.
6. Call `clearpass_get_revocation_list` to list CRLs — flag any with a stale next-update time.
7. Call `clearpass_get_certificates` (internal CA / Onboard) with sort="+valid_to" and
   limit=50 to surface the next issued certificates to expire, if Onboard is in use.

Summarize: a per-node table (node → service → subject, issuer, expiry, days left, status),
cross-node mismatches, expiring trust-list CAs, and a prioritized renewal list ordered by
days-to-expiry. Recommend `clearpass_cert_rollout` for each service that needs renewal.
This audit is read-only.
        """.strip()

    @mcp.prompt
    def clearpass_cert_rollout(service_name: str = "RADIUS") -> str:
        """Guide a cluster-wide server certificate renewal for one ClearPass service."""
        return f"""
Guide a cluster-wide renewal of the "{service_name}" server certificate. This workflow
WRITES to ClearPass — confirm the plan with the operator before any write step, and require
ENABLE_CLEARPASS_WRITE_TOOLS=true.

1. Call `clearpass_get_cluster_servers` to enumerate every node with its server_uuid.
2. For each node, call `clearpass_get_server_certificates` with server_uuid=<node uuid> and
   service_name="{service_name}". Record current subject, SANs, issuer, and expiry so the new
   certificate can be compared against it.
3. Call `clearpass_get_trust_list` and confirm the CA that will sign the new certificate (and
   its intermediates) is present and enabled for the right usage. If it is missing, stop and
   tell the operator to import the CA chain first.
4. Ask the operator which model they want:
   - One shared certificate on every node (common for RADIUS so supplicants see one identity), or
   - A unique certificate per node (common for HTTPS, with each node's FQDN in the SAN).
5. For each certificate needed, propose CSR subject fields (common_name, organization,
   organizational_unit, locality, state, country, san_dns, san_ip) based on step 2, show them
   to the operator, and only after they approve call `clearpass_create_csr` with that payload.
   Return the CSR text so the operator can submit it to their CA.
6. Importing the signed certificate onto each node is not exposed as a tool here: tell the
   operator to import it under Administration > Certificates > Certificate Store on each node
   (or via the ClearPass REST API PUT /server-cert/name/{{server_uuid}}/{{service_name}}).
7. After the operator confirms the import, for each node in turn call
   `clearpass_get_server_certificates` with server_uuid and service_name="{service_name}" and
   verify the new subject, issuer, and expiry. If the certificate is disabled, call
   `clearpass_manage_certificate` with action_type="enable_server_cert", server_uuid, and
   service_name="{service_name}" (confirmation required). Do one node at a time.
8. Re-run step 7 for every node and confirm all nodes present the expected certificate.

Summarize: nodes updated, old vs. new certificate per node (subject, issuer, expiry), any node
still on the old certificate, and the next action (e.g. update supplicant trust profiles if
the issuing CA changed, or test an EAP-TLS / PEAP login against each node).
        """.strip()

    @mcp.prompt
    def clearpass_cluster_health() -> str:
        """Cluster-wide ClearPass health: nodes, versions, services, licenses, events."""
        return """
Provide a ClearPass cluster health overview:

1. Call `clearpass_get_cluster_servers` to enumerate every node — capture name, IP,
   server_uuid, role (publisher / subscriber), and replication status.
2. Call `clearpass_get_server_version` for each node (uuid=<node uuid>) — capture CPPM version
   and patch level; flag any version drift between nodes.
3. Call `clearpass_get_server_services` for each node (server_uuid=<node uuid>) — list services
   that are stopped or not running and should be (RADIUS, TACACS, Policy server, Async, etc.).
4. Call `clearpass_get_fips_status` — note whether FIPS mode is enabled.
5. Call `clearpass_get_cluster_params` — capture cluster-wide settings such as the standby
   publisher and auto-backup configuration.
6. Call `clearpass_get_licenses` — the summary lists each license type with licensed vs. used
   count; flag anything over 90% used. Note that zero usage across every license usually means
   no authentication traffic is reaching this cluster.
7. Call `clearpass_get_system_events` with sort="-timestamp" and limit=50 — group recent
   events by level (ERROR > WARN > INFO) and source.
8. Call `clearpass_get_insight_alerts` — list any configured Insight alerts that are firing.

Summarize: node count by role, version drift, stopped services per node, license headroom,
recent error/warning events by source, and one recommended next action per risk area.
Also recommend `clearpass_cert_expiry_audit` if no certificate audit has been run recently.
This check is read-only.
        """.strip()

    @mcp.prompt
    def clearpass_troubleshoot_endpoint(mac_address: str) -> str:
        """Explain why an endpoint got its role/enforcement, and what to do about it."""
        return f"""
Troubleshoot ClearPass access for endpoint MAC "{mac_address}":

1. Call `clearpass_get_endpoints` with mac_address="{mac_address}" — capture status
   (Known / Unknown / Disabled), attributes, and any custom endpoint attributes.
2. Call `clearpass_get_endpoint_profiler` with mac_or_ip="{mac_address}" — capture device
   category, family, name, and fingerprint confidence.
3. Call `clearpass_get_sessions` with filter='{{"mac_address":"{mac_address}"}}' and
   sort="-acctstarttime" — capture NAS IP, NAS port, SSID, username, role, and whether
   the session is active (no acctstoptime).
4. Call `clearpass_get_deny_listed_users` and check whether this MAC or the session username
   is deny-listed.
5. Call `clearpass_get_endpoint_insights` with mac="{mac_address}" to pull recent
   authentication records (service matched, roles, enforcement profiles, error codes).
6. Identify the ClearPass service that handled the latest authentication. Call
   `clearpass_compile_policy_flow` with service_name=<that service> to walk the service's
   decision path and explain which role-mapping rule and enforcement rule this endpoint hit.
7. If the result is wrong and the fix is a re-evaluation, OFFER (do not run unprompted)
   `clearpass_perform_coa` with target_type="mac" and target_value="{mac_address}". It is a
   write and needs confirmation.

Summarize: endpoint identity and profile, current session state, service matched, role and
enforcement outcome with the rule that produced it, the likely root cause (profiling, missing
attribute, auth source, deny list, wrong service ordering), and the recommended next action.
        """.strip()

    @mcp.prompt
    def clearpass_auth_failure_triage(username: str = "", nas_ip: str = "") -> str:
        """Triage authentication failures for a user or a network access device."""
        target = f'username "{username}"' if username else f'NAS "{nas_ip}"' if nas_ip else "the cluster"
        session_filter = (
            f'filter=\'{{"username":"{username}"}}\''
            if username
            else f'filter=\'{{"nasipaddress":"{nas_ip}"}}\''
            if nas_ip
            else "no filter"
        )
        return f"""
Triage ClearPass authentication failures for {target}:

1. Call `clearpass_get_sessions` with {session_filter}, sort="-acctstarttime", limit=50 —
   look for repeated short sessions, missing roles, or no sessions at all.
2. Call `clearpass_get_network_devices` (filter by name or IP if a NAS was given) — confirm the
   NAS is defined, with the right vendor dictionary, RADIUS shared secret configured, and
   CoA port. If it is missing, the device is being rejected before any policy runs.
3. Call `clearpass_get_services` and identify which service(s) should match this traffic;
   then call `clearpass_compile_policy_flow` with service_name=<service> to confirm service
   match rules, auth methods, and auth sources.
4. Call `clearpass_get_auth_sources` and, for each auth source the service uses, call
   `clearpass_get_auth_source_status` with auth_source_id=<id> — check server addresses,
   bind settings, and backup servers.
5. If a username was given, call `clearpass_get_deny_listed_users` and check for it; and call
   `clearpass_get_local_users` with user_id="{username or "<username>"}" in case it is a
   local account that is disabled or expired.
6. Call `clearpass_get_system_events` with sort="-timestamp", limit=50 — look for auth source
   connectivity errors, RADIUS errors, or certificate errors in the same timeframe.

Summarize: whether requests reach ClearPass, which service matches, where the failure happens
(NAS definition, service match, authentication, authorization, enforcement), the most likely
cause, and the recommended next action. This triage is read-only.
        """.strip()

    @mcp.prompt
    def clearpass_onboard_network_device(name: str, ip_address: str, vendor: str = "Aruba") -> str:
        """Guide adding a new RADIUS/TACACS+ network device to ClearPass and validating it."""
        return f"""
Onboard network device "{name}" ({ip_address}, vendor {vendor}) into ClearPass. This workflow
WRITES to ClearPass — confirm the plan with the operator before the create step, and require
ENABLE_CLEARPASS_WRITE_TOOLS=true.

1. Call `clearpass_get_network_devices` with name="{name}", then list all devices — stop if the
   name or IP already exists, and show the existing entry instead. Device entries can be subnets
   (e.g. "10.82.60.0/24"), so also flag any existing entry whose subnet or range already covers
   {ip_address}: a new single-IP entry would override it for that host.
2. Call `clearpass_get_network_devices` with limit=10 for a few existing devices of the same
   vendor and use the closest match as a template (vendor_name, coa_capable, coa_port,
   radsec settings, attributes).
3. Call `clearpass_get_device_groups` — ask the operator which network device group(s) the
   new device belongs to, since service rules often match on device group.
4. Build the create payload (name, ip_address, vendor_name="{vendor}", description,
   coa_capable, coa_port, attributes). Ask the operator to enter the RADIUS shared secret
   themselves. Never invent one or echo it back. Show the full payload (secret redacted) and
   get approval.
5. Call `clearpass_manage_network_device` with action_type="create" and the approved payload
   (confirmation required).
6. Call `clearpass_validate_device_config` and `clearpass_test_device_connectivity` with the
   new device_id — confirm the record matches what was intended.
7. Remind the operator to add the device to the device group(s) chosen in step 3 if that was
   not part of the payload, and to point the device at every ClearPass node in the cluster.

Summarize: device created (id, name, IP, vendor, groups), validation results, and next actions
(configure the switch/controller side, then test an authentication and confirm it appears in
`clearpass_get_sessions`).
        """.strip()

    @mcp.prompt
    def clearpass_admin_security_review() -> str:
        """Review ClearPass admin accounts, API clients, privileges, and password policies."""
        return """
Review ClearPass administrative access and API exposure:

1. Call `clearpass_get_admin_users` — list each admin with privilege level and status; flag
   default or shared-looking accounts (e.g. "admin"), disabled accounts that still exist,
   and accounts with Super Administrator privilege.
2. Call `clearpass_get_admin_privileges` — note custom privilege sets and which grant full
   write access.
3. Call `clearpass_get_api_clients` — for each OAuth client, capture grant type
   (client_credentials vs. password), operator profile, access token lifetime, and whether it is
   enabled. Flag clients with Super Administrator profiles, long token lifetimes (>8 hours),
   or no description of owner/purpose. The response includes a `client_secret` hash — never
   print it.
4. Call `clearpass_get_operator_profiles` — map which operator profiles the API clients use.
5. Call `clearpass_get_password_policies` — check minimum length, complexity, and expiry for
   admin and local user passwords.
6. For each admin flagged in step 1, call `clearpass_get_audit_logs` with username=<admin> to
   see recent login activity, and flag accounts with no recent logins.

Summarize: admin count by privilege, API clients by risk (high / medium / low) with the
reason, password policy gaps, dormant accounts, and a short list of recommended hardening
actions. This review is read-only. Never print client secrets or passwords.
        """.strip()
