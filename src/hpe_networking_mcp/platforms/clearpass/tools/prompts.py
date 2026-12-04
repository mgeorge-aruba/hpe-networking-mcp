"""ClearPass guided prompts for operator workflows."""

from __future__ import annotations

_ENVELOPE_NOTE = """
Reading results: every tool returns an envelope with `ok` and `status`. ClearPass 404, 422
and 5xx responses can come back with ok=true and the HTTP code only in `status` (sometimes
with an HTML error page as data). Treat any `status` of 400 or above as a failed call: retry
a 5xx once, treat a 404 on a lookup as "no records", and report a 422 as a bad filter or
sort field rather than as an empty result.
""".strip()


def _with_note(body: str) -> str:
    """Append the shared envelope-reading note to a prompt body."""
    return f"{body.strip()}\n\n{_ENVELOPE_NOTE}"


def register(mcp):
    """Register all 8 ClearPass guided prompts with the FastMCP instance.

    Mirrors the aos8/tools/prompts.py registration pattern. Called once
    from clearpass/__init__.py inside a try/except block.
    """

    @mcp.prompt
    def clearpass_cert_expiry_audit(days: int = 60) -> str:
        """Audit certificate expiry and consistency across every ClearPass cluster node."""
        return _with_note(f"""
Audit ClearPass certificates across the cluster, flagging anything that expires within {days} days:

1. Call `clearpass_get_cluster_servers` to enumerate every node — capture each node's name,
   server_uuid, management_ip, and role (is_publisher true = publisher, false = subscriber).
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
5. Call `clearpass_get_trust_list` with filter='{{"enabled":true}}' and limit=100 to list enabled
   trusted CAs (filtering on cert_usage is rejected with a 422). List entries carry only
   id, enabled, cert_usage, and the PEM, so for each ENABLED entry get subject and expiry either
   by parsing the PEM (code mode) or by calling `clearpass_get_trust_list` with details_id=<id>.
   Flag expired or soon-to-expire CAs, and note which are enabled for EAP / RadSec. Ignore
   disabled entries unless expired CAs are still marked for a usage.
6. Call `clearpass_get_revocation_list` to list CRLs — flag any with a stale next-update time.
7. Call `clearpass_get_certificates` (internal CA / Onboard) with
   filter='{{"certificate_type":{{"$ne":"trusted"}}}}', sort="+valid_to" and limit=50 to surface
   the next Onboard CA and issued certificates to expire. Without that filter the list is mostly
   public trusted roots.

Summarize: a per-node table (node → service → subject, issuer, expiry, days left, status),
cross-node mismatches, expiring trust-list CAs, and a prioritized renewal list ordered by
days-to-expiry. Recommend `clearpass_cert_rollout` for each service that needs renewal.
This audit is read-only.
        """)

    @mcp.prompt
    def clearpass_cert_rollout(service_name: str = "RADIUS") -> str:
        """Guide a cluster-wide server certificate renewal for one ClearPass service."""
        return _with_note(f"""
Guide a cluster-wide renewal of the "{service_name}" server certificate. This workflow
WRITES to ClearPass — confirm the plan with the operator before any write step, and require
ENABLE_CLEARPASS_WRITE_TOOLS=true.

1. Call `clearpass_get_cluster_servers` to enumerate every node with its server_uuid.
2. For each node, call `clearpass_get_server_certificates` with server_uuid=<node uuid> and
   service_name="{service_name}". Record current subject, SANs, issuer, and expiry so the new
   certificate can be compared against it.
3. Call `clearpass_get_trust_list` with filter='{{"enabled":true}}' and limit=100, then call it
   with details_id=<id> for each entry (the list has no subject; cert_usage cannot be filtered)
   and confirm the CA that will sign the new certificate (and its intermediates) is present and
   enabled for the right usage. If it is missing, stop and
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
        """)

    @mcp.prompt
    def clearpass_cluster_health() -> str:
        """Cluster-wide ClearPass health: nodes, versions, services, licenses, events."""
        return _with_note("""
Provide a ClearPass cluster health overview:

1. Call `clearpass_get_cluster_servers` to enumerate every node — capture name, management_ip,
   server_uuid, role (is_publisher), and replication_status.
2. Call `clearpass_get_server_version` with NO arguments — it returns the CPPM version and build
   for the node the API is connected to (passing uuid returns the cluster-server record, which
   has no version). In a multi-node cluster, note that other nodes' versions must be checked in
   the UI or by pointing the API at each node; do not report drift you could not verify.
3. Call `clearpass_get_server_services` for each node (server_uuid=<node uuid>) — the result is
   keyed by service, each with `state` / `is_running`; list services that are stopped and should
   be running (RADIUS, TACACS, Policy server, Async, etc.).
4. Call `clearpass_get_fips_status` — note whether FIPS mode is enabled.
5. Call `clearpass_get_cluster_params` — capture cluster-wide settings such as the standby
   publisher and auto-backup configuration.
6. Call `clearpass_get_licenses` — the summary lists each license type with licensed vs. used
   count; flag anything over 90% used. Note that zero usage across every license usually means
   no authentication traffic is reaching this cluster.
7. Call `clearpass_get_system_events` with sort="-timestamp" and limit=50 — group recent
   events by level (ERROR > WARN > INFO) and source.
8. Call `clearpass_get_insight_alerts` — this returns alert DEFINITIONS, not alerts that are
   firing; list which alerts are configured and enabled, and note if none are (no alerting).

Summarize: node count by role, version drift, stopped services per node, license headroom,
recent error/warning events by source, and one recommended next action per risk area.
Also recommend `clearpass_cert_expiry_audit` if no certificate audit has been run recently.
This check is read-only.
        """)

    @mcp.prompt
    def clearpass_troubleshoot_endpoint(mac_address: str) -> str:
        """Explain why an endpoint got its role/enforcement, and what to do about it."""
        return _with_note(f"""
Troubleshoot ClearPass access for endpoint MAC "{mac_address}":

1. Call `clearpass_get_endpoints` with mac_address="{mac_address}" — capture status
   (Known / Unknown / Disabled), attributes, and any custom endpoint attributes.
2. Call `clearpass_get_endpoint_profiler` with mac_or_ip="{mac_address}" — capture device
   category, family, and name (there is no confidence score field).
3. Call `clearpass_get_sessions` with filter='{{"mac_address":"{mac_address}"}}' and
   sort="-acctstarttime" — capture NAS IP, NAS port, SSID, username, role, and whether
   the session is active (no acctstoptime).
4. Call `clearpass_get_deny_listed_users` and check whether this MAC or the session username
   is deny-listed.
5. Call `clearpass_get_endpoint_insights` with mac="{mac_address}" to pull recent
   authentication records (service matched, roles, enforcement profiles, error codes). A 404
   status here means Insight has no records for this MAC, not a tool failure.
6. Identify the ClearPass service that handled the latest authentication. If steps 3 and 5
   found no session or record, call `clearpass_list_policy_services` and ask the operator which
   service should have matched. Call `clearpass_compile_policy_flow` with
   service_name=<that service> to walk the service's decision path and explain which
   role-mapping rule and enforcement rule this endpoint hit (or would hit).
7. If the result is wrong and the fix is a re-evaluation, OFFER (do not run unprompted)
   `clearpass_perform_coa` with target_type="mac" and target_value="{mac_address}". It is a
   write and needs confirmation.

Summarize: endpoint identity and profile, current session state, service matched, role and
enforcement outcome with the rule that produced it, the likely root cause (profiling, missing
attribute, auth source, deny list, wrong service ordering), and the recommended next action.
        """)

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
        user_step = (
            f"""5. Call `clearpass_get_deny_listed_users` and check for "{username}"; and call
   `clearpass_get_local_users` with user_id="{username}" in case it is a local account that is
   disabled or expired."""
            if username
            else "5. (No username given — skip the deny-list and local-user checks.)"
        )
        return _with_note(f"""
Triage ClearPass authentication failures for {target}:

1. Call `clearpass_get_sessions` with {session_filter}, sort="-acctstarttime", limit=50 —
   look for repeated short sessions, missing roles, or no sessions at all.
2. Call `clearpass_get_network_devices` (filter by name or IP if a NAS was given) — confirm the
   NAS is defined (as a single IP or inside a subnet entry), with the right vendor and CoA port.
   If it is missing, the device is being rejected before any policy runs. The API returns
   radius_secret as an empty string, so a shared-secret mismatch cannot be checked here; tell
   the operator to verify it on both sides if requests arrive but fail.
3. Call `clearpass_get_services` and identify which service(s) should match this traffic;
   then call `clearpass_compile_policy_flow` with service_name=<service> to confirm service
   match rules, auth methods, and auth sources.
4. Call `clearpass_get_auth_sources` and, for each auth source the service uses, call
   `clearpass_get_auth_source_status` with auth_source_id=<id> — this returns the source's
   configuration (server addresses, bind settings, backup servers), not live reachability;
   use step 6's system events for connectivity errors.
{user_step}
6. Call `clearpass_get_system_events` with sort="-timestamp", limit=50 — look for auth source
   connectivity errors, RADIUS errors, or certificate errors in the same timeframe.

Summarize: whether requests reach ClearPass, which service matches, where the failure happens
(NAS definition, service match, authentication, authorization, enforcement), the most likely
cause, and the recommended next action. This triage is read-only.
        """)

    @mcp.prompt
    def clearpass_onboard_network_device(name: str, ip_address: str, vendor: str = "Aruba") -> str:
        """Guide adding a new RADIUS/TACACS+ network device to ClearPass and validating it."""
        return _with_note(f"""
Onboard network device "{name}" ({ip_address}, vendor {vendor}) into ClearPass. This workflow
WRITES to ClearPass — confirm the plan with the operator before the create step, and require
ENABLE_CLEARPASS_WRITE_TOOLS=true.

1. Call `clearpass_get_network_devices` with name="{name}", then list all devices — stop if the
   name or IP already exists, and show the existing entry instead. Device entries can be subnets
   (e.g. "10.82.60.0/24"), so also flag any existing entry whose subnet or range already covers
   {ip_address}: a new single-IP entry would override it for that host.
2. List existing devices of the same vendor and use the closest match as a template
   (vendor_name, coa_capable, coa_port, radsec settings, attributes). Filtering on vendor_name
   silently returns nothing — filter on vendor_id instead (Aruba is 14823), or list all devices
   and match vendor_name yourself.
3. Call `clearpass_get_device_groups` — ask the operator which network device group(s) the
   new device belongs to, since service rules often match on device group.
4. Build the create payload (name, ip_address, vendor_name="{vendor}", description,
   coa_capable, coa_port, attributes). Ask the operator to enter the RADIUS shared secret
   themselves. Never invent one or echo it back. Show the full payload (secret redacted) and
   get approval.
5. Call `clearpass_manage_network_device` with action_type="create" and the approved payload
   (confirmation required).
6. Call `clearpass_validate_device_config` with the new device_id and confirm the stored record
   matches the approved payload. (`clearpass_test_device_connectivity` only re-reads the record;
   it does not test RADIUS reachability.)
7. Remind the operator to add the device to the device group(s) chosen in step 3 if that was
   not part of the payload, and to point the device at every ClearPass node in the cluster.

Summarize: device created (id, name, IP, vendor, groups), validation results, and next actions
(configure the switch/controller side, then test an authentication and confirm it appears in
`clearpass_get_sessions`).
        """)

    @mcp.prompt
    def clearpass_endpoint_db_analysis() -> str:
        """Summarize the endpoint database by status/profiling and check endpoint cleanup intervals."""
        return _with_note("""
Analyze the ClearPass endpoint database and its cleanup settings. A ClearPass error can come
back as ok=true with a 422 in `status`, or with no data at all — treat both as a failure and
say so; never report such a result as a count of 0.

1. Call `clearpass_get_endpoints` with limit=1 and calculate_count=true — the `count` field is
   the TOTAL number of endpoints. Use counts, never page through the whole database.
2. Get the count per status, each with limit=1 and calculate_count=true:
   - filter='{"status":"Known"}' → Known
   - filter='{"status":"Unknown"}' → Unknown
   - filter='{"status":"Disabled"}' → Disabled
   Known + Unknown + Disabled should equal the total; call out any gap.
3. Get the profiled split. ClearPass cannot filter on profile data server-side (a `profile`
   $exists filter returns an empty response; filters on device_category or
   profile.device_category are silently ignored). Instead, page through `clearpass_get_endpoints`
   with profile_details=true, limit=1000, and offset increasing by 1000 until you have `count`
   records — optionally per status with filter='{"status":"Known"}' / '{"status":"Unknown"}'.
   An endpoint is profiled when its `profile` object is present with a non-empty
   `profile.device_category`; unprofiled endpoints have no `profile` key. Derive Profiled Known,
   Unprofiled Known, Profiled Unknown and Unprofiled Unknown from those records. If the total is
   above ~20,000, ask the operator before paging everything, or count a sample and label the
   split as an estimate. Do not use `clearpass_get_endpoint_profiler` to decide whether an
   endpoint is profiled — it returns 404 for many endpoints profiled by Policy Manager.
4. Call `clearpass_get_endpoints` with limit=10, sort="-id" and profile_details=true to show
   the newest endpoints (MAC, status, profile.device_category / profile.device_name, added_at)
   as a sanity sample. added_at and updated_at cannot be used as sort fields (422).
5. Call `clearpass_get_cluster_params` and report these endpoint cleanup settings exactly as
   configured. Values are returned as strings ("0", "TRUE" / "FALSE"); treat "0" as Disabled:
   - KnownEndpointsCleanupInterval (days)
   - UnknownEndpointsCleanupInterval (days)
   - ProfiledUnknownEndpointsCleanupInterval (days)
   - ProfiledKnownEndpointsCleanupOption (TRUE/FALSE — whether profiled Known endpoints are
     included in Known endpoint cleanup)
   - StaticIPEndpointsCleanupOption (TRUE/FALSE — whether endpoints with a static IP are
     included in cleanup)
   - ExpiredGuestAccountsCleanupInterval (days)
   For every interval set to 0, call it out explicitly: "Cleanup is DISABLED for <type>
   endpoints — they are never removed." Recommend configuring an appropriate interval under
   Administration > Server Manager > Server Configuration > Cluster-Wide Parameters > Cleanup
   Intervals. Base the suggestion on the counts above (e.g. a large Unknown or Profiled Unknown
   population with cleanup disabled is the highest priority, since those endpoints usually come
   from transient or guest devices and keep growing the database).

Summarize:
- A table: Total, Known, Unknown, Disabled, Profiled Known, Unprofiled Known, Profiled
  Unknown, Unprofiled Unknown — each with count and % of total.
- A table of the cleanup settings with their current values, marking each 0 as "Disabled".
- Findings and recommended next actions (e.g. enable cleanup where it is disabled, review a
  high Unknown ratio, check profiling coverage when many endpoints are unprofiled).
This analysis is read-only; do not change cluster parameters.
        """)

    @mcp.prompt
    def clearpass_admin_security_review() -> str:
        """Review ClearPass admin accounts, API clients, privileges, and password policies."""
        return _with_note("""
Review ClearPass administrative access and API exposure:

1. Call `clearpass_get_admin_users` — list each admin with privilege level and status; flag
   default or shared-looking accounts (e.g. "admin"), disabled accounts that still exist,
   and accounts with Super Administrator privilege.
2. Call `clearpass_get_admin_privileges` — note custom privilege sets and which grant full
   write access.
3. Call `clearpass_get_api_clients` — for each OAuth client, capture grant_types
   (client_credentials vs. password), profile_name (operator profile), access_token_lifetime +
   access_token_lifetime_units, refresh_token_lifetime + refresh_token_lifetime_units,
   client_description, and enabled. Flag clients with Super Administrator profiles, long token lifetimes (>8 hours),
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
        """)
