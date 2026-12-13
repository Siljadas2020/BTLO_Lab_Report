# Incident Response Report: TeamCity Server Compromise (PCAP Analysis)

> Educational lab exercise on a simulated incident (CyberDefenders, JetBrains lab). This write-up focuses on method and analysis, not on lab answers.

| | |
|---|---|
| **Analyst** | [Your name] |
| **Date of analysis** | 13 December 2026 |
| **Evidence** | `Capture.pcap` (SHA256: `[add hash]`) |
| **Tools** | Wireshark, NetworkMiner, Brim |
| **Skills demonstrated** | Network forensics, PCAP analysis, Wireshark filtering, HTTP stream reconstruction, MITRE ATT&CK mapping, incident response reporting |

---

## 1. Executive Summary

On 30 June 2024, an external attacker compromised a JetBrains TeamCity server (version 2023.11.3, build 147512). The attacker exploited **CVE-2024-27198**, an authentication bypass in the TeamCity REST API, to create an administrator account without authenticating. They then used that account to upload a malicious plugin containing a **webshell**, which gave them remote command execution on the server.

With that foothold the attacker tampered with files on the host and attempted several **Docker container escape** techniques to reach the underlying host. TeamCity is a CI/CD server, so a compromise exposes source code, build secrets and downstream deployments (a supply chain risk).

## 2. Environment

| Item | Detail |
|---|---|
| Application | JetBrains TeamCity 2023.11.3 (build 147512) |
| Server endpoint | `3.71.79.4:8111` (from the HTTP `Host` header) |
| Container IP | `172.17.0.2` (Docker bridge range) |
| Host IP | `172.31.25.119` (private address) |
| Capture type | Linux cooked capture v2 |
| Server start time | 2024-06-30 07:23:54 UTC |

## 3. Investigation Method

1. **Identify the attacker.** Applied the `http` display filter and opened *Statistics → Endpoints → IPv4*, sorted by packets, to find the external address with the heaviest HTTP footprint.
2. **Hunt for anomalous requests.** Filtered on `http.request.method == "POST"` and reviewed request URIs. Administrative and upload endpoints receiving POSTs from an untrusted external address stood out.
3. **Reconstruct conversations.** Used *Follow → TCP Stream* to read full request/response pairs and confirm what the server accepted.
4. **Identify the software version.** The server's own HTTP response disclosed the TeamCity version and build number, which I matched against the vendor's published security advisories.
5. **Track post-exploitation activity.** Searched streams for command parameters (for example `http contains "cmd="`) to follow what was executed through the webshell.
6. **Extract artifacts.** Used NetworkMiner and Wireshark *Export Objects* to recover uploaded files and record their hashes.

![Endpoints view](01-endpoints.png)
*Wireshark Endpoints view, filtered to HTTP, used to identify the attacker.*

## 4. Timeline (UTC)

| Time | Event |
|---|---|
| 07:23:54 | TeamCity server started |
| 08:02:49 | Attacker sends a crafted request that bypasses authentication and creates a global administrator account. Server responds HTTP 200. |
| After 08:02:49 | Attacker authenticates with the new account and uploads a malicious plugin archive |
| ~08:03 | First command executed through the webshell |
| After 08:03 | File tampering on the host, followed by Docker escape attempts |

> Times after 08:02:49 are approximate. Packet timestamps in the capture are relative, so I anchored them to the HTTP `Date` header of the first exploit response.

## 5. Technical Analysis

### 5.1 Initial access (T1190)

The attacker sent a single unauthenticated POST to the REST API using a path-confusion trick: a request parameter combined with a `.jsp` suffix made TeamCity treat a protected endpoint as a public resource, bypassing authentication. The request body defined a new user with the global `SYSTEM_ADMIN` role, and the server returned HTTP 200 with the new user object, confirming success.

The server version (2023.11.3) and the request pattern both match **CVE-2024-27198**, fixed in TeamCity 2023.11.4.

![Exploit stream](02-exploit-stream.png)
*Follow TCP Stream showing the exploit request and the server's HTTP 200 response (credentials blurred).*

### 5.2 Persistence and webshell (T1136, T1505.003)

Using the newly created administrator account (HTTP Basic Authentication), the attacker uploaded a plugin archive through the TeamCity plugin upload endpoint. The archive contained a JSP file that reads a request parameter and executes it through a system shell. The shell path was built from byte arrays, a light obfuscation intended to evade simple string matching.

Once the plugin was loaded, the attacker could run arbitrary commands by sending HTTP POST requests with a command parameter.

### 5.3 Execution and file tampering (T1059, T1565.001)

Through the webshell the attacker ran shell commands on the server, including one that overwrote a credentials file in a temporary directory with attacker-chosen values. Modifying stored data to enable unauthorized access maps to **T1565.001, Data Manipulation: Stored Data**.

### 5.4 Container escape attempts (T1611)

The attacker tried several well-known techniques to break out of the container:

- Launching a **privileged** container
- Mounting the **host root filesystem** into a new container and changing root into it
- Mounting the **Docker socket** into a new container to control the Docker daemon

Whether any of these succeeded: `[confirm from later traffic and state here]`.

## 6. Indicators of Compromise

| Type | Value |
|---|---|
| Attacker IP | `23.158.56.196` |
| Targeted service | `3.71.79.4:8111` (TeamCity) |
| Exploit pattern | POST to a REST path containing `?jsp=` with a `;.jsp` suffix |
| Malicious artifacts | Plugin archive and embedded JSP (SHA256: `[add]`) |
| Persistence | Rogue global administrator account (redacted) |
| Other addresses to review | `156.197.187.149`, `197.32.146.131` (classification: `[add]`) |

## 7. MITRE ATT&CK Mapping

| Tactic | Technique |
|---|---|
| Initial Access | T1190 Exploit Public-Facing Application |
| Persistence | T1136 Create Account; T1505.003 Web Shell |
| Execution | T1059 Command and Scripting Interpreter |
| Defense Evasion / Impact | T1565.001 Data Manipulation: Stored Data |
| Privilege Escalation | T1611 Escape to Host (attempted) |
| Command and Control | T1071.001 Web Protocols |

## 8. Impact

- Full administrative control of the TeamCity server.
- Exposure of repositories, build pipelines, stored secrets and tokens, and the integrity of anything TeamCity builds or deploys.
- Possible host compromise if a container escape succeeded.

## 9. Recommendations

**Immediate**
1. Isolate the server and block the attacker IP.
2. Remove the rogue administrator account and the malicious plugin.
3. Rotate all TeamCity tokens, VCS keys and any secrets the server could reach.
4. Rebuild the container and host from a known-good image.

**Remediation**
5. Upgrade TeamCity to 2023.11.4 or later.

**Detection and hardening**
6. Alert on URIs containing `?jsp=` with a `;.jsp` suffix, POSTs to the REST user endpoint, and unexpected plugin uploads.
7. Restrict the management interface to a VPN or allow-listed addresses behind a reverse proxy or WAF.
8. Never run containers as privileged, and never mount the Docker socket into them.
9. Monitor for new administrator accounts and unusual command parameters in web traffic.

## 10. Lessons Learned

- Internet-facing CI/CD servers are high-value targets and are often exploited within days of a CVE being published, so patch speed matters.
- A packet capture shows what actually succeeded, such as an HTTP 200 on an exploit request, not just what was attempted.
- Following the full chain (bypass, admin, webshell, escape attempts) is more valuable than any single finding, because it shows where each defensive control could have stopped the attack.
