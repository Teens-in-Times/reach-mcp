# Reach Gateway v2: L3 Multi-Route Nodes, Token Broker & Stateless Fleet Lease

- **Status**: Approved for phased implementation (Phase 1 active)
- **Date**: 2026-12-31
- **Scope**: `crates/reach-connect` (Phases 1–3) + `crates/reach-core` Admin/Web UI bridge (Phase 3, strictly zero crate dependency)
- **Hard Gates**: `PROD_LINE_BUDGET = 1600`, zero production `.unwrap()` / `.expect(`, strictly acyclic module DAGs, zero `reach-core` ↔ `reach-connect` crate dependency, static outer MCP JSON Schemas across turns.

---

## 1. Entity Hierarchy (4-Layer Model)

To eliminate ambiguity between transport tunnels, MCP client configs, and logical devices, Reach defines four distinct layers:

| Layer | Entity | Owner / Config | Responsibility |
| :--- | :--- | :--- | :--- |
| **L1 Execution Host** | `reach-core` | Target host `config.json` + `credentials.json` | Loopback-only (`127.0.0.1`) Code-Mode execution plane, auth scopes, path policy, OCC, V8 sandbox. Never handles networking or multi-host dispatch. |
| **L2 Relay Transport** | `relay.node_id` | `reach-relay` `nodes.json` | Blind 443 L4 SNI routing (`<node>.reach.internal` → yamux WSS/ALPN tunnel), Ed25519/HMAC monotonic-epoch CAS. |
| **L3 Gateway Node** *(First-Class)* | `gateway.peers[]` | Controller `reach-connect` `connect.json` (managed via CLI & Control Center UI) | Single logical device name (e.g. `laptop`, `desktop`, `tokyo`) aggregating ordered `routes[]` (`local` / `LAN` / `VPN` / `relay`), mTLS identity, brokered Bearer tokens, and governance policy (`full` / `read_only` / `paused` / `lease_epoch`). |
| **L4 Client Mount & Conversation** | MCP URL + `lease` | AI client `mcp_config.json` + conversation context | Static single-node mount (`/peers/<node>/mcp`, hard-pinned at MCP config level) **or** dynamic multi-node mount (`/fleet/mcp`, per-conversation isolated via stateless HMAC-signed `lease`). |

### Core Design Decisions

1. **Freeze Transport Layer**: PR #16 + #18 complete `reach-connect`'s transport layer (`tls` zero-trust wrapper for LAN/external P2P + `relay` unprivileged 443 blind traversal). Reach will **not** implement custom UDP NAT hole-punching (ICE/STUN); external P2P overlays (LAN, IPv6, Tailscale, EasyTier, Radmin) plug directly into L3 `routes[]`.
2. **Never Use Global Mutable `set_executor`**: Empirical verification of real MCP clients proved that desktop apps (Antigravity, Cursor) multiplex all tabs over one connection and cloud clients (Gemini App / Task) re-`initialize` every 15–30 s across stateless workers. Server-side global or `Mcp-Session-Id`-bound switching breaks both.
3. **Stateless Signed Lease for Mid-Session Switching (`/fleet/mcp`)**: Conversation-level isolation across *all* MCP clients is achieved by issuing a short HMAC-SHA256 signed `lease` from `SelectNode({ node })` and requiring `lease` on `Exec`/`Explore`/`Wait`/`Cancel`.

---

## 2. Phase 1 — L3 Multi-Route Nodes, Local TCP & Token Broker (`feat/gateway-v2-phase1`)

### 2.1 Configuration Schema (100% Backwards-Compatible)

Existing `connect.json` gateway peers (`relay_host`, `relay_port`, `sni`, `pinned_spki_sha256`) continue to parse and behave identically. New optional fields enable Gateway v2 capabilities:

```json
{
  "kind": "gateway",
  "name": "gateway",
  "listen": "127.0.0.1:42400",
  "default_peer": "laptop",
  "auth_token_file": "D:\\Tools\\Reach\\private\\keys\\gateway.token",
  "peers": [
    {
      "name": "laptop",
      "description": "Local Windows Laptop",
      "policy": "full",
      "token_file": "D:\\Tools\\Reach\\private\\local-yolo.token",
      "routes": [
        { "kind": "local", "label": "loopback", "target": "127.0.0.1:42373" }
      ]
    },
    {
      "name": "desktop",
      "description": "Home Desktop RTX",
      "policy": "full",
      "token_file": "D:\\Tools\\Reach\\private\\home-desktop-yolo.token",
      "read_only_token_file": "D:\\Tools\\Reach\\private\\home-desktop-ro.token",
      "client_cert": "D:\\Tools\\Reach\\private\\certs\\client.crt",
      "client_key": "D:\\Tools\\Reach\\private\\certs\\client.key",
      "routes": [
        {
          "kind": "tls",
          "label": "lan",
          "host": "192.168.101.11",
          "port": 8443,
          "sni": "home-desktop.reach.local",
          "pinned_spki_sha256": "fcc1d9aa...",
          "connect_timeout_ms": 1500
        },
        {
          "kind": "tls",
          "label": "tokyo-relay",
          "host": "5.253.17.46",
          "port": 443,
          "sni": "desktop.reach.internal",
          "pinned_spki_sha256": "4f7b94d5..."
        }
      ]
    }
  ]
}
```

### 2.2 Multi-Route Selection & Cooldown Failover (`relay/gateway_routes.rs`)

- Routes are tried in declared priority order, preferring routes not in cooldown.
- Default connect timeout: `1,500 ms` for non-final `local` / RFC1918 / ULA / CGNAT / link-local routes so LAN-to-Relay failover feels instant; `15,000 ms` for public/final routes (overrideable per route via `connect_timeout_ms` in `200..=30_000`).
- Failed dial or TLS/SPKI/mTLS handshake puts that route on a bounded cooldown (`30 s`, capped `60 s`) while remaining routes serve immediately with zero failover penalty; if all routes are in cooldown, candidates are still retried in priority order as last resort.
- `Local` routes strictly enforce `target.ip().is_loopback()` (plain TCP to non-loopback is rejected at config validation).

### 2.3 Token Broker & Policy Enforcement (`relay/gateway_auth.rs`)

- **Fail-Closed Pairing**:
  1. If any peer configures `token_file` or `read_only_token_file`, the gateway **must** configure `auth_token_file` (prevents unauthenticated local callers from borrowing brokered credentials).
  2. If the gateway configures `auth_token_file`, every non-`paused` peer **must** configure its applicable backend token file (prevents leaking the gateway's own Bearer token upstream).
  3. If a peer has `policy: "read_only"`, it **must** configure `read_only_token_file` (never silently falls back to a full-scope `token_file`).
- Incoming `Authorization: Bearer <token>` is verified in constant time (SHA-256 + `subtle::ConstantTimeEq`). Duplicate `Authorization` headers are rejected (`400 Bad Request`).
- `policy: "paused"` rejects requests immediately with `503 Service Unavailable`.
- All config, route, policy, and token updates hot-swap atomically via `reach-connect reload` without unbinding the gateway listener or dropping active streams.

### 2.4 Observability & Doctor

- `GET /status` (Bearer-protected when `auth_token_file` is enabled): returns `default_peer`, `token_broker`, and per-peer policy + per-route health (`label`, `kind`, `target`, `healthy`, `cooldown_secs`, `last_rtt_ms`, `active_route`).
- `GET /health`: returns `{"ok":true}` when `auth_token_file` is enabled (avoids leaking peer names unauthenticated), or `{"ok":true,"peers":[...]}` in legacy unauthenticated mode.
- `reach-connect doctor`: checks gateway auth/backend token files and probes every route of every peer; a multi-route peer passes when at least one route succeeds (reporting degraded routes transparently).

---

## 3. Phase 2 — `/fleet/mcp` Stateless Signed Lease Switching (`relay/fleet.rs`)

Built directly on Phase 1's L3 Node Table and Token Broker, without modifying `reach-core`:

- **Single Opt-In Route**: `POST /fleet/mcp` (requires Token Broker enabled).
- **Static Outer Schema** (preserves client prompt prefix cache; dedicated budget gate in `reach-connect`: Unified `<= 7,800 B`, Split `<= 8,800 B`; single-host `reach-core` caps `6,800 B` / `7,800 B` remain untouched):
  - **`SelectNode({ node?: string })`** (~350 B):
    - `node` is a plain `string` (never a dynamic enum, so adding/removing nodes never invalidates client prefix caches).
    - Omitting `node` or passing an unknown name returns the live list of online nodes, descriptions, and policies.
    - Valid `node` verifies policy (`paused` rejected), fetches/caches the target `reach-core`'s environment metadata (OS, `host_label`, shell, `default_cwd`, `surface`), and mints a stateless HMAC-SHA256 lease token: `<node>.<epoch>.<exp_hex>.<mac16>` (key persisted `0600` in `state/fleet-lease.key`).
    - Clients may optionally require user approval on `SelectNode` while keeping `Exec` auto-approved — turning device switching into an explicit human-approved capability grant.
  - **`Exec` / `Explore` / `Wait` / `Cancel`**: add 1 field `lease: string` (required when `fleet.mode == "strict"`, optional falling back to `default_peer` when `fleet.mode == "auto_default"`).
- **Verification & Isolation**:
  - Gateway verifies HMAC, TTL, and `lease_epoch` (bumping `lease_epoch` immediately revokes all outstanding leases for that node).
  - Gateway strips `lease` from `arguments` before forwarding standard JSON-RPC to the bound peer's `reach-core`, and prefixes text output with compact `[node=<name>]`.
  - `policy: "read_only"` rejects `Exec` at `/fleet/mcp` in addition to injecting `read_only_token_file`.

---

## 4. Phase 3 — Control Center UI Node Governance & `reach-connect share`

- **Obsidian Prism UI** (`web/js/{tab_connect,connect_editor,mcp_templates,topology}.js` via `crates/reach-core/src/admin/connect_api.rs` — zero crate coupling):
  - Visual Node cards driven by gateway `/status` + `connect.json`: show active route + RTT (`LAN 2ms` / `Relay 205ms` / `Local`), one-click **Set Default Node**, **Full / Read-Only / Pause** toggle, **Revoke Leases** button (`lease_epoch` bump + atomic `connect.json` save + `reach-connect reload`), and multi-route editor.
  - `mcp_templates.js`: dual tabs for **Fleet Single-MCP (`/fleet/mcp`)** and **Pinned Single-Node (`/peers/<node>/mcp`)** copyable configs.
- **`reach-connect share`**: generates a `reach-peer://v2/...` multi-route sharing ticket directly from a host's local `tls` / `relay` endpoints so LAN/VPN peers pair in one command without requiring a public relay.
