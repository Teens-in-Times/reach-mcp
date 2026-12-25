// Multi-Client MCP configuration generator (Antigravity, Claude Code, Codex CLI, Cursor).

export const MCP_CLIENTS = [
  { id: "antigravity", label: "Antigravity" },
  { id: "claude", label: "Claude Code" },
  { id: "codex", label: "Codex CLI" },
  { id: "cursor", label: "Cursor" },
];

export function buildMcpHeaders({ token, mode, surface }) {
  const headers = {
    Authorization: `Bearer ${token || "<YOUR_TOKEN>"}`,
  };
  if (mode && mode !== "auto") {
    headers["X-Reach-Mode"] = mode;
  }
  if (surface && surface !== "auto") {
    headers["X-Reach-Surface"] = surface;
  }
  return headers;
}

export function generateMcpConfig(clientId, options = {}) {
  const url = String(options.url || "http://127.0.0.1:42373/mcp").trim() || "http://127.0.0.1:42373/mcp";
  const serverName = String(options.serverName || "reach").trim() || "reach";
  const headers = buildMcpHeaders(options);

  switch (clientId) {
    case "antigravity":
      return {
        filename: "mcp_config.json",
        format: "json",
        content: JSON.stringify(
          {
            mcpServers: {
              [serverName]: {
                serverUrl: url,
                headers,
              },
            },
          },
          null,
          2,
        ),
      };

    case "claude":
      return {
        filename: ".mcp.json",
        format: "json",
        content: JSON.stringify(
          {
            mcpServers: {
              [serverName]: {
                type: "http",
                url,
                headers,
              },
            },
          },
          null,
          2,
        ),
      };

    case "cursor":
      return {
        filename: ".cursor/mcp.json",
        format: "json",
        content: JSON.stringify(
          {
            mcpServers: {
              [serverName]: {
                type: "streamable-http",
                url,
                headers,
              },
            },
          },
          null,
          2,
        ),
      };

    case "codex": {
      const tomlKey = /^[A-Za-z0-9_-]+$/.test(serverName) ? serverName : JSON.stringify(serverName);
      const headerEntries = Object.entries(headers)
        .map(([k, v]) => `${JSON.stringify(k)} = ${JSON.stringify(v)}`)
        .join(", ");
      const toml = [
        `[mcp_servers.${tomlKey}]`,
        `url = ${JSON.stringify(url)}`,
        `http_headers = { ${headerEntries} }`,
      ].join("\n");
      return {
        filename: "~/.codex/config.toml",
        format: "toml",
        content: toml,
      };
    }

    default:
      return generateMcpConfig("claude", options);
  }
}
