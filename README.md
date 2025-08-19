Claude configuration

```
{
  "mcpServers": {
    "mitre-attack": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote@latest",
        "http://localhost:8000/mcp",
        "--allow-http",
        "--transport",
        "http"
      ]
    }
  }
}
```