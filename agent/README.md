# Scanner agent for private networks

A small container that you run inside your own network. It asks the platform for approved API scans, runs them and sends the results back.

- It only opens outbound HTTPS connections. No inbound port is needed.
- It scans only addresses that **both** sides allow: the ranges approved in the web app, and `AGENT_ALLOWED_NETWORKS` on your side.
- It sends safe, read-only requests, at most 10 a second, and runs no code from the server.

## Set up

1. In the web app: Integrations, Private network scanners. Enter private ranges (/16 or smaller), host names and a period of up to 90 days. Copy the key; it is shown once.
2. Build the image from the repository root: `docker build -f agent/Dockerfile -t cybershield-agent .`
3. Run it:

```bash
docker run -d --name cybershield-agent --restart unless-stopped --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e CYBERSHIELD_URL=https://app.example.com \
  -e AGENT_KEY=csa_... \
  -e AGENT_ALLOWED_NETWORKS=10.20.0.0/16 \
  cybershield-agent
```

| Setting | Meaning |
|---|---|
| `AGENT_CLIENT_CERT`, `AGENT_CLIENT_KEY` | Client certificate, when the agent was registered with a certificate fingerprint (mutual TLS) |
| `AGENT_SIGNING_SECRET` | Signs every call, when the agent was registered with "Sign every call". Shown once, next to the key |
| `AGENT_CA_FILE` | Extra certificate authority, for a company proxy |

Add `--once` to pull a single time and stop. Remove the agent in the web app to end its access at once.

## Mutual TLS

Register the agent with the SHA-256 fingerprint of its certificate and it can connect only with that certificate:
`openssl x509 -in agent.crt -outform der | sha256sum`. On AWS, set `agent_mtls_enabled = true` in Terraform and use
`CYBERSHIELD_URL=https://app.example.com:8443`. That port accepts agent calls only. Try it on staging first: this part has not yet run on AWS.
