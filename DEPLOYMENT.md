# Vercel deployment

The Vercel deployment serves the static UI. Account registration, login,
passkeys, and OAuth require the separate Python backend and a durable disk for
its SQLite database. Chat prompts do not pass through that backend: each
visitor's browser connects to Ollama on that visitor's own computer.

## Deploy the frontend

1. Deploy this project to Vercel using the included `vercel.json`.
2. Before deploying, replace `your-backend.example.com` in both API/OAuth
   rewrite destinations in `vercel.json` with the HTTPS hostname of your
   separately deployed Python backend.
3. Use the resulting production Vercel URL as `JOD_PUBLIC_ORIGIN` for the
   backend. Keep the Vercel origin and backend's configured origin identical.

The build command extracts the embedded page from `cyai.py` into `public/`.
The Vercel rewrites keep account cookies same-origin in the browser while
forwarding API and OAuth requests to the backend.

## Deploy the Python backend

Run the included `Dockerfile` on a host that provides HTTPS and persistent
storage. Mount durable storage at `/data`; otherwise account data will be lost
when the container is recreated. Do not run this backend on Vercel's
ephemeral filesystem.

Set these environment variables on the backend:

```text
JOD_CYBER_HOST=0.0.0.0
JOD_CYBER_PORT=8081
JOD_CYBER_DATA_DIR=/data
JOD_PUBLIC_ORIGIN=https://your-project.vercel.app
```

Configure OAuth secrets on the backend if you enable Google or Microsoft
sign-in. Register callbacks using the public Vercel origin:

```text
https://your-project.vercel.app/oauth/google/callback
https://your-project.vercel.app/oauth/microsoft/callback
```

For local development, follow `AUTH_SETUP.md`. The backend expects requests
from the configured `JOD_PUBLIC_ORIGIN`; do not expose it without HTTPS.

## Local model for each visitor

Each visitor must independently install Ollama and download the model:

```powershell
ollama pull llama3.2
```

Configure Ollama's `OLLAMA_ORIGINS` to allow the exact Vercel production
origin, then restart Ollama. See `OLLAMA_SETUP.md` for Windows instructions.
The model runs locally after download, but a user's browser may restrict
connections from a public HTTPS site to a local HTTP service. Test the chosen
browser and deployment domain before sharing the site.
