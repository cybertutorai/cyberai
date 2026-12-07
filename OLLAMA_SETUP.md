# Ollama setup

The tutor uses Ollama's `llama3.2` model. Prompts are sent from the browser
directly to Ollama running on the same computer; the Python server and Vercel
deployment do not handle model prompts.

## Install and download the model

Install Ollama, then run:

```powershell
ollama pull llama3.2
ollama list
```

Keep Ollama running while using the tutor. The model runs offline after it has
been downloaded once.

## Run locally

Install Python 3.10 or later and the app dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe cyai.py
```

Open `http://localhost:8081`. The app uses the local Ollama service at
`http://127.0.0.1:11434`; no API key or internet connection is needed for
inference.

## Browser access for a Vercel deployment

Ollama must permit the exact origin of your deployed site. In Windows, set
`OLLAMA_ORIGINS` to include that origin, then fully restart Ollama:

```powershell
setx OLLAMA_ORIGINS "http://localhost:8081,http://127.0.0.1:8081,https://your-project.vercel.app"
```

Replace `https://your-project.vercel.app` with the production Vercel URL.
Preview deployment origins need to be allowed separately. Avoid using `*`;
that would allow arbitrary websites to access the local model service. Some
browsers may also restrict a public HTTPS page connecting to a local service.

For OAuth/passkeys and deployment of the account backend, see
`AUTH_SETUP.md` and `DEPLOYMENT.md`.
