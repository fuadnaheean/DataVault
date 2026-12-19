# DataVault

A self-hosted, single-account file vault for a Linux VPS. It supports password-protected uploads, downloads, and deletion, with persistent Docker storage.

## Public portfolio demo

The static, read-only demo is intended for interviewers: [`https://fuadnaheean.github.io/DataVault/`](https://fuadnaheean.github.io/DataVault/). It includes fictional sample files, search, filters, and previews. It does not connect to the private vault backend or accept uploads.

To publish it, enable GitHub Pages in the repository under **Settings → Pages → Build and deployment → Source: GitHub Actions**, then run the **Deploy public demo to GitHub Pages** workflow from the Actions tab. The URL above will work after that workflow succeeds.

To preview it locally, open `docs/index.html` with the VS Code Live Server extension, or run this from the repository root:

```sh
python -m http.server 8080 --directory docs
```

Then visit `http://localhost:8080`.

## Deploy on a Linux VPS

Install Docker Engine and the Docker Compose plugin, then:

```sh
git clone https://github.com/fuadnaheean/DataVault.git
cd DataVault
cp .env.example .env
```

Set a unique password and secret key in `.env`. Generate a secret with:

```sh
openssl rand -hex 32
```

Use the generated value for `SECRET_KEY` and a separate, unique password of at least 14 characters for `VAULT_PASSWORD`. Keep `.env` private; it contains live credentials.

Start the app:

```sh
docker compose up -d --build
docker compose ps
```

The app listens on `127.0.0.1:8080`, not on a public interface. Put a TLS-terminating reverse proxy such as Caddy in front of it. For Caddy installed on the host, a minimal site block is:

```caddy
vault.example.com {
    header Strict-Transport-Security "max-age=31536000"
    request_body {
        max_size 26MB
    }
    reverse_proxy 127.0.0.1:8080
}
```

Point the domain to the VPS and allow inbound ports 80 and 443 in the firewall. Keep `VAULT_COOKIE_SECURE=true` when using HTTPS. Do not expose port 8000 or the app directly to the public internet; only route traffic through the trusted reverse proxy.

## Data and backups

Files and SQLite metadata live in the `datavault-data` Docker volume mounted at `/data`. Back up this volume regularly, store backups separately, and test restoring them. Do not run `docker compose down -v` unless you intend to delete the vault data.

The app does not encrypt files itself; stored files are readable by a host administrator. Use encrypted VPS storage and protect backups accordingly. This small single-account app is not a substitute for a reviewed, audited document-management service.

## Local development

Install Python 3.12+, then:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt
mkdir -p ./data
export DATA_DIR=./data
export VAULT_PASSWORD='a-long-local-development-password'
export SECRET_KEY="$(openssl rand -hex 32)"
export VAULT_COOKIE_SECURE=false
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000`. Only set `VAULT_COOKIE_SECURE=false` for local HTTP development.

Run the test suite with `pytest`.
