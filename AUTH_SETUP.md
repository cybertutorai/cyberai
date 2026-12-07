# Google and Microsoft sign-in setup

Both sign-in buttons are always visible. A provider's button is enabled only
when its client ID and client secret are configured. Keep client secrets out
of source control.

## Redirect URI

For local development, register these redirect URIs with each identity
provider:

```text
http://localhost:8081/oauth/google/callback
http://localhost:8081/oauth/microsoft/callback
```

If `JOD_CYBER_PORT` is changed, replace `8081` with that port. Open the app as
`http://localhost:<port>` so the callback host matches the app's configured
origin. For Vercel, register the corresponding callback URLs on the public
Vercel origin and set `JOD_PUBLIC_ORIGIN` to that exact HTTPS origin on the
backend. See `DEPLOYMENT.md`.

## Google

Create a Google OAuth client of type **Web application**, enable the Google
OpenID Connect sign-in scopes, and add the Google redirect URI above. Set these
environment variables before starting the app:

```powershell
$env:GOOGLE_CLIENT_ID = "your-client-id"
$env:GOOGLE_CLIENT_SECRET = "your-client-secret"
python cyai.py
```

## Microsoft

Register an app in Microsoft Entra ID, configure the supported account types
you want, and add the Microsoft redirect URI above as a **Web** platform
redirect. Create a client secret and set:

```powershell
$env:MICROSOFT_CLIENT_ID = "your-application-client-id"
$env:MICROSOFT_CLIENT_SECRET = "your-client-secret"
$env:MICROSOFT_TENANT_ID = "common"
python cyai.py
```

`common` permits supported work/school and personal Microsoft accounts, subject
to the app registration's account-type setting. A tenant ID can be used instead
to restrict sign-in to that tenant.

Both providers use authorization-code sign-in with PKCE and one-time state.
Google accounts are matched to an existing local account only when Google
asserts that the email is verified. Microsoft email addresses are not used to
link to local accounts because Microsoft does not guarantee that the email
claim is verified; Microsoft sign-in creates or returns a separate provider
identity unless it was previously used for this app.
