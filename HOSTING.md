# Free remote testing

This setup is for testing only. Render free services sleep after 15 minutes without traffic and can take about a minute to wake. Neon Free scales to zero and includes 100 compute-hours and 1 GB of storage per project. Do not upload real student, parent, fee, or pickup records.

The app serves its frontend and API together from one Render web service. Neon hosts PostgreSQL; no separate static-site service is needed.

## 1. Create an empty Neon database

Create a Neon Free project, preferably in the Frankfurt region. Copy its connection details for DBeaver and connect as the database owner.

On this new, empty database, run these files in order:

1. `schema.sql`
2. `roles.sql`
3. `security.sql`
4. `passkeys.sql`
5. `platform.sql`
6. `platform_passkeys.sql`

`roles.sql` intentionally contains the placeholder password `change-me`; Neon rejects it as too weak, so do not run that file unchanged. Generate a unique password locally with `.\venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"`. In DBeaver, replace `change-me` in the first statement with the generated password, then execute all statements in `roles.sql`. Do not save the edited script or commit the password.

Create `app_user` with `roles.sql`, not Neon Console's **Add role** button: Neon-created console roles inherit administrator privileges that include `BYPASSRLS`. The SQL-created role receives only the grants in the project scripts. See [Neon's role documentation](https://neon.com/docs/manage/roles). Keep the owner connection separate. The Render `DATABASE_URL` must use `app_user`, not the database owner.

Create the platform owner account locally with `.\venv\Scripts\python.exe .\create_platform_admin.py`, then run its generated SQL in DBeaver as the owner. Never save the generated password or connection string in the repository.

## 2. Push and create the Render service

Render deploys from GitHub, so first review and push the intended repository changes from VS Code. Do not commit `.env`, passwords, database dumps, or real school data.

In Render, choose **New → Blueprint**, connect the repository, and select `render.yaml`. Enter the Neon `app_user` connection string when prompted for `DATABASE_URL`; Render generates `JWT_SECRET`.

After Render creates the service, copy its public hostname from the dashboard and set these environment variables in the service:

- `RP_ID`: hostname only, such as `your-service.onrender.com`
- `ORIGIN`: full HTTPS origin, such as `https://your-service.onrender.com` (no trailing slash)

Save and redeploy. Leave `CORS_ORIGINS` unset because the frontend and API use the same origin. Passkeys enrolled on localhost or a LAN address will not work on the hosted domain; enroll again there.

The Render start command trusts forwarded headers from Render's proxy so the app sees the original HTTPS scheme and client IP. The in-memory IP limiter resets when the free service restarts; per-account login lockouts remain in PostgreSQL.

## 3. Test

- Open `https://your-service.onrender.com/` for the school app.
- Open `https://your-service.onrender.com/platform-console` for the private platform-owner sign-in.
- First platform-owner sign-in enrolls a passkey. School registration and approval can then be tested with non-sensitive test records.

Free services are not production hosting. Render documents its free-service limitations at <https://render.com/docs/free>; Neon Free limits are at <https://neon.com/docs/introduction/plans>.
