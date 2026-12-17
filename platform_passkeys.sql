-- Run in DBeaver on schoolapp after platform.sql.
create table platform_passkeys (
  id            bigint generated always as identity primary key,
  admin_id      uuid not null references platform_admins(id),
  credential_id bytea not null unique,
  public_key    bytea not null,
  sign_count    bigint not null default 0,
  created_at    timestamptz not null default now()
);



alter table platform_passkeys enable row level security;
alter table platform_passkeys force row level security;
create policy same_platform_admin on platform_passkeys
  using (admin_id = nullif(current_setting('app.platform_admin_id', true), '')::uuid)
  with check (admin_id = nullif(current_setting('app.platform_admin_id', true), '')::uuid);

create table platform_passkey_challenges (
  admin_id   uuid not null references platform_admins(id),
  purpose    text not null check (purpose in ('register', 'verify')),
  challenge  bytea not null,
  expires_at timestamptz not null default now() + interval '5 minutes',
  unique (admin_id, purpose)             
);

alter table platform_passkey_challenges enable row level security;
alter table platform_passkey_challenges force row level security;
create policy same_platform_admin on platform_passkey_challenges
  using (admin_id = nullif(current_setting('app.platform_admin_id', true), '')::uuid)
  with check (admin_id = nullif(current_setting('app.platform_admin_id', true), '')::uuid);

grant select, insert on platform_passkeys to app_user;
grant update (sign_count) on platform_passkeys to app_user;
grant usage, select on sequence platform_passkeys_id_seq to app_user;
grant select, insert, delete on platform_passkey_challenges to app_user;
grant update (challenge, expires_at) on platform_passkey_challenges to app_user;
  