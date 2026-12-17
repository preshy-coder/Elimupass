-- Run after schema.sql and roles.sql in DBeaver.
create table webauthn_challenges (
  school_id   uuid not null,
  user_id     uuid not null,
  purpose     text not null check (purpose in ('register', 'verify')),
  challenge   bytea not null,
  expires_at  timestamptz not null default now() + interval '5 minutes',
  unique (user_id, purpose),
  foreign key (school_id, user_id) references users(school_id, id)
);

alter table webauthn_challenges enable row level security;
alter table webauthn_challenges force row level security;
create policy same_school on webauthn_challenges
  using (school_id = nullif(current_setting('app.school_id', true), '')::uuid)
  with check (school_id = nullif(current_setting('app.school_id', true), '')::uuid);

grant select, insert, update, delete on webauthn_challenges to app_user;
