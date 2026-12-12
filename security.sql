-- Run in DBeaver on schoolapp (Alt+X)
alter table users add column failed_logins int not null default 0;
alter table users add column locked_until timestamptz;
alter table users add column must_change_password boolean not null default false;
alter table users add column token_version int not null default 0;