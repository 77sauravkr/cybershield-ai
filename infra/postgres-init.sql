-- Runs once as the superuser when the local database is created. Passwords here are for local development only.
CREATE ROLE cybershield_migrator LOGIN PASSWORD 'CHANGE_ME_LOCAL' NOSUPERUSER NOBYPASSRLS NOCREATEROLE;
CREATE ROLE cybershield_app LOGIN PASSWORD 'CHANGE_ME_LOCAL' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
CREATE DATABASE cybershield OWNER cybershield_migrator;
