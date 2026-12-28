CREATE ROLE zenit_id_auth LOGIN PASSWORD 'dev-auth';
CREATE ROLE zenit_id_identity LOGIN PASSWORD 'dev-identity';
CREATE ROLE zenit_id_directory_ro LOGIN PASSWORD 'dev-directory';
CREATE DATABASE zenit_id OWNER zenit_id_auth;
