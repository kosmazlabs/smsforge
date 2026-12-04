-- Set the GoTrue database role password from POSTGRES_PASSWORD on fresh init.
\set pgpass `printf '%s' "$POSTGRES_PASSWORD"`
ALTER USER supabase_auth_admin WITH PASSWORD :'pgpass';
